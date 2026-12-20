//! One connection per process. No capture, input synthesis or filesystem
//! access to secrets. Drop all privileges before starting any threads.
use std::io;
use std::net::Shutdown;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{ensure, Result};
use ironrdp_server::{
    BitmapUpdate, ConnectionPolicy, CredentialDecision, CredentialValidationError,
    CredentialValidator, Credentials, DesktopSize, DisplayContext, DisplayUpdate, KeyboardEvent,
    MouseButton, MouseEvent, PixelFormat, RdpServer, RdpServerDisplay, RdpServerDisplayUpdates,
    RdpServerInputHandler, ServerResult,
};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::bridge::{HelperToWorker, WorkerToHelper};
use super::broker_source::{pem, BrokerSource};
use super::config::PreloginConfig;
use super::{cred, ipc};
use crate::input::scancodes::scancode_to_cgkeycode;

pub fn run(path: &Path, width: u16, height: u16) -> Result<()> {
    // SAFETY: called synchronously at process entry, before creating threads.
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
            return Err(io::Error::last_os_error().into());
        }
        libc::umask(0o077);
    }
    let cfg = PreloginConfig::load_checked(path)?;
    let (uid, gid) = (cfg.worker_uid, cfg.worker_gid);
    unsafe {
        if libc::setgroups(1, &gid) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
            return Err(io::Error::last_os_error().into());
        }
        ensure!(
            uid != 0
                && libc::getuid() == uid
                && libc::geteuid() == uid
                && libc::getgid() == gid
                && libc::getegid() == gid,
            "worker privilege drop failed"
        );
    }
    ipc::expect_fd_kind(3, ipc::ExpectedFdKind::Socket)?;
    for fd in 4..=6 {
        ipc::expect_fd_kind(fd, ipc::ExpectedFdKind::RegularFile)?;
    }
    // SAFETY: the broker's spawn actions installed these four distinct
    // descriptors and the checks above confirm that each is open.
    let [control, cert, key, secret] = [3, 4, 5, 6].map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
    let tls = crate::make_tls_acceptor_from_pem_bytes(&pem(cert)?, &pem(key)?)?;
    let password = cred::read_fd(secret)?;
    let source = BrokerSource::from_worker_fd(control)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(serve(
            source,
            tls,
            cfg.prelogin_user,
            password,
            DesktopSize { width, height },
        ))
}

struct ExactUsernameValidator(String);
#[async_trait::async_trait]
impl CredentialValidator for ExactUsernameValidator {
    async fn validate(
        &self,
        credentials: &Credentials,
    ) -> Result<CredentialDecision, CredentialValidationError> {
        // NTLM authenticates against set_credentials; also restrict the
        // delegated account (NTLM itself permits domain aliases).
        Ok(if credentials.username == self.0 {
            CredentialDecision::Accept
        } else {
            CredentialDecision::Reject
        })
    }
}

pub(super) async fn serve(
    mut source: BrokerSource,
    tls: crate::TlsMaterial,
    username: String,
    password: Zeroizing<String>,
    size: DesktopSize,
) -> Result<()> {
    let bridge = source.take_bridge()?;
    let (frames, rx) = mpsc::channel(1);
    let input = Arc::new(Mutex::new(None));
    let display = PreloginDisplayHandler {
        size,
        rx: Arc::new(tokio::sync::Mutex::new(rx)),
    };
    let mut server = RdpServer::builder()
        .with_addr(([127, 0, 0, 1], 0))
        .with_hybrid(tls.acceptor, tls.spki_der)
        .with_input_handler(PreloginInputHandler {
            bridge: input.clone(),
            modifiers: 0,
        })
        .with_display_handler(display)
        .with_connection_policy(ConnectionPolicy::Reject)
        .with_auto_reconnect_cookie(None)
        .with_auto_reconnect_on_request(false)
        .with_honor_client_desktop_size(None)
        .with_honor_client_monitor_layout(false)
        .with_cliprdr_factory(None)
        .with_sound_factory(None)
        .with_rdpdr_drive_factory(None)
        .with_urbdrc_factory(None)
        .with_camera_factory(None)
        .with_audin_factory(None)
        .with_gfx_factory(None)
        .with_bitmap_codecs(ironrdp_pdu::rdp::capability_sets::BitmapCodecs(Vec::new()))
        .with_credential_validator(Some(Arc::new(ExactUsernameValidator(username.clone()))))
        .with_connection_handler(Some(Box::new(source.hook())))
        .build();
    server.set_credentials(Some(Credentials {
        username,
        password: password.to_string(),
        domain: None,
    }));
    drop(password);
    let writer = input.clone();
    let pump = async move {
        // Revoke or EOF may drop the grant sender in the middle of a
        // handshake, before the control watch wakes the server future.
        let Ok(mut socket) = bridge.await else {
            return Ok(());
        };
        socket.set_write_timeout(Some(Duration::from_millis(250)))?;
        *writer.lock().unwrap() = Some(socket.try_clone()?);
        let (done, exit) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("login-frames".into())
            .spawn(move || {
                while let Ok(HelperToWorker::Frame {
                    width,
                    height,
                    bgra,
                    ..
                }) = HelperToWorker::read_from(&mut socket)
                {
                    if (width, height) != (size.width, size.height) {
                        break;
                    }
                    let update = BitmapUpdate {
                        x: 0,
                        y: 0,
                        width: width.try_into().unwrap(),
                        height: height.try_into().unwrap(),
                        format: PixelFormat::BgrA32,
                        stride: (usize::from(width) * 4).try_into().unwrap(),
                        data: bgra.into(),
                    };
                    if frames.blocking_send(DisplayUpdate::Bitmap(update)).is_err() {
                        break;
                    }
                }
                let _ = done.send(());
            })?;
        exit.await?;
        anyhow::Ok(())
    };
    let result = tokio::select! {
        biased;
        result = source.serve(&mut server) => result.map_err(anyhow::Error::from),
        result = pump => result,
    };
    if let Some(mut socket) = input.lock().unwrap().take() {
        let _ = WorkerToHelper::Stop.write_to(&mut socket);
        let _ = socket.shutdown(Shutdown::Both);
    }
    result
}

#[derive(Clone)]
struct PreloginDisplayHandler {
    size: DesktopSize,
    rx: Arc<tokio::sync::Mutex<mpsc::Receiver<DisplayUpdate>>>,
}
#[async_trait::async_trait]
impl RdpServerDisplay for PreloginDisplayHandler {
    async fn size(&mut self) -> DesktopSize {
        self.size
    }
    async fn offers_display_control(&mut self) -> bool {
        false
    }
    async fn updates(
        &mut self,
        _: DisplayContext,
    ) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
        Ok(Box::new(self.clone()))
    }
}
#[async_trait::async_trait]
impl RdpServerDisplayUpdates for PreloginDisplayHandler {
    async fn next_update(&mut self) -> ServerResult<Option<DisplayUpdate>> {
        Ok(self.rx.lock().await.recv().await)
    }
}

struct PreloginInputHandler {
    bridge: Arc<Mutex<Option<UnixStream>>>,
    modifiers: u16,
}
impl PreloginInputHandler {
    fn send(&self, event: WorkerToHelper) {
        if let Some(socket) = self.bridge.lock().unwrap().as_mut() {
            if event.write_to(socket).is_err() {
                let _ = socket.shutdown(Shutdown::Both);
            }
        }
    }
}

impl RdpServerInputHandler for PreloginInputHandler {
    fn keyboard(&mut self, event: KeyboardEvent) {
        let (code, extended, down) = match event {
            KeyboardEvent::Pressed { code, extended } => (code, extended, true),
            KeyboardEvent::Released { code, extended } => (code, extended, false),
            KeyboardEvent::UnicodePressed(_)
            | KeyboardEvent::UnicodeReleased(_)
            | KeyboardEvent::Synchronize(_) => return,
        };
        let Some(keycode) = scancode_to_cgkeycode(code, extended) else {
            return;
        };
        // Keep both sides independently so releasing e.g. right shift
        // doesn't clear a held left shift.
        let mut flags = 0;
        for (bit, pair) in [
            (17, [56, 60]),
            (18, [59, 62]),
            (19, [58, 61]),
            (20, [55, 54]),
        ] {
            for key in pair {
                let mask = 1 << (key - 54);
                if keycode == key {
                    if down {
                        self.modifiers |= mask;
                    } else {
                        self.modifiers &= !mask;
                    }
                }
                if self.modifiers & mask != 0 {
                    flags |= 1 << bit;
                }
            }
        }
        self.send(WorkerToHelper::KeyEvent {
            keycode,
            down,
            flags,
        });
    }
    fn mouse(&mut self, event: MouseEvent) {
        self.send(match event {
            MouseEvent::Move { x, y } => WorkerToHelper::MouseMove { x, y },
            MouseEvent::Button {
                x,
                y,
                button,
                pressed,
            } => WorkerToHelper::MouseButton {
                x,
                y,
                down: pressed,
                button: match button {
                    MouseButton::Left => 0,
                    MouseButton::Right => 1,
                    MouseButton::Middle => 2,
                    _ => return,
                },
            },
            MouseEvent::VerticalScroll { value } => WorkerToHelper::MouseWheel { dx: 0, dy: value },
            MouseEvent::HorizontalScroll { value } => {
                WorkerToHelper::MouseWheel { dx: value, dy: 0 }
            }
            _ => return,
        });
    }
}
