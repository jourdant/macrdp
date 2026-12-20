//! Real NLA + bitmap/input round trips. Only the broker and LoginWindow
//! are simulated. No privileged files, WindowServer or fixed port needed.
use super::bridge::{HelperToWorker, WorkerToHelper};
use super::broker_source::BrokerSource;
use super::ipc::{self, BrokerToPeer, PeerToBroker, VerdictOutcome};
use super::DEFAULT_PRELOGIN_USER as USER;
use anyhow::{Context, Result};
use ironrdp_core::{Decode, ReadCursor};
use ironrdp_pdu::fast_path::{FastPathHeader, FastPathUpdatePdu, UpdateCode};
use ironrdp_pdu::input::fast_path::{FastPathInput, FastPathInputEvent as Input, KeyboardFlags};
use ironrdp_pdu::input::mouse::{MousePdu, PointerFlags};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PASSWORD: &str = "mock login secret";

async fn forward(control: &UnixStream, conn_id: u64) -> Result<TcpStream> {
    Ok(forward_retained(control, conn_id).await?.0)
}

async fn forward_retained(control: &UnixStream, conn_id: u64) -> Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let client = TcpStream::connect(listener.local_addr()?).await?;
    let (server, peer) = listener.accept().await?;
    ipc::send_msg_with_fds(
        control,
        &BrokerToPeer::AcceptConn { conn_id, peer },
        &[server.as_raw_fd()],
    )?;
    Ok((client, server))
}

async fn receive(control: &UnixStream) -> Result<PeerToBroker> {
    let stream = control.try_clone()?;
    tokio::task::spawn_blocking(move || ipc::recv_msg_with_fds(&stream).map(|(msg, _)| msg)).await?
}

fn test_tls() -> Result<crate::TlsMaterial> {
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    crate::make_tls_acceptor_from_pem_bytes(
        pair.cert.pem().as_bytes(),
        pair.key_pair.serialize_pem().as_bytes(),
    )
}

// Seatbelt is process-wide and irreversible. Run the real worker stack in
// a fresh test process, with its control socket passed as standard input.
#[cfg(target_os = "macos")]
fn launch_worker(worker: UnixStream) -> Result<tokio::task::JoinHandle<Result<()>>> {
    use std::os::fd::OwnedFd;
    let mut child = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "prelogin::tests::sandbox_child", "--nocapture"])
        .env("MACRDP_SANDBOX_CHILD", "1")
        .stdin(OwnedFd::from(worker))
        .stdout(std::process::Stdio::null())
        .spawn()?;
    Ok(tokio::task::spawn_blocking(move || {
        anyhow::ensure!(child.wait()?.success(), "sandboxed worker failed");
        Ok(())
    }))
}

#[cfg(target_os = "macos")]
#[test]
fn sandbox_child() -> Result<()> {
    use std::os::fd::AsFd;
    if std::env::var_os("MACRDP_SANDBOX_CHILD").is_none() {
        return Ok(());
    }
    let control = std::io::stdin().as_fd().try_clone_to_owned()?;
    let tls = test_tls()?;
    super::worker::restrict_worker()?;
    assert!(std::fs::File::open("/etc/hosts").is_err());
    assert!(std::net::TcpListener::bind("127.0.0.1:0").is_err());
    let source = BrokerSource::from_worker_fd(control)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(test_worker(source, tls))
}

#[cfg(not(target_os = "macos"))]
fn launch_worker(worker: UnixStream) -> Result<tokio::task::JoinHandle<Result<()>>> {
    Ok(tokio::task::spawn_local(test_worker(
        BrokerSource::from_worker_fd(worker.into())?,
        test_tls()?,
    )))
}

async fn test_worker(source: BrokerSource, tls: crate::TlsMaterial) -> Result<()> {
    super::worker::serve(
        source,
        tls,
        USER.into(),
        String::from(PASSWORD).into(),
        ironrdp_server::DesktopSize {
            width: 256,
            height: 256,
        },
    )
    .await
}

async fn exercise(name: &str, pass: &str, nla: bool) -> Result<()> {
    let local = tokio::task::LocalSet::new();
    tokio::time::timeout(
        Duration::from_secs(12),
        local.run_until(async {
            let (control, worker) = UnixStream::pair()?;
            control.set_read_timeout(Some(Duration::from_secs(5)))?;
            let task = launch_worker(worker)?;
            // Match the broker: keep its TCP descriptor live while the new
            // process starts and receives its copy via SCM_RIGHTS.
            let (client, _retained) = forward_retained(&control, 7).await?;
            let mut config = crate::conn_test::client_config(640, 480);
            config.enable_credssp = nla;
            config.enable_tls = !nla;
            config.credentials = ironrdp_connector::Credentials::UsernamePassword {
                username: name.into(),
                password: pass.into(),
            };
            let connection =
                crate::conn_test::connect_client_with_config(client, config, None).await;
            let verdict = receive(&control).await?;
            if !nla {
                assert!(connection.is_err(), "worker allowed TLS without NLA");
                assert!(
                    matches!(verdict, PeerToBroker::SessionClosed { conn_id: 7, .. }),
                    "{verdict:?}"
                );
                task.await??;
                return Ok(());
            }
            if name != USER || pass != PASSWORD {
                assert!(connection.is_err());
                assert!(
                    matches!(
                        verdict,
                        PeerToBroker::AuthVerdict {
                            conn_id: 7,
                            outcome: VerdictOutcome::Refused,
                            ..
                        }
                    ),
                    "{verdict:?}"
                );
                assert!(matches!(
                    receive(&control).await?,
                    PeerToBroker::SessionClosed { conn_id: 7, .. }
                ));
                task.await??;
                return Ok(());
            }
            let (result, mut client) = connection.context("valid login")?;
            assert_eq!(result.desktop_size.width, 256);
            assert!(
                matches!(
                    verdict,
                    PeerToBroker::AuthVerdict {
                        conn_id: 7,
                        outcome: VerdictOutcome::Accepted,
                        ..
                    }
                ),
                "{verdict:?}"
            );
            let (mut helper, bridge) = UnixStream::pair()?;
            helper.set_read_timeout(Some(Duration::from_secs(3)))?;
            ipc::send_msg_with_fds(
                &control,
                &BrokerToPeer::AttachBridge { conn_id: 7 },
                &[bridge.as_raw_fd()],
            )?;
            drop(bridge);
            let mut extra = forward(&control, 8).await?;
            assert_eq!(extra.read(&mut [0]).await?, 0);
            assert!(matches!(
                receive(&control).await?,
                PeerToBroker::SessionClosed { conn_id: 8, .. }
            ));
            let mut output = helper.try_clone()?;
            tokio::task::spawn_blocking(move || {
                HelperToWorker::Frame {
                    width: 256,
                    height: 256,
                    seq: 1,
                    bgra: [25, 50, 100, 255].repeat(256 * 256),
                }
                .write_to(&mut output)
            })
            .await??;
            'frame: loop {
                let (action, bytes) = client.read_pdu().await?;
                if action != ironrdp_pdu::Action::FastPath {
                    continue;
                }
                let mut cursor = ReadCursor::new(&bytes);
                FastPathHeader::decode(&mut cursor)?;
                while !cursor.is_empty() {
                    let update = FastPathUpdatePdu::decode(&mut cursor)?;
                    if update.update_code == UpdateCode::Bitmap {
                        let bitmap: ironrdp_pdu::bitmap::BitmapUpdateData<'_> =
                            ironrdp_core::decode(update.data)?;
                        let r = &bitmap.rectangles[0];
                        let mut rgb = Vec::new();
                        ironrdp_graphics::rdp6::BitmapStreamDecoder::default()
                            .decode_bitmap_stream_to_rgb24(
                                r.bitmap_data,
                                &mut rgb,
                                r.width.into(),
                                r.height.into(),
                            )?;
                        assert_eq!(&rgb[..3], &[100, 50, 25]);
                        break 'frame;
                    }
                }
            }
            let mouse = |flags| {
                Input::MouseEvent(MousePdu {
                    flags,
                    x_position: 42,
                    y_position: 51,
                    number_of_wheel_rotation_units: 0,
                })
            };
            let events = FastPathInput::new(vec![
                mouse(PointerFlags::MOVE),
                mouse(PointerFlags::LEFT_BUTTON | PointerFlags::DOWN),
                mouse(PointerFlags::LEFT_BUTTON),
                Input::UnicodeKeyboardEvent(KeyboardFlags::empty(), 90),
                Input::UnicodeKeyboardEvent(KeyboardFlags::RELEASE, 90),
                Input::KeyboardEvent(KeyboardFlags::empty(), 0x1e),
            ])?;
            let (mut stream, _) = client.into_inner();
            stream
                .write_all(&ironrdp_core::encode_vec(&events)?)
                .await?;
            stream.flush().await?;
            let mut helper = tokio::task::spawn_blocking(move || {
                for expected in [
                    WorkerToHelper::MouseMove { x: 42, y: 51 },
                    WorkerToHelper::MouseButton {
                        button: 0,
                        down: true,
                        x: 42,
                        y: 51,
                    },
                    WorkerToHelper::MouseButton {
                        button: 0,
                        down: false,
                        x: 42,
                        y: 51,
                    },
                    WorkerToHelper::KeyEvent {
                        keycode: 0,
                        down: true,
                        flags: 0,
                    },
                ] {
                    assert_eq!(WorkerToHelper::read_from(&mut helper)?, expected);
                }
                anyhow::Ok(helper)
            })
            .await??;
            drop(stream);
            assert!(matches!(
                receive(&control).await?,
                PeerToBroker::SessionClosed { conn_id: 7, .. }
            ));
            task.await??;
            // No extra key events may be queued behind the scancode.
            assert_eq!(
                WorkerToHelper::read_from(&mut helper)?,
                WorkerToHelper::Stop
            );
            anyhow::Ok(())
        }),
    )
    .await?
}

#[tokio::test]
async fn nla_bitmap_click_scancode_and_reject_second_client() -> Result<()> {
    exercise(USER, PASSWORD, true).await
}
#[tokio::test]
async fn bad_password_gets_no_bridge() -> Result<()> {
    exercise(USER, "wrong", true).await
}
#[tokio::test]
async fn desktop_username_gets_no_bridge() -> Result<()> {
    exercise("rdpuser", PASSWORD, true).await
}

#[tokio::test]
async fn refuses_tls_only_downgrade() -> Result<()> {
    exercise(USER, PASSWORD, false).await
}

#[tokio::test]
async fn revoke_or_control_eof_cancels_a_stalled_handshake() -> Result<()> {
    for send_revoke in [false, true] {
        let (control, worker) = UnixStream::pair()?;
        let source = BrokerSource::from_worker_fd(worker.into())?;
        let tls = test_tls()?;
        let mut client = forward(&control, 9).await?;
        let stop = async {
            tokio::task::yield_now().await;
            if send_revoke {
                ipc::send_msg_with_fds(
                    &control,
                    &BrokerToPeer::Revoke {
                        generation: 2,
                        reason: "test".into(),
                    },
                    &[],
                )?;
            } else {
                control.shutdown(std::net::Shutdown::Both)?;
            }
            anyhow::Ok(())
        };
        let serve = super::worker::serve(
            source,
            tls,
            USER.into(),
            String::from(PASSWORD).into(),
            ironrdp_server::DesktopSize {
                width: 256,
                height: 256,
            },
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::try_join!(serve, stop)?;
            assert_eq!(client.read(&mut [0]).await?, 0);
            anyhow::Ok(())
        })
        .await??;
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn accepted_socket_keepalive() -> Result<()> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let _client = std::net::TcpStream::connect(listener.local_addr()?)?;
    let (socket, _) = listener.accept()?;
    super::set_keepalive(&socket)?;
    #[cfg(target_os = "macos")]
    let idle = libc::TCP_KEEPALIVE;
    #[cfg(target_os = "linux")]
    let idle = libc::TCP_KEEPIDLE;
    for (level, opt, expected) in [
        (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
        (libc::IPPROTO_TCP, idle, 15),
        (libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 5),
        (libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3),
    ] {
        let mut value = 0_i32;
        let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
        // SAFETY: all options return one C int.
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    level,
                    opt,
                    std::ptr::from_mut(&mut value).cast(),
                    &mut len,
                )
            },
            0
        );
        // Darwin may return the SO_KEEPALIVE bit mask for this boolean.
        if level == libc::SOL_SOCKET {
            assert_ne!(value, 0);
        } else {
            assert_eq!(value, expected);
        }
    }
    Ok(())
}

#[tokio::test]
async fn aqua_survives_disconnected_socket_and_full_queue() -> Result<()> {
    use ironrdp_server::{ConnectionHandler, ConnectionSource};
    let (control, agent) = UnixStream::pair()?;
    control.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut source = BrokerSource::start(agent, false)?;
    let mut hook = source.hook();
    // A listening descriptor deterministically reproduces ENOTCONN from
    // getpeername after a reset, without racing the TCP stack.
    let disconnected = TcpListener::bind("127.0.0.1:0").await?;
    ipc::send_msg_with_fds(
        &control,
        &BrokerToPeer::AcceptConn {
            conn_id: 1,
            peer: disconnected.local_addr()?,
        },
        &[disconnected.as_raw_fd()],
    )?;
    assert_eq!(
        receive(&control).await?,
        PeerToBroker::SessionClosed {
            conn_id: 1,
            errored: false
        }
    );
    let mut clients = vec![];
    for id in 2..=6 {
        clients.push(forward(&control, id).await?);
    }
    assert_eq!(
        receive(&control).await?,
        PeerToBroker::SessionClosed {
            conn_id: 6,
            errored: false
        }
    );
    let mut accepted = vec![];
    for client in &clients[..4] {
        let incoming = source.accept().await?.context("agent stopped")?;
        assert_eq!(incoming.peer, Some(client.local_addr()?));
        accepted.push(incoming);
    }
    let later = forward(&control, 7).await?;
    let incoming = source.accept().await?.context("agent stopped")?;
    assert_eq!(incoming.peer, Some(later.local_addr()?));
    hook.on_authenticated_from(accepted[1].peer, false, None);
    hook.on_authenticated_from(incoming.peer, true, None);
    for (id, outcome) in [(3, VerdictOutcome::Refused), (7, VerdictOutcome::Accepted)] {
        assert!(
            matches!(receive(&control).await?,PeerToBroker::AuthVerdict{conn_id,outcome:actual,..} if conn_id==id && actual==outcome)
        );
    }
    hook.on_disconnected(accepted[0].peer.unwrap(), Duration::ZERO, None);
    assert_eq!(
        receive(&control).await?,
        PeerToBroker::SessionClosed {
            conn_id: 2,
            errored: false
        }
    );
    Ok(())
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn broker_socket_registration_and_hangup_revoke_pending_login() -> Result<()> {
    let path = std::env::temp_dir().join(format!("mr-hup-{}", std::process::id()));
    let listener = tokio::net::UnixListener::bind(&path)?;
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let client = TcpStream::connect(tcp.local_addr()?).await?;
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        super::broker::exercise_reload(listener, &path, tcp, client),
    )
    .await;
    std::fs::remove_file(path)?;
    result?
}

#[tokio::test]
async fn aqua_credssp_only_a_valid_newcomer_preempts() -> Result<()> {
    use crate::conn_test::{client_config, connect_client_with_config, TestDisplay, TestInput};
    use ironrdp_server::{ConnectionPolicy, Credentials, DesktopSize, RdpServer};
    let (control, agent) = UnixStream::pair()?;
    control.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut source = BrokerSource::start(agent, false)?;
    let tls = test_tls()?;
    let mut server = RdpServer::builder()
        .with_addr(([127, 0, 0, 1], 0))
        .with_hybrid(tls.acceptor, tls.spki_der)
        .with_input_handler(TestInput)
        .with_display_handler(TestDisplay {
            size: DesktopSize {
                width: 640,
                height: 480,
            },
        })
        .with_connection_handler(Some(Box::new(source.hook())))
        .with_connection_policy(ConnectionPolicy::Preempt)
        .build();
    server.set_credentials(Some(Credentials {
        username: "alice".into(),
        password: PASSWORD.into(),
        domain: None,
    }));
    let client = |password: &str| {
        let mut cfg = client_config(640, 480);
        cfg.enable_credssp = true;
        cfg.enable_tls = false;
        cfg.credentials = ironrdp_connector::Credentials::UsernamePassword {
            username: "alice".into(),
            password: password.into(),
        };
        cfg
    };
    tokio::time::timeout(
        Duration::from_secs(10),
        tokio::task::LocalSet::new().run_until(async {
            let task = tokio::task::spawn_local(async move { source.serve(&mut server).await });
            let first =
                connect_client_with_config(forward(&control, 1).await?, client(PASSWORD), None)
                    .await?;
            assert!(matches!(
                receive(&control).await?,
                PeerToBroker::AuthVerdict {
                    conn_id: 1,
                    outcome: VerdictOutcome::Accepted,
                    ..
                }
            ));
            let _stalled = forward(&control, 2).await?;
            assert!(
                connect_client_with_config(forward(&control, 3).await?, client("wrong"), None)
                    .await
                    .is_err()
            );
            assert!(matches!(
                receive(&control).await?,
                PeerToBroker::AuthVerdict {
                    conn_id: 3,
                    outcome: VerdictOutcome::Refused,
                    ..
                }
            ));
            let winner =
                connect_client_with_config(forward(&control, 4).await?, client(PASSWORD), None)
                    .await?;
            assert!(matches!(
                receive(&control).await?,
                PeerToBroker::AuthVerdict {
                    conn_id: 4,
                    outcome: VerdictOutcome::Accepted,
                    ..
                }
            ));
            assert!(matches!(
                receive(&control).await?,
                PeerToBroker::SessionClosed { conn_id: 1, .. }
            ));
            drop((winner, first));
            assert!(matches!(
                receive(&control).await?,
                PeerToBroker::SessionClosed { conn_id: 4, .. }
            ));
            drop(control);
            task.await??;
            anyhow::Ok(())
        }),
    )
    .await?
}
