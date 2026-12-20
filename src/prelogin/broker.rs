//! The system daemon serializes policy decisions and owns all revocation
//! handles. No connection is ever parsed as TLS or RDP in this process.
use std::collections::{BTreeMap, VecDeque};
use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::net::{Shutdown, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::ptr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use tokio::net::{TcpListener, UnixListener};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{mpsc, Notify, Semaphore};

use super::config::{self, PreloginConfig};
use super::cred;
use super::ipc::{self, BrokerToPeer, PeerToBroker};
use super::state::{Assignment, BrokerAction, BrokerCore, PeerRole, Reject, State, VerdictOutcome};
use super::{BROKER_SOCKET, BROKER_SOCKET_DIR, PROTOCOL_VERSION};

/// Own the unreaped PID exclusively. No other thread calls waitpid.
struct Child(libc::pid_t);
impl Child {
    fn wait(&mut self, flags: i32) -> io::Result<Option<i32>> {
        loop {
            let mut status = 0;
            let pid = unsafe { libc::waitpid(self.0, &mut status, flags) };
            if pid > 0 {
                self.0 = 0;
                return Ok(Some(status));
            }
            if pid == 0 {
                return Ok(None);
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}
impl Drop for Child {
    fn drop(&mut self) {
        if self.0 > 0 {
            unsafe {
                libc::kill(self.0, libc::SIGKILL);
            }
            let _ = self.wait(0);
        }
    }
}

/// All broker children, including caffeinate, go
/// through the same closed-by-default descriptor and environment policy.
fn spawn(
    argv: &[&OsStr],
    stdout: Option<RawFd>,
    stderr: Option<RawFd>,
    extra: &[RawFd],
) -> Result<Child> {
    fn check(code: i32) -> io::Result<()> {
        if code != 0 {
            Err(io::Error::from_raw_os_error(code))
        } else {
            Ok(())
        }
    }
    let args = argv
        .iter()
        .map(|v| CString::new(v.as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    let pointers = args
        .iter()
        .map(|s| s.as_ptr().cast_mut())
        .chain([ptr::null_mut()])
        .collect::<Vec<_>>();
    let env = [
        c"PATH=/usr/bin:/bin".as_ptr().cast_mut(),
        c"HOME=/var/empty".as_ptr().cast_mut(),
        c"RUST_LOG=info".as_ptr().cast_mut(),
        ptr::null_mut(),
    ];
    let null = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    let dev = null.as_raw_fd();
    // Duplicate above all destination slots first: an early dup2(…,3)
    // must never overwrite a later action's source (including the key).
    let files = [dev, stdout.unwrap_or(dev), stderr.unwrap_or(dev)]
        .into_iter()
        .chain(extra.iter().copied())
        .map(|fd| {
            let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 7) };
            if copy < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(unsafe { OwnedFd::from_raw_fd(copy) })
        })
        .collect::<io::Result<Vec<_>>>()?;
    // SAFETY: Darwin initializes both opaque objects, and copies the action
    // list and nul-terminated argument vectors before returning. Destroy each
    // initialized object even if a later call fails.
    unsafe {
        let mut attr = std::mem::zeroed();
        let mut actions = std::mem::zeroed();
        check(libc::posix_spawnattr_init(&mut attr))?;
        let result = (|| {
            check(libc::posix_spawnattr_setflags(
                &mut attr,
                libc::POSIX_SPAWN_CLOEXEC_DEFAULT as _,
            ))?;
            check(libc::posix_spawn_file_actions_init(&mut actions))?;
            let result = (|| {
                for (dest, src) in files.iter().enumerate() {
                    check(libc::posix_spawn_file_actions_adddup2(
                        &mut actions,
                        src.as_raw_fd(),
                        dest as _,
                    ))?;
                }
                let mut pid = 0;
                check(libc::posix_spawn(
                    &mut pid,
                    args[0].as_ptr(),
                    &actions,
                    &attr,
                    pointers.as_ptr(),
                    env.as_ptr(),
                ))?;
                Ok(Child(pid))
            })();
            libc::posix_spawn_file_actions_destroy(&mut actions);
            result
        })();
        libc::posix_spawnattr_destroy(&mut attr);
        result
    }
}

fn tls_files(cfg: &PreloginConfig) -> Result<[File; 2]> {
    fn open(path: &Path, key: bool) -> Result<File> {
        config::verify_root_owned_file(path)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let m = file.metadata()?;
        ensure!(
            m.is_file()
                && m.uid() == 0
                && !crate::has_extended_acl(&file)?
                && m.mode() & 0o022 == 0
                && (!key || (m.mode() & 0o7777 == 0o600 && m.nlink() == 1)),
            "untrusted TLS material"
        );
        Ok(file)
    }
    config::verify_private_parent(&cfg.tls_key)?;
    Ok([open(&cfg.tls_cert, false)?, open(&cfg.tls_key, true)?])
}

struct SocketGuard;
impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(BROKER_SOCKET);
    }
}

fn listen(uid: u32) -> Result<(UnixListener, SocketGuard)> {
    let dir = Path::new(BROKER_SOCKET_DIR);
    config::verify_root_owned_dir(dir.parent().unwrap())?;
    if !dir.try_exists()? {
        fs::create_dir(dir)?;
    }
    config::verify_root_owned_dir(dir)?;
    std::os::unix::fs::chown(dir, Some(0), Some(0))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    if let Ok(m) = fs::symlink_metadata(BROKER_SOCKET) {
        ensure!(m.file_type().is_socket(), "unexpected broker socket path");
        fs::remove_file(BROKER_SOCKET)?;
    }
    let previous = unsafe { libc::umask(0o177) };
    let bound = UnixListener::bind(BROKER_SOCKET);
    unsafe { libc::umask(previous) };
    let listener = bound?;
    let guard = SocketGuard;
    std::os::unix::fs::chown(BROKER_SOCKET, Some(uid), Some(0))?;
    fs::set_permissions(BROKER_SOCKET, fs::Permissions::from_mode(0o600))?;
    Ok((listener, guard))
}

enum Event {
    Hello(UnixStream, PeerRole, u32, u32),
    Message(u64, PeerToBroker),
    Closed(u64),
}

fn peer_uid(fd: RawFd) -> Result<u32> {
    let (mut euid, mut gid) = (0, 0);
    ensure!(
        unsafe { libc::getpeereid(fd, &mut euid, &mut gid) } == 0,
        "getpeereid"
    );
    Ok(euid)
}

fn authenticate(socket: UnixStream, uid: u32, tx: mpsc::Sender<Event>) -> Result<()> {
    let fd = socket.as_raw_fd();
    let role = if uid == 0 {
        PeerRole::LoginWindowHelper
    } else {
        PeerRole::AquaAgent
    };
    let peer = ipc::verify_peer_matches_self(fd, uid)?;
    receive_hello(socket, role, peer.pid, peer.asid, tx)
}

fn receive_hello(
    socket: UnixStream,
    role: PeerRole,
    pid: libc::pid_t,
    asid: u32,
    tx: mpsc::Sender<Event>,
) -> Result<()> {
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let (
        PeerToBroker::Hello {
            role: claimed,
            version,
        },
        _,
    ) = ipc::recv_msg_with_fds(&socket)?
    else {
        bail!("expected Hello")
    };
    ensure!(
        claimed == role && version == PROTOCOL_VERSION && pid > 0,
        "invalid peer registration"
    );
    socket.set_read_timeout(None)?;
    let _ = tx.blocking_send(Event::Hello(socket, role, pid as u32, asid));
    Ok(())
}

struct Control {
    token: u64,
    socket: UnixStream,
}
impl Drop for Control {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}
impl Control {
    fn new(socket: UnixStream, token: u64, tx: mpsc::Sender<Event>) -> Result<Self> {
        socket.set_write_timeout(Some(Duration::from_millis(50)))?;
        let reader = socket.try_clone()?;
        std::thread::Builder::new()
            .name("peer-reader".into())
            .spawn(move || {
                while let Ok((msg, _)) = ipc::recv_msg_with_fds(&reader) {
                    if tx.blocking_send(Event::Message(token, msg)).is_err() {
                        return;
                    }
                }
                let _ = tx.blocking_send(Event::Closed(token));
            })?;
        Ok(Self { token, socket })
    }
    fn send(&self, msg: BrokerToPeer, fds: &[RawFd]) -> Result<()> {
        let sent = ipc::send_msg_with_fds(&self.socket, &msg, fds);
        if sent.is_err() {
            let _ = self.socket.shutdown(Shutdown::Both);
        }
        sent
    }
}

struct Peer {
    channel: Control,
    pid: u32,
    asid: u32,
    // Aqua can still report a final verdict/close after broker shutdown
    // of a pending probe. Bound this allowance and consume each reply once.
    retired: VecDeque<(u64, bool)>,
    role: PeerRole,
    generation: u64,
    size: Option<(u16, u16)>,
    ready_deadline: Instant,
}
struct Worker {
    channel: Control,
    child: Child,
    eof: Option<Instant>,
}
struct Connection {
    ticket: Assignment,
    peer: std::net::SocketAddr,
    verdict_received: bool,
    token: u64,
    tcp: TcpStream,
    worker: Option<Worker>,
    bridge: Option<[UnixStream; 2]>,
}
impl Connection {
    fn shutdown(&self) {
        let _ = self.tcp.shutdown(Shutdown::Both);
        if let Some(pair) = &self.bridge {
            // On Darwin the first SHUT_RDWR can disconnect the other end
            // before its SHUT_RDWR, leaving its queued bytes readable.
            // Discard both receive queues before disconnecting either end.
            for end in pair {
                let _ = end.shutdown(Shutdown::Read);
            }
            for end in pair {
                let _ = end.shutdown(Shutdown::Both);
            }
        }
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        self.shutdown();
        tracing::info!(target: "macrdp::audit", event = "disconnect", conn_id = self.ticket.conn_id,
            src_ip = %self.peer.ip(), src_port = self.peer.port(), role = ?self.ticket.role);
        if let Some(worker) = &self.worker {
            // Advisory only. Never block the kill/reap path on a peer that
            // stopped draining its control socket.
            if worker.channel.socket.set_nonblocking(true).is_ok() {
                let _ = worker.channel.send(
                    BrokerToPeer::Revoke {
                        generation: self.ticket.generation,
                        reason: "connection closed".into(),
                    },
                    &[],
                );
            }
        }
    }
}

struct Broker<'a> {
    cfg: PreloginConfig,
    path: &'a Path,
    core: BrokerCore,
    console: ipc::ConsoleReader,
    read_errors: u8,
    peer: Option<Peer>,
    next_token: u64,
    connections: BTreeMap<u64, Connection>,
    awake: Option<Child>,
    tx: mpsc::Sender<Event>,
}

impl Broker<'_> {
    fn revoke(&mut self, generation: u64, reason: String) {
        for c in self.connections.values() {
            c.shutdown();
        }
        self.connections.clear();
        if let Some(p) = self.peer.take() {
            let _ = p
                .channel
                .send(BrokerToPeer::Revoke { generation, reason }, &[]);
        }
        self.awake = None;
    }

    fn actions(&mut self, actions: Vec<BrokerAction>) {
        // Break every data path before waiting on children or control I/O.
        for action in &actions {
            if let BrokerAction::ShutdownConn { conn_id } = action {
                if let Some(c) = self.connections.get(conn_id) {
                    c.shutdown();
                }
            }
        }
        for action in actions {
            match action {
                BrokerAction::RevokeAll { generation, reason } => {
                    self.revoke(generation, format!("{reason:?}"))
                }
                BrokerAction::ShutdownConn { conn_id } | BrokerAction::KillWorker { conn_id } => {
                    if let Some(c) = self.connections.remove(&conn_id) {
                        if let Some(peer) =
                            self.peer.as_mut().filter(|p| p.channel.token == c.token)
                        {
                            if peer.retired.len() == 32 {
                                peer.retired.pop_front();
                            }
                            peer.retired.push_back((conn_id, !c.verdict_received));
                        }
                    }
                }
                BrokerAction::GrantBridge { conn_id } => {
                    if let Err(e) = self.grant(conn_id) {
                        eprintln!("bridge failed: {e:#}");
                        self.close(conn_id, true);
                    }
                }
                BrokerAction::SetSleepAssertion(on) => {
                    self.awake = None;
                    if on {
                        match spawn(
                            &[
                                "/usr/bin/caffeinate".as_ref(),
                                "-i".as_ref(),
                                "-s".as_ref(),
                                "-w".as_ref(),
                                std::process::id().to_string().as_ref(),
                            ],
                            None,
                            None,
                            &[],
                        ) {
                            Ok(child) => self.awake = Some(child),
                            Err(e) => eprintln!("sleep assertion: {e:#}"),
                        }
                    }
                }
            }
        }
    }

    fn refresh(&mut self) {
        let result = self.console.read();
        self.apply_snapshot(result);
    }

    fn apply_snapshot(&mut self, result: Result<super::state::ConsoleSnapshot>) {
        let snapshot = match result {
            Ok(snapshot) => {
                self.read_errors = 0;
                snapshot
            }
            Err(e) => {
                self.read_errors = self.read_errors.saturating_add(1);
                eprintln!("console snapshot failure #{}: {e:#}", self.read_errors);
                if self.read_errors <= 3 {
                    return;
                }
                Default::default()
            }
        };
        let actions = self.core.console_changed(snapshot, Instant::now());
        self.actions(actions);
    }

    fn channel(&mut self, socket: UnixStream) -> Result<Control> {
        self.next_token += 1;
        Control::new(socket, self.next_token, self.tx.clone())
    }

    fn register(&mut self, socket: UnixStream, role: PeerRole, pid: u32, asid: u32) -> Result<()> {
        self.refresh();
        ensure!(
            self.read_errors == 0,
            "console unavailable for registration"
        );
        ensure!(self.core.matches_asid(asid), "peer audit session mismatch");
        ensure!(self.peer.is_none(), "peer already registered");
        let channel = self.channel(socket)?;
        let generation = self.core.generation();
        let welcome = BrokerToPeer::Welcome {
            generation,
            prelogin_user: self.cfg.prelogin_user.clone(),
        };
        if role == PeerRole::AquaAgent {
            let [cert, key] = tls_files(&self.cfg)?;
            let actions = self
                .core
                .register(generation, role, pid, asid)
                .context("desktop console mismatch")?;
            self.actions(actions);
            if let Err(e) = channel.send(welcome, &[cert.as_raw_fd(), key.as_raw_fd()]) {
                let actions = self.core.peer_exited(generation, pid, Instant::now());
                self.actions(actions);
                return Err(e);
            }
        } else {
            ensure!(self.core.at_login_window(), "not at LoginWindow");
            channel.send(welcome, &[])?;
        }
        self.peer = Some(Peer {
            channel,
            pid,
            asid,
            retired: VecDeque::new(),
            role,
            generation,
            size: None,
            ready_deadline: Instant::now() + Duration::from_secs(10),
        });
        Ok(())
    }

    fn worker(&mut self) -> Result<Worker> {
        let (width, height) = self
            .peer
            .as_ref()
            .and_then(|p| p.size)
            .context("helper not ready")?;
        let (control, child_socket) = UnixStream::pair()?;
        let [cert, key] = tls_files(&self.cfg)?;
        let secret = cred::open_for_worker(&self.cfg.prelogin_cred_file)?;
        let exe = std::env::current_exe()?;
        config::verify_root_owned_file(&exe)?;
        let child = spawn(
            &[
                exe.as_os_str(),
                "--prelogin-worker".as_ref(),
                "--prelogin-config".as_ref(),
                self.path.as_os_str(),
                "--width".as_ref(),
                width.to_string().as_ref(),
                "--height".as_ref(),
                height.to_string().as_ref(),
            ],
            None,
            None,
            &[
                child_socket.as_raw_fd(),
                cert.as_raw_fd(),
                key.as_raw_fd(),
                secret.as_raw_fd(),
            ],
        )?;
        Ok(Worker {
            channel: self.channel(control)?,
            child,
            eof: None,
        })
    }

    fn accept(&mut self, tcp: TcpStream) -> Result<()> {
        ensure!(self.read_errors == 0, "console unavailable for admission");
        super::set_keepalive(&tcp)?;
        let peer = tcp.peer_addr()?;
        let (ticket, actions) = match self.core.admit(peer, Instant::now()) {
            Ok(admission) => admission,
            Err(Reject::Guard(decision)) => {
                crate::auth_guard::audit_reject(peer.ip(), decision);
                return Ok(());
            }
            Err(_) => return Ok(()),
        };
        self.actions(actions);
        let conn_id = ticket.conn_id;
        let result = (|| {
            let worker = if ticket.role == PeerRole::PreloginWorker {
                Some(self.worker()?)
            } else {
                None
            };
            let channel = match &worker {
                Some(w) => &w.channel,
                None => &self.peer.as_ref().context("agent gone")?.channel,
            };
            let token = channel.token;
            // SCM_RIGHTS duplicates the open socket description. Retain the
            // original here for shutdown even after a peer stops responding.
            channel.send(
                BrokerToPeer::AcceptConn { conn_id, peer },
                &[tcp.as_raw_fd()],
            )?;
            tracing::info!(target: "macrdp::audit", event = "accept", conn_id, src_ip = %peer.ip(),
                src_port = peer.port(), role = ?ticket.role);
            self.connections.insert(
                conn_id,
                Connection {
                    ticket,
                    peer,
                    verdict_received: false,
                    token,
                    tcp,
                    worker,
                    bridge: None,
                },
            );
            Ok(())
        })();
        if result.is_err() {
            let actions = self
                .core
                .session_closed(ticket, conn_id, true, Instant::now());
            self.actions(actions);
        }
        result
    }

    fn grant(&mut self, conn_id: u64) -> Result<()> {
        ensure!(self.read_errors == 0, "console unavailable for bridge");
        let c = self
            .connections
            .get_mut(&conn_id)
            .context("missing connection")?;
        let helper = &self.peer.as_ref().context("helper gone")?.channel;
        let worker = &c.worker.as_ref().context("worker gone")?.channel;
        let (a, b) = UnixStream::pair()?;
        let pair = c.bridge.insert([a, b]);
        for (channel, fd) in [helper, worker].into_iter().zip(pair) {
            channel.send(BrokerToPeer::AttachBridge { conn_id }, &[fd.as_raw_fd()])?;
        }
        Ok(())
    }

    fn close(&mut self, id: u64, errored: bool) {
        if let Some(c) = self.connections.get(&id) {
            let actions = self
                .core
                .session_closed(c.ticket, id, errored, Instant::now());
            self.actions(actions);
        }
    }

    fn event(&mut self, event: Event) -> Result<()> {
        let now = Instant::now();
        match event {
            Event::Hello(socket, role, pid, asid) => self.register(socket, role, pid, asid)?,
            Event::Closed(token) => {
                if let Some(p) = self.peer.as_ref().filter(|p| p.channel.token == token) {
                    let actions = self.core.peer_exited(p.generation, p.pid, now);
                    self.peer = None;
                    self.actions(actions);
                } else if let Some(c) = self.connections.values_mut().find(|c| c.token == token) {
                    if let Some(w) = &mut c.worker {
                        w.eof = Some(now);
                    }
                }
            }
            Event::Message(token, msg) => {
                if let Err(e) = self.message(token, msg, now) {
                    if self.peer.as_ref().is_some_and(|p| p.channel.token == token) {
                        self.event(Event::Closed(token))?;
                    } else if let Some(c) = self.connections.values().find(|c| c.token == token) {
                        self.close(c.ticket.conn_id, true);
                    } else {
                        // Queued before this channel was revoked.
                        return Ok(());
                    }
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    fn message(&mut self, token: u64, msg: PeerToBroker, now: Instant) -> Result<()> {
        if let Some(p) = self.peer.as_mut().filter(|p| p.channel.token == token) {
            match msg {
                PeerToBroker::SessionClosed { conn_id, .. } => {
                    if let Some(i) = p.retired.iter().position(|&(id, _)| id == conn_id) {
                        p.retired.remove(i);
                        return Ok(());
                    }
                }
                PeerToBroker::AuthVerdict { conn_id, .. } => {
                    if let Some((_, pending)) = p.retired.iter_mut().find(|(id, _)| *id == conn_id)
                    {
                        ensure!(std::mem::take(pending), "duplicate late verdict");
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
        match msg {
            PeerToBroker::AuthVerdict { conn_id, outcome } => {
                let c = self
                    .connections
                    .get_mut(&conn_id)
                    .filter(|c| c.token == token)
                    .context("verdict for unknown connection")?;
                ensure!(!c.verdict_received, "duplicate verdict");
                c.verdict_received = true;
                tracing::info!(target: "macrdp::audit", event = "auth", conn_id,
                    src_ip = %c.peer.ip(), src_port = c.peer.port(), role = ?c.ticket.role, ?outcome);
                if outcome == VerdictOutcome::Accepted && self.read_errors != 0 {
                    self.close(conn_id, true);
                } else {
                    let actions = self.core.verdict(c.ticket, conn_id, outcome, now);
                    self.actions(actions);
                }
            }
            PeerToBroker::SessionClosed { conn_id, errored } => {
                ensure!(
                    self.connections
                        .get(&conn_id)
                        .is_some_and(|c| c.token == token),
                    "close for unknown connection"
                );
                self.close(conn_id, errored);
                if let Some(p) = &mut self.peer {
                    p.retired.retain(|&(id, _)| id != conn_id);
                }
            }
            PeerToBroker::HelperReady { width, height } => {
                ensure!(
                    self.peer.as_ref().is_some_and(|p| {
                        p.channel.token == token
                            && p.role == PeerRole::LoginWindowHelper
                            && p.size.is_none()
                    }),
                    "unexpected helper ready"
                );
                self.refresh();
                ensure!(self.read_errors == 0, "console unavailable for helper");
                let p = self.peer.as_mut().context("helper revoked")?;
                ensure!(
                    (200..=4096).contains(&width)
                        && (200..=2160).contains(&height)
                        && usize::from(width) * usize::from(height) * 4
                            <= super::bridge::MAX_FRAME_BYTES,
                    "invalid helper dimensions"
                );
                let actions = self
                    .core
                    .register(p.generation, p.role, p.pid, p.asid)
                    .context("helper console mismatch")?;
                p.size = Some((width, height));
                self.actions(actions);
            }
            PeerToBroker::HelperError { .. } => {
                let p = self
                    .peer
                    .as_ref()
                    .filter(|p| p.channel.token == token && p.role == PeerRole::LoginWindowHelper)
                    .context("unexpected helper error")?;
                tracing::warn!("LoginWindow helper failed");
                let actions = self.core.helper_error(p.generation, now);
                self.actions(actions);
                self.peer = None;
            }
            PeerToBroker::Hello { .. } => bail!("duplicate Hello"),
        }
        Ok(())
    }

    fn tick(&mut self) {
        let now = Instant::now();
        if self.peer.as_ref().is_some_and(|p| {
            p.role == PeerRole::LoginWindowHelper && p.size.is_none() && now >= p.ready_deadline
        }) {
            self.peer = None;
        }
        // EOF and process exit can race. Drain all verdicts before counting
        // a confirmed abnormal exit, never count a broker-initiated kill.
        let mut closed = Vec::new();
        for c in self.connections.values_mut() {
            let Some(w) = &mut c.worker else { continue };
            let Some(eof) = w.eof else { continue };
            match w.child.wait(libc::WNOHANG) {
                Ok(Some(status)) => closed.push((c.ticket, status != 0)),
                _ if now.duration_since(eof) > Duration::from_millis(250) => {
                    closed.push((c.ticket, false))
                }
                _ => {}
            }
        }
        for (ticket, crashed) in closed {
            if crashed {
                let actions = self.core.worker_crashed(ticket, now);
                self.actions(actions);
            } else {
                self.close(ticket.conn_id, false);
            }
        }
        let actions = self.core.tick(now);
        self.actions(actions);
    }

    fn reload_credential(&mut self) {
        // Fresh opens on each admission. Invalidate all outstanding copies
        // (including handshakes) on both rotation and revocation.
        if matches!(self.core.state(), State::LoginWindow { .. }) {
            for id in self.connections.keys().copied().collect::<Vec<_>>() {
                self.close(id, false);
            }
        }
        if let Err(e) = cred::read(&self.cfg.prelogin_cred_file) {
            eprintln!("pre-login credential unavailable: {e:#}");
        }
    }
}

pub fn run(path: &Path) -> Result<()> {
    ensure!(unsafe { libc::geteuid() } == 0, "broker requires root");
    let cfg = PreloginConfig::load_checked(path)?;
    config::verify_root_owned_dir(&cfg.log_dir)?;
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(io::stderr)
        .with_max_level(tracing::Level::INFO)
        .try_init()
        .map_err(|e| anyhow::anyhow!("broker tracing: {e}"))?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(serve(path, cfg))
}

async fn serve(path: &Path, cfg: PreloginConfig) -> Result<()> {
    let tcp = TcpListener::bind(cfg.bind).await?;
    let (listener, _guard) = listen(cfg.authorized_uid)?;
    watch_console()?;
    let (broker, rx) = new_broker(path, cfg);
    serve_loop(broker, rx, tcp, listener, authenticate).await
}

fn new_broker(path: &Path, cfg: PreloginConfig) -> (Broker<'_>, mpsc::Receiver<Event>) {
    let (tx, rx) = mpsc::channel(32);
    let broker = Broker {
        core: BrokerCore::new(&cfg),
        cfg,
        path,
        peer: None,
        console: Default::default(),
        read_errors: 0,
        next_token: 0,
        connections: BTreeMap::new(),
        awake: None,
        tx,
    };
    (broker, rx)
}

async fn serve_loop(
    mut broker: Broker<'_>,
    mut rx: mpsc::Receiver<Event>,
    tcp: TcpListener,
    listener: UnixListener,
    authenticate: fn(UnixStream, u32, mpsc::Sender<Event>) -> Result<()>,
) -> Result<()> {
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut hup = signal(SignalKind::hangup())?;
    let root = Arc::new(Semaphore::new(1));
    let aqua = Arc::new(Semaphore::new(3));
    let mut backstop = tokio::time::interval(Duration::from_secs(1));
    let mut deadlines = tokio::time::interval(Duration::from_millis(50));
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = interrupt.recv() => break,
            _ = hup.recv() => broker.reload_credential(),
            _ = CONSOLE.notified() => broker.refresh(),
            _ = backstop.tick() => broker.refresh(),
            _ = deadlines.tick() => broker.tick(),
            Some(event) = rx.recv() => {
                if let Err(e) = broker.event(event) {
                    eprintln!("broker peer: {e:#}");
                }
            }
            accepted = listener.accept() => {
                let socket = match accepted {
                    Ok((socket,_)) => socket,
                    Err(e) => { accept_error(e).await; continue; }
                };
                let Ok(uid) = peer_uid(socket.as_raw_fd()) else { continue };
                let permits = if uid == 0 { &root } else { &aqua };
                let Ok(permit) = permits.clone().try_acquire_owned() else {continue};
                let tx = broker.tx.clone();
                let uid = if uid == 0 { 0 } else { broker.cfg.authorized_uid };
                let setup = socket.into_std().and_then(|socket| {
                    socket.set_nonblocking(false)?;
                    std::thread::Builder::new().name("peer-auth".into()).spawn(move || {
                        let _permit = permit;
                        if let Err(e) = authenticate(socket, uid, tx) {
                            eprintln!("refused broker peer: {e:#}");
                        }
                    })
                });
                if let Err(e) = setup { eprintln!("broker peer setup: {e}"); }
            }
            accepted = tcp.accept() => {
                let stream = match accepted {
                    Ok((stream,_)) => stream,
                    Err(e) => { accept_error(e).await; continue; }
                };
                if let Err(e) = stream.into_std().map_err(anyhow::Error::from).and_then(|tcp| broker.accept(tcp)) {
                    eprintln!("broker admission: {e:#}");
                }
            }
        }
    }
    broker.revoke(broker.core.generation(), "broker stopped".into());
    Ok(())
}

async fn accept_error(e: io::Error) {
    eprintln!("broker accept: {e}");
    if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

static CONSOLE: Notify = Notify::const_new();
fn watch_console() -> Result<()> {
    use core_foundation::{
        array::{CFArray, CFArrayRef},
        base::{CFType, CFTypeRef, TCFType},
        runloop::{kCFRunLoopDefaultMode, CFRunLoop, CFRunLoopSource, CFRunLoopSourceRef},
        string::{CFString, CFStringRef},
    };
    #[link(name = "SystemConfiguration", kind = "framework")]
    extern "C" {
        fn SCDynamicStoreCreate(
            alloc: CFTypeRef,
            name: CFStringRef,
            callback: extern "C" fn(CFTypeRef, CFArrayRef, *mut libc::c_void),
            context: *mut libc::c_void,
        ) -> CFTypeRef;
        fn SCDynamicStoreSetNotificationKeys(
            store: CFTypeRef,
            keys: CFArrayRef,
            patterns: CFArrayRef,
        ) -> u8;
        fn SCDynamicStoreCreateRunLoopSource(
            alloc: CFTypeRef,
            store: CFTypeRef,
            order: isize,
        ) -> CFRunLoopSourceRef;
    }
    extern "C" fn changed(_: CFTypeRef, _: CFArrayRef, _: *mut libc::c_void) {
        CONSOLE.notify_one();
    }
    std::thread::Builder::new()
        .name("console-watch".into())
        .spawn(|| {
            // SAFETY: callbacks have no borrowed context. Keep the store and
            // source alive for this run loop's lifetime. Polling remains active
            // if configd is unavailable during startup.
            unsafe {
                let store = SCDynamicStoreCreate(
                    ptr::null(),
                    CFString::new("macrdp").as_concrete_TypeRef(),
                    changed,
                    ptr::null_mut(),
                );
                if store.is_null() {
                    return;
                }
                let store = CFType::wrap_under_create_rule(store);
                let keys = CFArray::from_CFTypes(&[CFString::new("State:/Users/ConsoleUser")]);
                if SCDynamicStoreSetNotificationKeys(
                    store.as_CFTypeRef(),
                    keys.as_concrete_TypeRef(),
                    ptr::null(),
                ) == 0
                {
                    return;
                }
                let source =
                    SCDynamicStoreCreateRunLoopSource(ptr::null(), store.as_CFTypeRef(), 0);
                if source.is_null() {
                    return;
                }
                let source = CFRunLoopSource::wrap_under_create_rule(source);
                CFRunLoop::get_current().add_source(&source, kCFRunLoopDefaultMode);
                CFRunLoop::run_current();
            }
        })?;
    Ok(())
}

// Drive the production select loop with a simulated LoginWindow and a retained
// TCP connection. Only the privileged peer identity check is substituted.
#[cfg(test)]
pub(super) async fn exercise_reload(
    listener: UnixListener,
    path: &Path,
    tcp: TcpListener,
    client: tokio::net::TcpStream,
) -> Result<()> {
    use super::state::{ConsoleSession, ConsoleSnapshot};
    use tokio::io::AsyncReadExt;
    let mut cfg = PreloginConfig::parse(config::CONFIG)?;
    cfg.prelogin_cred_file = path.with_file_name("missing.cred");
    let (mut broker, rx) = new_broker(path, cfg);
    broker.console.fixture = Some(ConsoleSnapshot {
        on_console_sessions: vec![ConsoleSession {
            uid: Some(88),
            uuid: None,
            login_done: false,
            audit_session_id: Some(1),
        }],
    });
    broker.refresh();
    broker
        .core
        .register(broker.core.generation(), PeerRole::LoginWindowHelper, 42, 1)
        .unwrap();
    let (stream, addr) = tcp.accept().await?;
    let (ticket, _) = broker.core.admit(addr, Instant::now()).unwrap();
    broker.connections.insert(
        ticket.conn_id,
        Connection {
            ticket,
            peer: addr,
            verdict_received: false,
            token: 10,
            tcp: stream.into_std()?,
            worker: None,
            bridge: None,
        },
    );
    let drive = serve_loop(broker, rx, tcp, listener, |socket, _, tx| {
        receive_hello(socket, PeerRole::LoginWindowHelper, 42, 1, tx)
    });
    let check = async {
        let mut client = client;
        let control = UnixStream::connect(path)?;
        control.set_read_timeout(Some(Duration::from_secs(3)))?;
        ipc::send_msg_with_fds(
            &control,
            &PeerToBroker::Hello {
                role: PeerRole::LoginWindowHelper,
                version: PROTOCOL_VERSION,
            },
            &[],
        )?;
        let control = tokio::task::spawn_blocking(move || {
            let (msg, _) = ipc::recv_msg_with_fds::<BrokerToPeer>(&control)?;
            ensure!(
                matches!(msg, BrokerToPeer::Welcome { .. }),
                "missing Welcome"
            );
            anyhow::Ok(control)
        })
        .await??;
        assert_eq!(
            client.try_read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        // Welcome proves that the signal handler was installed by serve_loop.
        assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
        assert_eq!(client.read(&mut [0]).await?, 0);
        drop(control);
        anyhow::Ok(())
    };
    tokio::select! {
        r = drive => { r?; bail!("broker stopped during reload") }
        r = check => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prelogin::state::{ConsoleSession, ConsoleSnapshot, VerdictOutcome};
    use std::io::{Read, Write};

    #[test]
    fn snapshot_errors_have_a_bounded_grace_and_success_resets_it() -> Result<()> {
        let (mut broker, _rx) =
            new_broker(Path::new("unused"), PreloginConfig::parse(config::CONFIG)?);
        let snapshot = ConsoleSnapshot {
            on_console_sessions: vec![ConsoleSession {
                uid: Some(501),
                uuid: Some(broker.cfg.authorized_uuid.clone()),
                login_done: true,
                audit_session_id: Some(1),
            }],
        };
        broker.apply_snapshot(Ok(snapshot.clone()));
        broker
            .core
            .register(broker.core.generation(), PeerRole::AquaAgent, 1, 1)
            .unwrap();
        for _ in 0..2 {
            broker.apply_snapshot(Ok(snapshot.clone()));
            for _ in 0..3 {
                broker.apply_snapshot(Err(anyhow::anyhow!("configd")));
                assert!(matches!(
                    broker.core.state(),
                    State::AuthorizedConsole { .. }
                ));
            }
        }
        broker.apply_snapshot(Err(anyhow::anyhow!("configd")));
        assert!(matches!(broker.core.state(), State::Closed { .. }));
        broker.apply_snapshot(Ok(snapshot));
        broker.apply_snapshot(Ok(ConsoleSnapshot::default()));
        assert!(matches!(broker.core.state(), State::Closed { .. }));
        Ok(())
    }

    #[test]
    fn admission_requires_fresh_console_and_unknown_ids_disconnect_aqua() -> Result<()> {
        let (mut broker, _rx) =
            new_broker(Path::new("unused"), PreloginConfig::parse(config::CONFIG)?);
        let snapshot = ConsoleSnapshot {
            on_console_sessions: vec![ConsoleSession {
                uid: Some(501),
                uuid: Some(broker.cfg.authorized_uuid.clone()),
                login_done: true,
                audit_session_id: Some(1),
            }],
        };
        broker.apply_snapshot(Ok(snapshot.clone()));
        let generation = broker.core.generation();
        broker
            .core
            .register(generation, PeerRole::AquaAgent, 42, 1)
            .unwrap();
        let (socket, mut aqua) = UnixStream::pair()?;
        aqua.set_read_timeout(Some(Duration::from_secs(2)))?;
        broker.peer = Some(Peer {
            channel: Control { token: 1, socket },
            pid: 42,
            asid: 1,
            retired: VecDeque::new(),
            role: PeerRole::AquaAgent,
            generation,
            size: None,
            ready_deadline: Instant::now(),
        });
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let mut client = TcpStream::connect(listener.local_addr()?)?;
        client.set_read_timeout(Some(Duration::from_secs(2)))?;
        broker.apply_snapshot(Err(anyhow::anyhow!("configd")));
        assert!(broker.accept(listener.accept()?.0).is_err());
        assert!(broker.connections.is_empty());
        assert_eq!(client.read(&mut [0])?, 0);

        broker.apply_snapshot(Ok(snapshot));
        let _client = TcpStream::connect(listener.local_addr()?)?;
        broker.accept(listener.accept()?.0)?;
        let (BrokerToPeer::AcceptConn { conn_id, .. }, _) = ipc::recv_msg_with_fds(&aqua)? else {
            bail!("expected admission after recovery")
        };
        broker.event(Event::Message(
            1,
            PeerToBroker::AuthVerdict {
                conn_id,
                outcome: VerdictOutcome::Refused,
            },
        ))?;
        // IronRDP can issue a final close after a failed handshake.
        let closed = |conn_id| {
            Event::Message(
                1,
                PeerToBroker::SessionClosed {
                    conn_id,
                    errored: false,
                },
            )
        };
        broker.event(closed(conn_id))?;
        assert!(broker.peer.is_some());
        assert!(broker.event(closed(conn_id + 1)).is_err());
        assert!(broker.peer.is_none());
        assert_eq!(aqua.read(&mut [0])?, 0);
        Ok(())
    }

    #[test]
    fn spawn_inherits_only_explicit_descriptors_and_environment() -> Result<()> {
        let (mut rx, tx) = UnixStream::pair()?;
        rx.set_read_timeout(Some(Duration::from_secs(3)))?;
        let (mut source, sink) = UnixStream::pair()?;
        source.write_all(b"abcd")?;
        source.shutdown(Shutdown::Write)?;
        // Deliberately create an inheritable descriptor outside the target
        // range. Without CLOEXEC_DEFAULT it would leak through exec.
        let raw = unsafe { libc::fcntl(sink.as_raw_fd(), libc::F_DUPFD, 100) };
        ensure!(raw >= 100, "could not duplicate test descriptor");
        let ambient = unsafe { OwnedFd::from_raw_fd(raw) };
        let script = format!(
            r#"test ! -e /dev/fd/{raw} || exit 1
            test "$HOME" = /var/empty && test "$PATH" = /usr/bin:/bin && test "$RUST_LOG" = info || exit 2
            for i in 3 4 5 6; do test -e /dev/fd/$i || exit 3; done
            test /dev/fd/2 -ef /dev/null || exit 4
            cat <&6"#
        );
        let mut child = spawn(
            &["/bin/sh".as_ref(), "-c".as_ref(), script.as_ref()],
            Some(tx.as_raw_fd()),
            None,
            &[sink.as_raw_fd(); 4],
        )?;
        drop(ambient);
        drop(tx);
        let mut bytes = Vec::new();
        rx.read_to_end(&mut bytes)?;
        assert_eq!(child.wait(0)?, Some(0));
        assert_eq!(bytes, b"abcd");
        Ok(())
    }

    #[test]
    fn transition_cuts_tcp_and_both_bridge_ends_even_if_revoke_is_ignored() -> Result<()> {
        let cfg = PreloginConfig::parse(config::CONFIG)?;
        let mut core = BrokerCore::new(&cfg);
        let now = Instant::now();
        core.console_changed(
            ConsoleSnapshot {
                on_console_sessions: vec![ConsoleSession {
                    uid: Some(88),
                    uuid: None,
                    login_done: false,
                    audit_session_id: Some(1),
                }],
            },
            now,
        );
        let generation = core.generation();
        core.register(generation, PeerRole::LoginWindowHelper, 42, 1)
            .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let mut client = TcpStream::connect(listener.local_addr()?)?;
        let (tcp, peer) = listener.accept()?;
        let _duplicate = tcp.try_clone()?;
        let (ticket, _) = core.admit(peer, now).unwrap();
        let conn_id = ticket.conn_id;
        let (helper, h) = UnixStream::pair()?;
        let (worker, w) = UnixStream::pair()?;
        let child = spawn(&["/bin/sleep".as_ref(), "10".as_ref()], None, None, &[])?;
        let pid = child.0;
        let (tx, _rx) = mpsc::channel(8);
        let mut broker = Broker {
            cfg,
            core,
            path: Path::new("unused"),
            console: Default::default(),
            read_errors: 0,
            next_token: 2,
            awake: None,
            tx,
            peer: Some(Peer {
                channel: Control {
                    token: 1,
                    socket: h,
                },
                pid: 42,
                asid: 1,
                retired: VecDeque::new(),
                role: PeerRole::LoginWindowHelper,
                generation,
                size: Some((256, 256)),
                ready_deadline: now,
            }),
            connections: BTreeMap::from([(
                conn_id,
                Connection {
                    ticket,
                    peer,
                    verdict_received: false,
                    token: 2,
                    tcp,
                    bridge: None,
                    worker: Some(Worker {
                        channel: Control {
                            token: 2,
                            socket: w,
                        },
                        child,
                        eof: None,
                    }),
                },
            )]),
        };
        let verdict = |token| {
            Event::Message(
                token,
                PeerToBroker::AuthVerdict {
                    conn_id,
                    outcome: VerdictOutcome::Accepted,
                },
            )
        };
        broker.apply_snapshot(Err(anyhow::anyhow!("configd")));
        assert!(broker.grant(conn_id).is_err());
        broker.apply_snapshot(Ok(ConsoleSnapshot {
            on_console_sessions: vec![ConsoleSession {
                uid: Some(88),
                uuid: None,
                login_done: false,
                audit_session_id: Some(1),
            }],
        }));
        assert!(broker.connections[&conn_id].bridge.is_none());
        broker.event(verdict(2))?;
        let receive = |socket: &UnixStream| -> Result<UnixStream> {
            socket.set_read_timeout(Some(Duration::from_secs(2)))?;
            let (msg, mut fds) = ipc::recv_msg_with_fds::<BrokerToPeer>(socket)?;
            assert_eq!(msg, BrokerToPeer::AttachBridge { conn_id });
            let end = UnixStream::from(fds.remove(0));
            end.set_read_timeout(Some(Duration::from_secs(2)))?;
            Ok(end)
        };
        let (mut a, mut b) = (receive(&helper)?, receive(&worker)?);
        a.write_all(b"x")?;
        b.read_exact(&mut [0])?;
        // Both queues contain sensitive data at the instant of revocation.
        a.write_all(b"frame")?;
        b.write_all(b"input")?;
        let actions = broker
            .core
            .console_changed(ConsoleSnapshot::default(), Instant::now());
        broker.actions(actions);
        client.set_read_timeout(Some(Duration::from_secs(2)))?;
        assert_eq!(client.read(&mut [0])?, 0);
        // Darwin can acknowledge and discard writes to a disconnected
        // socketpair. Neither recipient may read queued or new data.
        let _ = a.write_all(b"x");
        let _ = b.write_all(b"y");
        for end in [&mut a, &mut b] {
            assert_eq!(end.read(&mut [0])?, 0);
        }
        assert_eq!(
            unsafe { libc::waitpid(pid, ptr::null_mut(), libc::WNOHANG) },
            -1
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
        Ok(())
    }
}
