//! Authenticated control channel shared by the desktop and one-shot worker.
//! recvmsg is blocking and framing isn't cancel-safe. Only the reader thread
//! touches it. IronRDP may freely cancel accept() between complete messages.
use std::fs::File;
use std::io::{self, Read};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use ironrdp_server::{
    ConnectionHandler, ConnectionSource, IncomingConnection, PostConnectionAction, ServerError,
    TransportTls,
};
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

use super::ipc::{self, BrokerToPeer, PeerRole, PeerToBroker, VerdictOutcome};
use super::PROTOCOL_VERSION;

pub(super) fn hello(path: &Path, role: PeerRole) -> Result<(UnixStream, String, Vec<OwnedFd>)> {
    let socket = UnixStream::connect(path)?;
    ipc::verify_peer_matches_self(socket.as_raw_fd(), 0)?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    ipc::send_msg_with_fds(
        &socket,
        &PeerToBroker::Hello {
            role,
            version: PROTOCOL_VERSION,
            manager_name: None,
        },
        &[],
    )?;
    let (BrokerToPeer::Welcome { prelogin_user, .. }, fds) = ipc::recv_msg_with_fds(&socket)?
    else {
        bail!("broker refused registration")
    };
    socket.set_read_timeout(None)?;
    Ok((socket, prelogin_user, fds))
}

pub(super) fn pem(fd: OwnedFd) -> Result<Zeroizing<Vec<u8>>> {
    ipc::expect_fd_kind(fd.as_raw_fd(), ipc::ExpectedFdKind::RegularFile)?;
    let file = File::from(fd);
    let n = file.metadata()?.len();
    ensure!((1..=1024 * 1024).contains(&n), "invalid PEM length");
    let mut bytes = Zeroizing::new(vec![0; n as usize]);
    (&file).read_exact(&mut bytes)?;
    Ok(bytes)
}

struct Active {
    id: u64,
    peer: SocketAddr,
    authenticated: bool,
}

struct Channel {
    control: UnixStream,
    worker: bool,
    active: Mutex<Option<Active>>,
}

impl Channel {
    fn report(&self, message: PeerToBroker) {
        if ipc::send_msg_with_fds(&self.control, &message, &[]).is_err() {
            let _ = self.control.shutdown(Shutdown::Both);
        }
    }
}

pub struct BrokerSource {
    channel: Arc<Channel>,
    incoming: mpsc::Receiver<(u64, SocketAddr, TcpStream)>,
    closed: watch::Receiver<bool>,
    bridge: Option<oneshot::Receiver<UnixStream>>,
}

impl Drop for BrokerSource {
    fn drop(&mut self) {
        let _ = self.channel.control.shutdown(Shutdown::Both);
    }
}

impl BrokerSource {
    pub fn connect_aqua(path: &Path) -> Result<(Self, crate::TlsMaterial, String)> {
        let (control, user, fds) = hello(path, PeerRole::AquaAgent)?;
        let [cert, key]: [OwnedFd; 2] = fds
            .try_into()
            .map_err(|_| anyhow::anyhow!("missing broker TLS material"))?;
        let tls = crate::make_tls_acceptor_from_pem_bytes(&pem(cert)?, &pem(key)?)?;
        Ok((Self::start(control, false)?, tls, user))
    }

    pub fn from_worker_fd(control_fd: OwnedFd) -> Result<Self> {
        ipc::expect_fd_kind(control_fd.as_raw_fd(), ipc::ExpectedFdKind::Socket)?;
        Self::start(control_fd.into(), true)
    }

    fn start(control: UnixStream, worker: bool) -> Result<Self> {
        control.set_write_timeout(Some(Duration::from_secs(2)))?;
        let channel = Arc::new(Channel {
            control,
            worker,
            active: Mutex::new(None),
        });
        let reader = channel.clone();
        let (tx, incoming) = mpsc::channel(4);
        let (done, closed) = watch::channel(false);
        let (bridge_tx, bridge) = oneshot::channel();
        std::thread::Builder::new()
            .name("broker-control".into())
            .spawn(move || {
                let mut grant = worker.then_some(bridge_tx);
                while let Ok((msg, mut fds)) =
                    ipc::recv_msg_with_fds::<BrokerToPeer>(&reader.control)
                {
                    match msg {
                        BrokerToPeer::AcceptConn { conn_id, peer } => {
                            let tcp = TcpStream::from(fds.remove(0));
                            if tcp.peer_addr().ok() != Some(peer)
                                || tx.try_send((conn_id, peer, tcp)).is_err()
                            {
                                break;
                            }
                        }
                        BrokerToPeer::AttachBridge { conn_id } => {
                            let Some(sender) = grant.take() else { break };
                            if !reader
                                .active
                                .lock()
                                .unwrap()
                                .as_ref()
                                .is_some_and(|a| a.id == conn_id && a.authenticated)
                                || sender.send(fds.remove(0).into()).is_err()
                            {
                                break;
                            }
                        }
                        BrokerToPeer::Revoke { .. } | BrokerToPeer::Welcome { .. } => break,
                    }
                }
                let _ = done.send(true);
            })?;
        Ok(Self {
            channel,
            incoming,
            closed,
            bridge: worker.then_some(bridge),
        })
    }

    pub fn hook(&self) -> BrokerVerdictHook {
        BrokerVerdictHook(self.channel.clone())
    }
    pub(super) fn take_bridge(&mut self) -> Result<oneshot::Receiver<UnixStream>> {
        self.bridge.take().context("no worker bridge")
    }

    pub async fn serve(
        &mut self,
        server: &mut ironrdp_server::RdpServer,
    ) -> ironrdp_server::ServerResult<()> {
        // serve() alone can wait on server events after the source closes.
        let mut closed = self.closed.clone();
        tokio::select! {
            biased;
            _ = closed.wait_for(|done| *done) => Ok(()),
            result = server.serve(self) => result,
        }
    }
}

#[async_trait::async_trait]
impl ConnectionSource for BrokerSource {
    type Stream = tokio::net::TcpStream;
    async fn accept(&mut self) -> io::Result<Option<IncomingConnection<Self::Stream>>> {
        while let Some((id, peer, socket)) = self.incoming.recv().await {
            let mut active = self.channel.active.lock().unwrap();
            if active.is_some() {
                // Reject policy polls accept even during the first handshake.
                self.channel.report(PeerToBroker::SessionClosed {
                    conn_id: id,
                    errored: false,
                });
                continue;
            }
            socket.set_nonblocking(true)?;
            socket.set_nodelay(true)?;
            let local = socket.local_addr()?;
            let tcp = tokio::net::TcpStream::from_std(socket)?;
            *active = Some(Active {
                id,
                peer,
                authenticated: false,
            });
            return Ok(Some(
                IncomingConnection::new(tcp, TransportTls::Managed, Some(peer))
                    .with_local_addr(local),
            ));
        }
        Ok(None)
    }
}

pub struct BrokerVerdictHook(Arc<Channel>);
impl ConnectionHandler for BrokerVerdictHook {
    fn on_authenticated_from(
        &mut self,
        peer: Option<SocketAddr>,
        success: bool,
        _reason: Option<&str>,
    ) {
        // The pinned server passes None under Reject/Queue. Both have
        // exactly one serving connection, never a preempting candidate.
        let mut current = self.0.active.lock().unwrap();
        let Some(a) = current.as_mut() else { return };
        if peer.is_some_and(|p| p != a.peer) {
            return;
        }
        a.authenticated = success;
        self.0.report(PeerToBroker::AuthVerdict {
            conn_id: a.id,
            outcome: if success {
                VerdictOutcome::Accepted
            } else {
                VerdictOutcome::Refused
            },
            reason: (!success).then(|| "CredSSP refused".into()),
        });
    }
    fn on_disconnected(
        &mut self,
        peer: SocketAddr,
        _: Duration,
        error: Option<&ServerError>,
    ) -> PostConnectionAction {
        if let Some(a) = self.0.active.lock().unwrap().take_if(|a| a.peer == peer) {
            self.0.report(PeerToBroker::SessionClosed {
                conn_id: a.id,
                errored: error.is_some(),
            });
        }
        if self.0.worker {
            PostConnectionAction::Stop
        } else {
            PostConnectionAction::Continue
        }
    }
}
