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
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let client = TcpStream::connect(listener.local_addr()?).await?;
    let (server, peer) = listener.accept().await?;
    ipc::send_msg_with_fds(
        control,
        &BrokerToPeer::AcceptConn { conn_id, peer },
        &[server.as_raw_fd()],
    )?;
    Ok(client)
}

async fn receive(control: &UnixStream) -> Result<PeerToBroker> {
    let stream = control.try_clone()?;
    tokio::task::spawn_blocking(move || ipc::recv_msg_with_fds(&stream).map(|(msg, _)| msg)).await?
}

async fn exercise(name: &str, pass: &str, nla: bool) -> Result<()> {
    let local = tokio::task::LocalSet::new();
    tokio::time::timeout(
        Duration::from_secs(12),
        local.run_until(async {
            let (control, worker) = UnixStream::pair()?;
            control.set_read_timeout(Some(Duration::from_secs(5)))?;
            let source = BrokerSource::from_worker_fd(worker.into())?;
            let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
            let tls = crate::make_tls_acceptor_from_pem_bytes(
                pair.cert.pem().as_bytes(),
                pair.key_pair.serialize_pem().as_bytes(),
            )?;
            let task = tokio::task::spawn_local(super::worker::serve(
                source,
                tls,
                USER.into(),
                String::from(PASSWORD).into(),
                ironrdp_server::DesktopSize {
                    width: 256,
                    height: 256,
                },
            ));
            let client = forward(&control, 7).await?;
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
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let tls = crate::make_tls_acceptor_from_pem_bytes(
            pair.cert.pem().as_bytes(),
            pair.key_pair.serialize_pem().as_bytes(),
        )?;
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
