//! LoginWindow agent. Only the mutually authenticated daemon may attach
//! an anonymous bridge. The agent never handles network data or secrets.
#[cfg(not(target_os = "macos"))]
pub fn run() -> anyhow::Result<()> {
    anyhow::bail!("LoginWindow requires macOS")
}

#[cfg(target_os = "macos")]
pub use mac::run;

#[cfg(target_os = "macos")]
mod mac {
    use std::io::{self, Read, Write};
    use std::net::Shutdown;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::ptr;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use anyhow::{ensure, Context, Result};
    use core_foundation::base::{CFRelease, CFTypeRef};
    use core_graphics::display::CGDisplay;
    use core_graphics::geometry::CGPoint;
    use screencapturekit::cm::CMSampleBuffer;
    use screencapturekit::cv::CVPixelBufferLockFlags;
    use screencapturekit::prelude::{
        CMTime, PixelFormat, SCContentFilter, SCShareableContent, SCStream, SCStreamConfiguration,
        SCStreamOutputType,
    };
    use screencapturekit::stream::delegate_trait::ErrorHandler;
    use tokio::sync::{mpsc, Notify};
    use zeroize::Zeroize;

    use crate::prelogin::bridge::{clamp_point, HelperToWorker, WorkerToHelper, MAX_FRAME_BYTES};
    use crate::prelogin::ipc::{self, BrokerToPeer, PeerRole, PeerToBroker};
    use crate::prelogin::{broker_source, BROKER_SOCKET};

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGEventCreateKeyboardEvent(source: CFTypeRef, key: u16, down: bool) -> CFTypeRef;
        fn CGEventCreateMouseEvent(
            source: CFTypeRef,
            kind: u32,
            point: CGPoint,
            button: u32,
        ) -> CFTypeRef;
        fn CGEventCreateScrollWheelEvent2(
            source: CFTypeRef,
            units: u32,
            count: u32,
            y: i32,
            x: i32,
            z: i32,
        ) -> CFTypeRef;
        fn CGEventSetFlags(event: CFTypeRef, flags: u64);
        fn CGEventPost(tap: u32, event: CFTypeRef);
    }

    #[derive(Clone, Copy)]
    struct Screen {
        id: u32,
        width: u16,
        height: u16,
        points: (u16, u16),
    }
    impl Screen {
        fn main() -> Result<Self> {
            let display = CGDisplay::main();
            let size = display.bounds().size;
            let points = (size.width as u16, size.height as u16);
            // Bound the stream (and the RDP encoder's scan lines) on 4K/5K
            // displays. Scale back to logical display points only at injection.
            let scale = (3840.0 / size.width).min(2160.0 / size.height).min(1.0);
            let width = (size.width * scale) as u16 & !3;
            let height = (size.height * scale) as u16;
            ensure!(
                width >= 200
                    && height >= 200
                    && usize::from(width) * usize::from(height) * 4 <= MAX_FRAME_BYTES,
                "invalid display bounds"
            );
            Ok(Self {
                id: display.id,
                width,
                height,
                points,
            })
        }

        fn filter(self) -> Result<SCContentFilter> {
            ensure!(ipc::is_login_window_active(), "outside LoginWindow");
            let content = SCShareableContent::get()?;
            let display = content
                .displays()
                .into_iter()
                .find(|d| d.display_id() == self.id)
                .context("main display gone")?;
            let applications = content.applications();
            let allowed: Vec<_> = applications
                .iter()
                .filter(|app| {
                    matches!(
                        app.bundle_identifier().as_str(),
                        "com.apple.SecurityAgent" | "com.apple.loginwindow"
                    )
                })
                .collect();
            ensure!(
                !allowed.is_empty(),
                "no login applications, refusing capture"
            );
            Ok(SCContentFilter::create()
                .with_display(&display)
                .with_including_applications(&allowed, &[])
                .build())
        }

        fn point(self, x: u16, y: u16) -> CGPoint {
            let (x, y) = clamp_point(x, y, self.width, self.height);
            CGPoint::new(
                f64::from(x) * f64::from(self.points.0) / f64::from(self.width),
                f64::from(y) * f64::from(self.points.1) / f64::from(self.height),
            )
        }

        fn input(self, mut reader: InputReader) {
            let mut held = [false; 3];
            let mut point = self.point(0, 0);
            while let Ok(message) = WorkerToHelper::read_from(&mut reader) {
                if !ipc::is_login_window_active() {
                    break;
                }
                // SAFETY: NULL event sources are intentional. Creating a HID
                // system-state source can deadlock SkyLight at LoginWindow.
                // Each Create returns a retained object; post at kCGHIDEventTap.
                unsafe {
                    let event = match message {
                        WorkerToHelper::Stop => break,
                        WorkerToHelper::MouseMove { x, y } => {
                            let (kind, button) = match held.iter().position(|&down| down) {
                                Some(0) => (6, 0),
                                Some(1) => (7, 1),
                                Some(2) => (27, 2),
                                _ => (5, 0),
                            };
                            point = self.point(x, y);
                            CGEventCreateMouseEvent(ptr::null(), kind, point, button)
                        }
                        WorkerToHelper::MouseButton { button, down, x, y } => {
                            let kind = match (button, down) {
                                (0, true) => 1,
                                (0, false) => 2,
                                (1, true) => 3,
                                (1, false) => 4,
                                (2, true) => 25,
                                (2, false) => 26,
                                _ => break,
                            };
                            held[usize::from(button)] = down;
                            point = self.point(x, y);
                            CGEventCreateMouseEvent(ptr::null(), kind, point, button.into())
                        }
                        WorkerToHelper::MouseWheel { dx, dy } => CGEventCreateScrollWheelEvent2(
                            ptr::null(),
                            0,
                            2,
                            dy.into(),
                            dx.into(),
                            0,
                        ),
                        WorkerToHelper::KeyEvent {
                            keycode,
                            down,
                            flags,
                        } => {
                            let event = CGEventCreateKeyboardEvent(ptr::null(), keycode, down);
                            if !event.is_null() {
                                CGEventSetFlags(event, flags);
                            }
                            event
                        }
                    };
                    if event.is_null() {
                        break;
                    }
                    CGEventPost(0, event);
                    CFRelease(event);
                }
            }
            for (button, down) in (0_u32..).zip(held) {
                if !down || !ipc::is_login_window_active() {
                    continue;
                }
                let kind = match button {
                    0 => 2,
                    1 => 4,
                    _ => 26,
                };
                // SAFETY: same retained event and NULL source as above.
                unsafe {
                    let event = CGEventCreateMouseEvent(ptr::null(), kind, point, button);
                    if !event.is_null() {
                        CGEventPost(0, event);
                        CFRelease(event);
                    }
                }
            }
            let _ = reader.0.shutdown(Shutdown::Both);
        }

        fn frame(self, sample: CMSampleBuffer, seq: u64, writer: UnixStream) -> Result<()> {
            let Some(pixel) = sample.image_buffer() else {
                return Ok(());
            };
            let guard = pixel
                .lock(CVPixelBufferLockFlags::READ_ONLY)
                .map_err(|e| anyhow::anyhow!("pixel lock: {e}"))?;
            let (width, height) = (self.width, self.height);
            let row = usize::from(width) * 4;
            let stride = guard.bytes_per_row();
            ensure!(
                guard.width() == usize::from(width)
                    && guard.height() == usize::from(height)
                    && stride >= row
                    && guard.as_slice().len() >= stride * usize::from(height),
                "unexpected SCK buffer"
            );
            let mut bgra = Vec::with_capacity(row * usize::from(height));
            for line in guard
                .as_slice()
                .chunks_exact(stride)
                .take(usize::from(height))
            {
                bgra.extend_from_slice(&line[..row]);
            }
            drop(guard);
            let mut message = HelperToWorker::Frame {
                width,
                height,
                seq,
                bgra,
            };
            let result = if ipc::is_login_window_active() {
                let mut output = FrameWriter {
                    writer,
                    started: false,
                    deadline: Instant::now() + Duration::from_secs(3),
                };
                match message.write_to(&mut output) {
                    // Only a record with no bytes on the wire can be skipped.
                    Err(e)
                        if !output.started
                            && e.downcast_ref::<io::Error>().is_some_and(slow_write) =>
                    {
                        Ok(())
                    }
                    result => result,
                }
            } else {
                Err(anyhow::anyhow!("LoginWindow ended"))
            };
            let HelperToWorker::Frame { bgra, .. } = &mut message;
            bgra.zeroize();
            result
        }

        async fn capture(self, socket: UnixStream) -> Result<()> {
            match self.capture_session(socket).await {
                Err(e) if e.is::<io::Error>() => Ok(()),
                result => result,
            }
        }

        async fn capture_session(self, socket: UnixStream) -> Result<()> {
            // O_NONBLOCK is shared by both halves. Even a single large
            // blocking send can exceed a deadline if the reader trickles.
            socket.set_nonblocking(true)?;
            let reader = InputReader(socket.try_clone()?);
            let filter = self.filter()?;
            let config = SCStreamConfiguration::new()
                .with_width(self.width.into())
                .with_height(self.height.into())
                .with_pixel_format(PixelFormat::BGRA)
                .with_minimum_frame_interval(&CMTime::new(1, 10))
                .with_shows_cursor(false);
            let stopped = Arc::new(Notify::new());
            let errors = stopped.clone();
            let mut stream = SCStream::new_with_delegate(
                &filter,
                &config,
                ErrorHandler::new(move |_| errors.notify_one()),
            );
            // The callback never waits on the worker. One replaceable sample is
            // retained while a frame is being written, even on a slow transport.
            let latest = Arc::new(Mutex::new(None));
            let pending = latest.clone();
            stream
                .add_output_handler(
                    move |sample: CMSampleBuffer, _| {
                        // screencapturekit 2.1.0 returns None for frame_status()
                        // on macOS 26 (the attachment value is NSNumber, not a
                        // Swift SCFrameStatus); match src/capture.rs's is_none_or
                        // and require a pixel buffer so idle/blank samples never
                        // overwrite a pending frame.
                        if sample
                            .frame_status()
                            .is_none_or(|status| status.has_content())
                            && sample.image_buffer().is_some()
                        {
                            *pending.lock().unwrap() = Some(sample);
                        }
                    },
                    SCStreamOutputType::Screen,
                )
                .context("cannot install SCK output")?;
            stream.start_capture()?;
            let session = Session { socket, stream };
            let mut input = tokio::task::spawn_blocking(move || self.input(reader));
            let result = tokio::select! {
                result = &mut input => return Ok(result?),
                result = self.frames(&session, stopped, latest) => result,
            };
            let _ = session.socket.shutdown(Shutdown::Both);
            input.await?;
            result
        }

        async fn frames(
            self,
            session: &Session,
            stopped: Arc<Notify>,
            latest: Arc<Mutex<Option<CMSampleBuffer>>>,
        ) -> Result<()> {
            let mut interval = tokio::time::interval(Duration::from_millis(100));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut seq = 0;
            loop {
                tokio::select! {
                    _ = stopped.notified() => anyhow::bail!("SCK stopped"),
                    _ = interval.tick() => {}
                }
                ensure!(ipc::is_login_window_active(), "LoginWindow ended");
                let sample = latest.lock().unwrap().take();
                if let Some(sample) = sample {
                    seq += 1;
                    let writer = session.socket.try_clone()?;
                    tokio::task::spawn_blocking(move || self.frame(sample, seq, writer)).await??;
                }
            }
        }
    }

    fn wait_for(socket: &UnixStream, events: i16, timeout_ms: i32) -> io::Result<()> {
        let mut fd = libc::pollfd {
            fd: socket.as_raw_fd(),
            events,
            revents: 0,
        };
        // SAFETY: the borrowed socket and one pollfd live through the call.
        if unsafe { libc::poll(&mut fd, 1, timeout_ms) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    // Preserve read_exact semantics for fragmented input on a nonblocking socket.
    struct InputReader(UnixStream);
    impl Read for InputReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                match self.0.read(buf) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        wait_for(&self.0, libc::POLLIN, -1)?
                    }
                    result => return result,
                }
            }
        }
    }

    fn slow_write(e: &io::Error) -> bool {
        matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        )
    }

    // A timeout before the first byte can drop a frame. Once its header
    // starts, finish that record or the next header would become pixel data.
    // The sample mailbox coalesces intervening frames and shutdown wakes us.
    struct FrameWriter {
        writer: UnixStream,
        started: bool,
        deadline: Instant,
    }
    impl Write for FrameWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            loop {
                let remaining = self.deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "partial frame write timed out",
                    ));
                }
                match self.writer.write(buf) {
                    Err(e) if self.started && slow_write(&e) => {
                        wait_for(
                            &self.writer,
                            libc::POLLOUT,
                            remaining.as_millis().max(1) as i32,
                        )?;
                    }
                    Ok(n) => {
                        self.started |= n > 0;
                        return Ok(n);
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            self.writer.flush()
        }
    }

    #[test]
    fn fragmented_nonblocking_input_wakes_on_shutdown() -> io::Result<()> {
        let (socket, mut sender) = UnixStream::pair()?;
        socket.set_nonblocking(true)?;
        let mut input = InputReader(socket.try_clone()?);
        let thread = std::thread::spawn(move || {
            let mut buf = [0; 2];
            input.read_exact(&mut buf)?;
            assert_eq!(buf, [1, 2]);
            input.read(&mut buf)
        });
        sender.write_all(&[1])?;
        sender.write_all(&[2])?;
        sender.shutdown(Shutdown::Write)?;
        assert_eq!(thread.join().unwrap()?, 0);
        Ok(())
    }

    #[test]
    fn partial_write_deadline_is_fatal() -> io::Result<()> {
        let (writer, _stalled) = UnixStream::pair()?;
        writer.set_nonblocking(true)?;
        let mut output = FrameWriter {
            writer,
            started: false,
            deadline: Instant::now() + Duration::from_millis(100),
        };
        output.write_all(b"header")?;
        let error = output.write_all(&vec![0; 4 * 1024 * 1024]).unwrap_err();
        assert!(output.started);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "partial frame write timed out");
        Ok(())
    }

    struct Session {
        socket: UnixStream,
        stream: SCStream,
    }
    impl Drop for Session {
        fn drop(&mut self) {
            let _ = self.socket.shutdown(Shutdown::Both);
            let _ = self.stream.stop_capture();
        }
    }

    pub fn run() -> Result<()> {
        ensure!(unsafe { libc::geteuid() } == 0, "helper requires root");
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let (control, _, fds) = loop {
            match broker_source::hello(Path::new(BROKER_SOCKET), PeerRole::LoginWindowHelper) {
                Ok(hello) => break hello,
                Err(e)
                    if std::time::Instant::now() < deadline
                        && matches!(
                            e.downcast_ref::<io::Error>()
                                .and_then(io::Error::raw_os_error),
                            Some(libc::ENOENT | libc::ECONNREFUSED)
                        ) =>
                {
                    std::thread::sleep(Duration::from_millis(250));
                }
                Err(e) => return Err(e),
            }
        };
        ensure!(fds.is_empty(), "unexpected helper descriptors");
        if !core_graphics::access::ScreenCaptureAccess.preflight()
            || !crate::input::accessibility_access(false)
        {
            let message = "missing Screen Recording or Accessibility";
            ipc::send_msg_with_fds(
                &control,
                &PeerToBroker::HelperError {
                    code: "permissions".into(),
                    message: message.into(),
                },
                &[],
            )?;
            anyhow::bail!(message);
        }
        let screen = Screen::main()?;
        screen.filter()?;
        ipc::send_msg_with_fds(
            &control,
            &PeerToBroker::HelperReady {
                width: screen.width,
                height: screen.height,
            },
            &[],
        )?;
        let (tx, mut rx) = mpsc::channel(1);
        let reader = control.try_clone()?;
        std::thread::Builder::new()
            .name("helper-control".into())
            .spawn(move || {
                while let Ok((BrokerToPeer::AttachBridge { .. }, mut fds)) =
                    ipc::recv_msg_with_fds(&reader)
                {
                    if tx.blocking_send(UnixStream::from(fds.remove(0))).is_err() {
                        break;
                    }
                }
            })?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let mut term =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
                let mut pending = None;
                loop {
                    let bridge = if let Some(next) = pending.take() {
                        Some(next)
                    } else {
                        tokio::select! {
                            _ = term.recv() => break,
                            bridge = rx.recv() => bridge,
                        }
                    };
                    let Some(bridge) = bridge else { break };
                    // Dropping a future does not cancel spawn_blocking. Shut down
                    // every socket clone, then join input cleanup before reuse.
                    let shutdown = bridge.try_clone()?;
                    let capture = screen.capture(bridge);
                    tokio::pin!(capture);
                    let result = tokio::select! {
                        _ = term.recv() => break,
                        next = rx.recv() => {
                            let Some(next) = next else { break };
                            pending = Some(next);
                            let _ = shutdown.shutdown(Shutdown::Both);
                            capture.await
                        }
                        result = &mut capture => result,
                    };
                    if let Err(e) = result {
                        let fault = PeerToBroker::HelperError {
                            code: "capture".into(),
                            message: e.to_string(),
                        };
                        let _ = ipc::send_msg_with_fds(&control, &fault, &[]);
                        return Err(e);
                    }
                }
                Ok(())
            })
    }
}
