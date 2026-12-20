//! Direction-specific binary framing for a single authenticated socketpair.
//! All integers are big endian. Any framing error terminates the stream.
use std::io::{Read, Write};

use anyhow::{bail, ensure, Result};

use super::PROTOCOL_VERSION;

pub const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_ERROR: usize = 1024;
const HEADER: usize = 10;
const MAX_INPUT: usize = 64;
// CGEventFlags: alphaShift, shift, control, alternate, command.
const MODIFIERS: u64 = 0x1f << 16;

#[derive(Debug, PartialEq, Eq)]
pub enum HelperToWorker {
    Frame {
        width: u16,
        height: u16,
        seq: u64,
        bgra: Vec<u8>,
    },
    HelperStatus {
        screen_granted: bool,
        ax_granted: bool,
        width: u16,
        height: u16,
        error: Option<String>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum WorkerToHelper {
    MouseMove {
        x: u16,
        y: u16,
    },
    MouseButton {
        button: u8,
        down: bool,
        x: u16,
        y: u16,
    },
    MouseWheel {
        dx: i16,
        dy: i16,
    },
    KeyEvent {
        keycode: u16,
        down: bool,
        flags: u64,
    },
    Stop,
}

pub fn clamp_point(x: u16, y: u16, w: u16, h: u16) -> (u16, u16) {
    (x.min(w.saturating_sub(1)), y.min(h.saturating_sub(1)))
}

fn frame_len(w: u16, h: u16) -> Result<usize> {
    ensure!(
        (1..=4096).contains(&w) && (1..=2160).contains(&h),
        "invalid frame dimensions"
    );
    let n = usize::from(w) * usize::from(h) * 4;
    ensure!(n <= MAX_FRAME_BYTES, "frame too large");
    Ok(n)
}

fn header(w: &mut impl Write, op: u8, len: usize) -> Result<()> {
    w.write_all(b"MRDP")?;
    w.write_all(&[PROTOCOL_VERSION as u8, op])?;
    w.write_all(&u32::try_from(len)?.to_be_bytes())?;
    Ok(())
}

fn take<const N: usize>(r: &mut impl Read) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    r.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_header(r: &mut impl Read) -> Result<(u8, usize)> {
    ensure!(&take::<4>(r)? == b"MRDP", "invalid bridge magic");
    let [version, op] = take(r)?;
    ensure!(
        u32::from(version) == PROTOCOL_VERSION,
        "unknown bridge version"
    );
    Ok((op, u32::from_be_bytes(take(r)?) as usize))
}

fn boolean(b: u8) -> Result<bool> {
    match b {
        0 => Ok(false),
        1 => Ok(true),
        _ => bail!("invalid boolean"),
    }
}

impl HelperToWorker {
    pub fn write_to(&self, w: &mut impl Write) -> Result<()> {
        match self {
            Self::Frame {
                width,
                height,
                seq,
                bgra,
            } => {
                ensure!(
                    frame_len(*width, *height)? == bgra.len(),
                    "incorrect pixel count"
                );
                header(w, 1, 12 + bgra.len())?;
                w.write_all(&width.to_be_bytes())?;
                w.write_all(&height.to_be_bytes())?;
                w.write_all(&seq.to_be_bytes())?;
                w.write_all(bgra)?;
            }
            Self::HelperStatus {
                screen_granted,
                ax_granted,
                width,
                height,
                error,
            } => {
                let msg = error.as_deref().unwrap_or_default();
                ensure!(
                    msg.len() <= MAX_ERROR && *width <= 4096 && *height <= 2160,
                    "invalid helper status"
                );
                header(w, 2, 7 + msg.len())?;
                w.write_all(&[
                    *screen_granted as u8,
                    *ax_granted as u8,
                    error.is_some() as u8,
                ])?;
                w.write_all(&width.to_be_bytes())?;
                w.write_all(&height.to_be_bytes())?;
                w.write_all(msg.as_bytes())?;
            }
        }
        Ok(())
    }

    pub fn read_from(r: &mut impl Read) -> Result<Self> {
        match read_header(r)? {
            (1, n) if (12..=12 + MAX_FRAME_BYTES).contains(&n) => {
                let width = u16::from_be_bytes(take(r)?);
                let height = u16::from_be_bytes(take(r)?);
                ensure!(frame_len(width, height)? == n - 12, "incorrect pixel count");
                let seq = u64::from_be_bytes(take(r)?);
                let mut bgra = vec![0; n - 12];
                r.read_exact(&mut bgra)?;
                Ok(Self::Frame {
                    width,
                    height,
                    seq,
                    bgra,
                })
            }
            (2, n) if (7..=7 + MAX_ERROR).contains(&n) => {
                let [screen, ax, present] = take(r)?;
                let width = u16::from_be_bytes(take(r)?);
                let height = u16::from_be_bytes(take(r)?);
                ensure!(width <= 4096 && height <= 2160, "invalid status dimensions");
                let error = if boolean(present)? {
                    let mut msg = vec![0; n - 7];
                    r.read_exact(&mut msg)?;
                    Some(String::from_utf8(msg)?)
                } else {
                    ensure!(n == 7, "unexpected status bytes");
                    None
                };
                Ok(Self::HelperStatus {
                    screen_granted: boolean(screen)?,
                    ax_granted: boolean(ax)?,
                    width,
                    height,
                    error,
                })
            }
            _ => bail!("invalid helper opcode or length"),
        }
    }
}

impl WorkerToHelper {
    pub fn write_to(&self, w: &mut impl Write) -> Result<()> {
        match *self {
            Self::MouseMove { x, y } => {
                header(w, 3, 4)?;
                w.write_all(&x.to_be_bytes())?;
                w.write_all(&y.to_be_bytes())?;
            }
            Self::MouseButton { button, down, x, y } => {
                ensure!(button <= 2, "invalid mouse button");
                header(w, 4, 6)?;
                w.write_all(&[button, down as u8])?;
                w.write_all(&x.to_be_bytes())?;
                w.write_all(&y.to_be_bytes())?;
            }
            Self::MouseWheel { dx, dy } => {
                header(w, 5, 4)?;
                w.write_all(&dx.to_be_bytes())?;
                w.write_all(&dy.to_be_bytes())?;
            }
            Self::KeyEvent {
                keycode,
                down,
                flags,
            } => {
                ensure!(keycode <= 0x7f, "invalid keycode");
                header(w, 6, 11)?;
                w.write_all(&keycode.to_be_bytes())?;
                w.write_all(&[down as u8])?;
                w.write_all(&(flags & MODIFIERS).to_be_bytes())?;
            }
            Self::Stop => header(w, 7, 0)?,
        }
        Ok(())
    }

    pub fn read_from(r: &mut impl Read) -> Result<Self> {
        let (op, n) = read_header(r)?;
        ensure!(n <= MAX_INPUT - HEADER, "input too large");
        Ok(match (op, n) {
            (3, 4) => Self::MouseMove {
                x: u16::from_be_bytes(take(r)?),
                y: u16::from_be_bytes(take(r)?),
            },
            (4, 6) => {
                let [button, down] = take(r)?;
                ensure!(button <= 2, "invalid mouse button");
                Self::MouseButton {
                    button,
                    down: boolean(down)?,
                    x: u16::from_be_bytes(take(r)?),
                    y: u16::from_be_bytes(take(r)?),
                }
            }
            (5, 4) => Self::MouseWheel {
                dx: i16::from_be_bytes(take(r)?),
                dy: i16::from_be_bytes(take(r)?),
            },
            (6, 11) => {
                let keycode = u16::from_be_bytes(take(r)?);
                ensure!(keycode <= 0x7f, "invalid keycode");
                Self::KeyEvent {
                    keycode,
                    down: boolean(take::<1>(r)?[0])?,
                    flags: u64::from_be_bytes(take(r)?) & MODIFIERS,
                }
            }
            (7, 0) => Self::Stop,
            _ => bail!("invalid input opcode or length"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_round_trip() {
        for msg in [
            HelperToWorker::Frame {
                width: 2,
                height: 1,
                seq: u64::MAX,
                bgra: vec![3; 8],
            },
            HelperToWorker::HelperStatus {
                screen_granted: false,
                ax_granted: true,
                width: 0,
                height: 0,
                error: Some("denied".into()),
            },
            HelperToWorker::HelperStatus {
                screen_granted: true,
                ax_granted: true,
                width: 1680,
                height: 900,
                error: None,
            },
        ] {
            let mut bytes = vec![];
            msg.write_to(&mut bytes).unwrap();
            assert_eq!(
                HelperToWorker::read_from(&mut bytes.as_slice()).unwrap(),
                msg
            );
        }
    }

    #[test]
    fn input_round_trip() {
        use WorkerToHelper::*;
        for msg in [
            MouseMove { x: 0, y: 1 },
            MouseButton {
                button: 2,
                down: true,
                x: 12,
                y: 13,
            },
            MouseWheel { dx: -1, dy: 2 },
            KeyEvent {
                keycode: 127,
                down: false,
                flags: MODIFIERS,
            },
            Stop,
        ] {
            let mut bytes = vec![];
            msg.write_to(&mut bytes).unwrap();
            assert!(bytes.len() <= MAX_INPUT);
            assert_eq!(
                WorkerToHelper::read_from(&mut bytes.as_slice()).unwrap(),
                msg
            );
        }
    }

    fn wire(op: u8, n: usize, data: &[u8]) -> Vec<u8> {
        let mut bytes = vec![];
        header(&mut bytes, op, n).unwrap();
        bytes.extend_from_slice(data);
        bytes
    }

    #[test]
    fn hostile_input() {
        for msg in [
            wire(3, 55, &[0; 55]),
            wire(4, 6, &[3, 1, 0, 0, 0, 0]),
            wire(4, 6, &[0, 2, 0, 0, 0, 0]),
            wire(6, 11, &[1; 11]),
            wire(8, 0, &[]),
            wire(7, 1, &[0]),
        ] {
            assert!(WorkerToHelper::read_from(&mut msg.as_slice()).is_err());
        }
        let mut msg = wire(6, 11, &[0, 1, 1]);
        msg.extend_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(
            WorkerToHelper::read_from(&mut msg.as_slice()).unwrap(),
            WorkerToHelper::KeyEvent {
                keycode: 1,
                down: true,
                flags: MODIFIERS
            }
        );
    }

    #[test]
    fn invalid_frames() {
        for (w, h) in [(0, 1), (4097, 1), (1, 2161), (4096, 2160)] {
            assert!(frame_len(w, h).is_err());
        }
        assert_eq!(frame_len(4096, 2048).unwrap(), MAX_FRAME_BYTES);
        for msg in [
            wire(1, MAX_FRAME_BYTES + 13, &[]),
            wire(1, 13, &[0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            wire(2, MAX_ERROR + 8, &[]),
            wire(3, 4, &[0; 4]),
        ] {
            assert!(HelperToWorker::read_from(&mut msg.as_slice()).is_err());
        }
        assert_eq!(clamp_point(20, 200, 100, 100), (20, 99));
        assert_eq!(clamp_point(1, 1, 0, 0), (0, 0));
    }
}
