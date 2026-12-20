//! Blocking control protocol. Each stream has one reader and one serialized
//! writer. Authenticate before the first message. Any I/O or framing error
//! is fatal to the stream, including errors after a partial transfer.
use std::io::{self, Write};
use std::mem::{self, size_of, size_of_val};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::ptr;

use anyhow::{bail, ensure, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::state::{ConsoleSession, ConsoleSnapshot};
pub use super::state::{PeerRole, VerdictOutcome};

const MAX_CONTROL: usize = 64 * 1024;
const MAX_FDS: usize = 4;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BrokerToPeer {
    Welcome {
        generation: u64,
        prelogin_user: String,
    },
    AcceptConn {
        conn_id: u64,
        peer: SocketAddr,
    },
    AttachBridge {
        conn_id: u64,
    },
    Revoke {
        generation: u64,
        reason: String,
    },
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PeerToBroker {
    Hello {
        role: PeerRole,
        version: u32,
        manager_name: Option<String>,
    },
    AuthVerdict {
        conn_id: u64,
        outcome: VerdictOutcome,
        reason: Option<String>,
    },
    SessionClosed {
        conn_id: u64,
        errored: bool,
    },
    HelperReady {
        width: u16,
        height: u16,
    },
    HelperError {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, Copy)]
pub enum ExpectedFdKind {
    Socket,
    RegularFile,
}

pub fn expect_fd_kind(fd: RawFd, expected: ExpectedFdKind) -> Result<()> {
    let mut stat = mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat initializes the output on success.
    let mode = unsafe {
        if libc::fstat(fd, stat.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error().into());
        }
        stat.assume_init().st_mode & libc::S_IFMT
    };
    ensure!(
        mode == match expected {
            ExpectedFdKind::Socket => libc::S_IFSOCK,
            ExpectedFdKind::RegularFile => libc::S_IFREG,
        },
        "expected {expected:?} descriptor"
    );
    Ok(())
}

pub trait ControlMessage: Serialize + DeserializeOwned {
    fn validate_fds(&self, fds: &[OwnedFd]) -> Result<()>;
}

impl ControlMessage for PeerToBroker {
    fn validate_fds(&self, fds: &[OwnedFd]) -> Result<()> {
        ensure!(fds.is_empty(), "unexpected descriptors from peer");
        Ok(())
    }
}

impl ControlMessage for BrokerToPeer {
    fn validate_fds(&self, fds: &[OwnedFd]) -> Result<()> {
        match (self, fds) {
            (Self::AcceptConn { .. } | Self::AttachBridge { .. }, [socket]) => {
                expect_fd_kind(socket.as_raw_fd(), ExpectedFdKind::Socket)
            }
            (Self::Welcome { .. }, [cert, key]) => {
                expect_fd_kind(cert.as_raw_fd(), ExpectedFdKind::RegularFile)?;
                expect_fd_kind(key.as_raw_fd(), ExpectedFdKind::RegularFile)
            }
            // Only Aqua receives cert and key on Welcome. The caller must
            // require that pair for Aqua and reject it for other roles.
            (Self::Welcome { .. } | Self::Revoke { .. }, []) => Ok(()),
            _ => bail!("unexpected control descriptors"),
        }
    }
}

// CMSG macros use different alignment and length types on Darwin and Linux.
#[repr(C)]
struct Ancillary<const N: usize> {
    _align: [libc::cmsghdr; 0],
    bytes: [u8; N],
}

pub fn send_msg_with_fds(
    stream: &UnixStream,
    message: &impl ControlMessage,
    fds: &[RawFd],
) -> Result<()> {
    ensure!(fds.len() <= MAX_FDS, "too many descriptors");
    let mut frame = vec![0; 4];
    serde_json::to_writer(&mut frame, message)?;
    let n = frame.len() - 4;
    ensure!(n <= MAX_CONTROL, "oversized control message");
    frame[..4].copy_from_slice(&(n as u32).to_be_bytes());
    send_frame(stream, &mut frame, fds)
}

// Darwin can install even the descriptors omitted from a truncated cmsg.
// Reserve room for a full kernel transfer (254 rights on Darwin, 253 on
// Linux) so all excess rights can be closed before rejecting the frame.
const CONTROL_SPACE: usize =
    unsafe { libc::CMSG_SPACE((256 * size_of::<RawFd>()) as u32) } as usize;

fn send_frame(mut stream: &UnixStream, frame: &mut [u8], fds: &[RawFd]) -> Result<()> {
    let mut iov = libc::iovec {
        iov_base: frame.as_mut_ptr().cast(),
        iov_len: frame.len(),
    };
    // SAFETY: zero is valid for msghdr. The iovec and aligned control
    // storage remain live through sendmsg. Rights accompany the first byte.
    let sent = unsafe {
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        let len = size_of_val(fds) as u32;
        let mut control: Ancillary<CONTROL_SPACE> = mem::zeroed();
        if !fds.is_empty() {
            ensure!(fds.len() <= 256, "too many descriptors");
            msg.msg_control = control.bytes.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(len) as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(len) as _;
            ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(c), len as usize);
        }
        libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL)
    };
    if sent < 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(sent != 0, "short control write");
    stream.write_all(&frame[sent as usize..])?;
    Ok(())
}

pub fn recv_msg_with_fds<T: ControlMessage>(stream: &UnixStream) -> Result<(T, Vec<OwnedFd>)> {
    let mut fds = Vec::with_capacity(MAX_FDS);
    let mut header = [0; 4];
    receive_exact(stream, &mut header, &mut fds)?;
    let n = u32::from_be_bytes(header) as usize;
    ensure!((1..=MAX_CONTROL).contains(&n), "invalid control length");
    let mut payload = vec![0; n];
    receive_exact(stream, &mut payload, &mut fds)?;
    let message: T = serde_json::from_slice(&payload)?;
    message.validate_fds(&fds)?;
    Ok((message, fds))
}

// recvmsg on every fragment, including the payload, so a sender cannot
// smuggle additional rights past a read_exact or across message boundaries.
fn receive_exact(stream: &UnixStream, mut buf: &mut [u8], fds: &mut Vec<OwnedFd>) -> Result<()> {
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;
    while !buf.is_empty() {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: recvmsg bounds writes by the supplied buffers. Only
        // kernel-provided SCM_RIGHTS entries become owned descriptors.
        let n = unsafe {
            let mut msg: libc::msghdr = mem::zeroed();
            let mut control: Ancillary<CONTROL_SPACE> = mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.bytes.as_mut_ptr().cast();
            msg.msg_controllen = control.bytes.len() as _;
            let n = libc::recvmsg(stream.as_raw_fd(), &mut msg, flags);
            if n < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            let mut invalid = false;
            // Adopt all installed descriptors even on error, so dropping
            // the vector also closes partial/truncated ancillary transfers.
            while !c.is_null() {
                let total: usize = msg.msg_controllen as _;
                let available = total - (c as usize - msg.msg_control as usize);
                let declared: usize = (*c).cmsg_len as _;
                let len = declared.min(available);
                let prefix = libc::CMSG_LEN(0) as usize;
                if len < prefix {
                    invalid = true;
                    break;
                }
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let bytes = len - prefix;
                    invalid |= !bytes.is_multiple_of(size_of::<RawFd>());
                    for i in 0..bytes / size_of::<RawFd>() {
                        let fd = libc::CMSG_DATA(c).cast::<RawFd>().add(i).read_unaligned();
                        fds.push(OwnedFd::from_raw_fd(fd));
                        invalid |= libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0;
                    }
                } else {
                    invalid = true;
                }
                if declared > available {
                    invalid = true;
                    break;
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
            check_ancillary(msg.msg_flags, invalid, fds.len())?;
            ensure!(n > 0, "end of control stream");
            n as usize
        };
        buf = &mut buf[n..];
    }
    Ok(())
}

fn check_ancillary(flags: i32, invalid: bool, count: usize) -> Result<()> {
    ensure!(flags & libc::MSG_CTRUNC == 0, "truncated control data");
    ensure!(!invalid && count <= MAX_FDS, "invalid control descriptors");
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    pub pid: i32,
    pub euid: u32,
    pub egid: u32,
    pub asid: u32,
    pub cdhash: Vec<u8>,
}

fn check_cdhash(ours: &[u8], peer: &[u8]) -> Result<()> {
    ensure!(
        !ours.is_empty() && ours == peer,
        "missing or mismatched peer code signature"
    );
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn verify_peer_matches_self(_fd: RawFd, _expected_euid: u32) -> Result<PeerIdentity> {
    bail!("peer verification requires macOS")
}

// Session UUIDs identify login sessions, not users. Never substitute
// CGSSessionUniqueSessionUUID for the directory's GeneratedUID.
#[derive(Deserialize)]
struct SessionInfoEntry {
    #[serde(rename = "kCGSSessionOnConsoleKey", alias = "kCGSessionOnConsoleKey")]
    on_console: bool,
    #[serde(rename = "kCGSessionLoginDoneKey")]
    login_done: Option<bool>,
    #[serde(rename = "kCGSSessionUserIDKey", alias = "kCGSessionUserIDKey")]
    uid: Option<u32>,
    #[serde(rename = "kCGSSessionUserNameKey", alias = "kCGSessionUserNameKey")]
    name: Option<String>,
    #[serde(rename = "kCGSSessionAuditIDKey", alias = "kCGSessionAuditIDKey")]
    asid: Option<u32>,
}

pub fn parse_session_info_entries(
    entries: &[serde_json::Value],
    mut resolve: impl FnMut(u32, &str, Option<u32>) -> Result<String>,
) -> Result<ConsoleSnapshot> {
    let mut snapshot = ConsoleSnapshot::default();
    let mut name = None;
    for value in entries {
        let entry: SessionInfoEntry = serde_json::from_value(value.clone())?;
        if !entry.on_console {
            continue;
        }
        name = entry.name;
        snapshot.on_console_sessions.push(ConsoleSession {
            uid: entry.uid,
            uuid: None,
            login_done: entry.login_done.context("missing login completion flag")?,
            audit_session_id: entry.asid,
        });
    }
    if let [s] = snapshot.on_console_sessions.as_mut_slice() {
        if s.login_done {
            if let (Some(uid), Some(user)) = (s.uid, name) {
                s.uuid = Some(resolve(uid, &user, s.audit_session_id)?);
            }
        }
    }
    Ok(snapshot)
}

#[cfg(any(target_os = "macos", test))]
fn format_uuid(bytes: [u8; 16]) -> String {
    let hex = format!("{:032X}", u128::from_be_bytes(bytes));
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

#[cfg(target_os = "macos")]
#[derive(Default)]
pub(super) struct ConsoleReader {
    #[cfg(test)]
    pub fixture: Option<ConsoleSnapshot>,
    cached: Option<(u32, String, Option<u32>, String)>,
}

#[cfg(target_os = "macos")]
impl ConsoleReader {
    pub fn read(&mut self) -> Result<ConsoleSnapshot> {
        #[cfg(test)]
        if let Some(snapshot) = &self.fixture {
            return Ok(snapshot.clone());
        }
        self.resolve(&mac::session_info()?, mac::generated_uid)
    }

    fn resolve(
        &mut self,
        entries: &[serde_json::Value],
        mut lookup: impl FnMut(u32) -> Result<String>,
    ) -> Result<ConsoleSnapshot> {
        let previous = self.cached.take();
        parse_session_info_entries(entries, |uid, name, asid| {
            let uuid = match &previous {
                Some((id, user, session, uuid))
                    if (*id, user.as_str(), *session) == (uid, name, asid) =>
                {
                    uuid.clone()
                }
                // A changed session with no resolvable identity is an
                // unauthorized console, even when configd itself is healthy.
                _ => match lookup(uid) {
                    Ok(uuid) => uuid,
                    Err(e) => {
                        eprintln!("console identity unavailable: {e:#}");
                        return Ok(String::new());
                    }
                },
            };
            self.cached = Some((uid, name.to_owned(), asid, uuid.clone()));
            Ok(uuid)
        })
    }
}

/// Helper only. Check the calling WindowServer session independently
/// of the system console. Missing or malformed data always closes the gate.
#[cfg(target_os = "macos")]
pub fn is_login_window_active() -> bool {
    mac::login_incomplete() && login_window_active()
}

/// System console check. Never launch a directory lookup from the helper.
pub fn login_window_active() -> bool {
    #[cfg(target_os = "macos")]
    {
        let Ok(entries) = mac::session_info() else {
            return false;
        };
        let snapshot = parse_session_info_entries(&entries, |_, _, _| bail!("Aqua session"));
        snapshot.is_ok_and(
            |s| matches!(s.on_console_sessions.as_slice(), [session] if session.is_login_window()),
        )
    }
    #[cfg(not(target_os = "macos"))]
    false
}

#[cfg(target_os = "macos")]
pub fn verify_peer_matches_self(fd: RawFd, expected_euid: u32) -> Result<PeerIdentity> {
    mac::verify_peer_matches_self(fd, expected_euid)
}

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use core_foundation::{
        array::CFArray,
        base::{CFType, CFTypeRef, TCFType},
        boolean::CFBoolean,
        data::CFData,
        dictionary::{CFDictionary, CFDictionaryRef},
        number::CFNumber,
        string::{CFString, CFStringRef},
    };

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AuditToken([u32; 8]);

    #[link(name = "bsm")]
    extern "C" {
        fn audit_token_to_pid(token: AuditToken) -> i32;
        fn audit_token_to_euid(token: AuditToken) -> u32;
        fn audit_token_to_egid(token: AuditToken) -> u32;
        fn audit_token_to_asid(token: AuditToken) -> u32;
    }

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        static kSecGuestAttributeAudit: CFStringRef;
        static kSecCodeInfoUnique: CFStringRef;
        fn SecCodeCopySelf(flags: u32, out: *mut CFTypeRef) -> i32;
        fn SecCodeCopyGuestWithAttributes(
            host: CFTypeRef,
            attributes: CFDictionaryRef,
            flags: u32,
            out: *mut CFTypeRef,
        ) -> i32;
        fn SecCodeCheckValidity(code: CFTypeRef, flags: u32, requirement: CFTypeRef) -> i32;
        fn SecCodeCopyStaticCode(code: CFTypeRef, flags: u32, out: *mut CFTypeRef) -> i32;
        fn SecCodeCopySigningInformation(
            code: CFTypeRef,
            flags: u32,
            out: *mut CFDictionaryRef,
        ) -> i32;
    }

    #[link(name = "SystemConfiguration", kind = "framework")]
    extern "C" {
        fn SCDynamicStoreCopyValue(store: CFTypeRef, key: CFStringRef) -> CFTypeRef;
    }

    fn field(dict: &CFDictionary, key: CFStringRef) -> Option<CFType> {
        // SAFETY: both framework dictionaries hold CF objects. Retain the
        // value before returning it independently of its container.
        dict.find(key.cast())
            .map(|v| unsafe { CFType::wrap_under_get_rule(*v) })
    }

    pub(super) fn login_incomplete() -> bool {
        // SAFETY: optional CoreGraphics Copy function, as in
        // virtual_display/private_api.rs. Type-check the returned CF objects.
        unsafe {
            let symbol = libc::dlsym(
                libc::RTLD_DEFAULT,
                c"CGSessionCopyCurrentDictionary".as_ptr(),
            );
            if symbol.is_null() {
                return false;
            }
            let copy: unsafe extern "C" fn() -> CFTypeRef = std::mem::transmute(symbol);
            let session = copy();
            if session.is_null() {
                return false;
            }
            CFType::wrap_under_create_rule(session)
                .downcast::<CFDictionary>()
                .and_then(|d| {
                    field(
                        &d,
                        CFString::new("kCGSessionLoginDoneKey").as_concrete_TypeRef(),
                    )
                })
                .and_then(|v| v.downcast::<CFBoolean>())
                .is_some_and(|done| !bool::from(done))
        }
    }

    fn signing_hash(code: CFType) -> Result<Vec<u8>> {
        // kSecCSSigningInformation
        const SIGNING_INFORMATION: u32 = 1 << 1;
        // SAFETY: each successful Copy returns a +1 reference. Keep the
        // dynamic code alive through validation and static code lookup.
        unsafe {
            let status = SecCodeCheckValidity(code.as_CFTypeRef(), 0, ptr::null());
            ensure!(status == 0, "SecCodeCheckValidity failed ({status})");
            let mut static_code = ptr::null();
            let status = SecCodeCopyStaticCode(code.as_CFTypeRef(), 0, &mut static_code);
            ensure!(
                status == 0 && !static_code.is_null(),
                "SecCodeCopyStaticCode failed ({status})"
            );
            let static_code = CFType::wrap_under_create_rule(static_code);
            let mut info = ptr::null();
            let status = SecCodeCopySigningInformation(
                static_code.as_CFTypeRef(),
                SIGNING_INFORMATION,
                &mut info,
            );
            ensure!(
                status == 0 && !info.is_null(),
                "SecCodeCopySigningInformation failed ({status})"
            );
            let info = CFDictionary::wrap_under_create_rule(info);
            let hash = field(&info, kSecCodeInfoUnique)
                .and_then(|v| v.downcast::<CFData>())
                .context("unsigned code or missing cdhash")?;
            Ok(hash.bytes().to_vec())
        }
    }

    pub fn verify_peer_matches_self(fd: RawFd, expected_euid: u32) -> Result<PeerIdentity> {
        let mut token = AuditToken([0; 8]);
        let mut len = size_of::<AuditToken>() as libc::socklen_t;
        // SAFETY: audit_token_t is eight 32-bit words. Pass the complete
        // kernel token (including PID version), never a PID-based lookup.
        unsafe {
            if libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERTOKEN,
                ptr::addr_of_mut!(token).cast(),
                &mut len,
            ) != 0
            {
                return Err(io::Error::last_os_error()).context("LOCAL_PEERTOKEN");
            }
            ensure!(len as usize == size_of::<AuditToken>(), "short peer token");
            let euid = audit_token_to_euid(token);
            ensure!(euid == expected_euid, "unexpected peer EUID {euid}");
            let mut me = ptr::null();
            let status = SecCodeCopySelf(0, &mut me);
            ensure!(
                status == 0 && !me.is_null(),
                "SecCodeCopySelf failed ({status})"
            );
            let ours = signing_hash(CFType::wrap_under_create_rule(me))?;
            let key = CFString::wrap_under_get_rule(kSecGuestAttributeAudit);
            let data = CFData::from_buffer(std::slice::from_raw_parts(
                token.0.as_ptr().cast(),
                len as usize,
            ));
            let attrs = CFDictionary::from_CFType_pairs(&[(key, data)]);
            let mut guest = ptr::null();
            let status = SecCodeCopyGuestWithAttributes(
                ptr::null(),
                attrs.as_concrete_TypeRef(),
                0,
                &mut guest,
            );
            ensure!(
                status == 0 && !guest.is_null(),
                "SecCodeCopyGuestWithAttributes failed ({status})"
            );
            let cdhash = signing_hash(CFType::wrap_under_create_rule(guest))?;
            check_cdhash(&ours, &cdhash)?;
            Ok(PeerIdentity {
                pid: audit_token_to_pid(token),
                euid,
                egid: audit_token_to_egid(token),
                asid: audit_token_to_asid(token),
                cdhash,
            })
        }
    }

    pub(super) fn generated_uid(uid: u32) -> Result<String> {
        extern "C" {
            fn mbr_uid_to_uuid(id: libc::uid_t, uu: *mut u8) -> libc::c_int;
        }
        let mut bytes = [0u8; 16];
        // SAFETY: libSystem writes exactly one uuid_t into the supplied buffer.
        let status = unsafe { mbr_uid_to_uuid(uid, bytes.as_mut_ptr()) };
        ensure!(status == 0, "mbr_uid_to_uuid({uid}) failed: {status}");
        Ok(super::format_uuid(bytes))
    }

    pub(super) fn session_info() -> Result<Vec<serde_json::Value>> {
        let key = CFString::new("State:/Users/ConsoleUser");
        // SAFETY: the nullable store requests a one-shot lookup. All Copy
        // results are owned, and each property-list element is type checked.
        let root = unsafe {
            let value = SCDynamicStoreCopyValue(ptr::null(), key.as_concrete_TypeRef());
            ensure!(!value.is_null(), "SCDynamicStore has no ConsoleUser record");
            CFType::wrap_under_create_rule(value)
        };
        let dict = root
            .downcast::<CFDictionary>()
            .context("invalid ConsoleUser record")?;
        let entries = field(&dict, CFString::new("SessionInfo").as_concrete_TypeRef())
            .and_then(|v| v.downcast::<CFArray>())
            .context("missing SessionInfo array")?;
        let mut values = Vec::new();
        for entry in entries.iter() {
            // SAFETY: the source is a CF property list retained by entries.
            let item = unsafe { CFType::wrap_under_get_rule(*entry) };
            let dict = item
                .downcast::<CFDictionary>()
                .context("invalid SessionInfo entry")?;
            let mut value = serde_json::Map::new();
            for key in [
                "kCGSSessionOnConsoleKey",
                "kCGSessionOnConsoleKey",
                "kCGSessionLoginDoneKey",
                "kCGSSessionUserIDKey",
                "kCGSessionUserIDKey",
                "kCGSSessionUserNameKey",
                "kCGSessionUserNameKey",
                "kCGSSessionAuditIDKey",
                "kCGSessionAuditIDKey",
            ] {
                let Some(v) = field(&dict, CFString::new(key).as_concrete_TypeRef()) else {
                    continue;
                };
                let scalar = if let Some(b) = v.downcast::<CFBoolean>() {
                    bool::from(b).into()
                } else if let Some(n) = v.downcast::<CFNumber>() {
                    n.to_i64().context("invalid session number")?.into()
                } else if let Some(s) = v.downcast::<CFString>() {
                    s.to_string().into()
                } else {
                    bail!("invalid SessionInfo field {key}")
                };
                value.insert(key.into(), scalar);
            }
            values.push(value.into());
        }
        Ok(values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs::File;

    #[test]
    fn uuid_format_preserves_leading_zeroes_and_byte_order() {
        assert_eq!(
            format_uuid(0x00112233445566778899aabbccddeeff_u128.to_be_bytes()),
            "00112233-4455-6677-8899-AABBCCDDEEFF"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn current_user_membership_uuid() {
        let uuid = mac::generated_uid(unsafe { libc::getuid() }).unwrap();
        assert_eq!(uuid.len(), 36);
        assert_eq!(
            uuid.split('-').map(str::len).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12]
        );
        assert!(uuid.bytes().all(|c| c == b'-' || c.is_ascii_hexdigit()));
    }

    #[test]
    fn control_messages_round_trip() {
        use PeerToBroker::*;
        let (a, b) = UnixStream::pair().unwrap();
        for msg in [
            Hello {
                role: PeerRole::AquaAgent,
                version: 1,
                manager_name: Some("Aqua".into()),
            },
            AuthVerdict {
                conn_id: u64::MAX,
                outcome: VerdictOutcome::Neutral,
                reason: None,
            },
            SessionClosed {
                conn_id: 3,
                errored: true,
            },
            HelperReady {
                width: 1024,
                height: 768,
            },
            HelperError {
                code: "ax".into(),
                message: "denied".into(),
            },
        ] {
            send_msg_with_fds(&a, &msg, &[]).unwrap();
            assert_eq!(recv_msg_with_fds::<PeerToBroker>(&b).unwrap().0, msg);
        }
        let spoof = json!({"AuthVerdict":{"conn_id":2,"outcome":"Accepted","peer":"127.0.0.1:1"}});
        assert!(serde_json::from_value::<PeerToBroker>(spoof).is_err());
        let revoke = BrokerToPeer::Revoke {
            generation: 2,
            reason: "logout".into(),
        };
        send_msg_with_fds(&a, &revoke, &[]).unwrap();
        assert_eq!(recv_msg_with_fds::<BrokerToPeer>(&b).unwrap().0, revoke);
    }

    fn assert_private(fd: &OwnedFd) {
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
    }

    #[test]
    fn rights_round_trip_and_descriptor_types() {
        use std::io::Read;
        use ExpectedFdKind::*;
        let (a, b) = UnixStream::pair().unwrap();
        let (socket, mut other) = UnixStream::pair().unwrap();
        for msg in [
            BrokerToPeer::AcceptConn {
                conn_id: 1,
                peer: "[::1]:3390".parse().unwrap(),
            },
            BrokerToPeer::AttachBridge { conn_id: 2 },
        ] {
            send_msg_with_fds(&a, &msg, &[socket.as_raw_fd()]).unwrap();
            let (got, mut fds) = recv_msg_with_fds::<BrokerToPeer>(&b).unwrap();
            assert_eq!(msg, got);
            assert_eq!(fds.len(), 1);
            let fd = fds.pop().unwrap();
            assert_private(&fd);
            assert!(expect_fd_kind(fd.as_raw_fd(), RegularFile).is_err());
            UnixStream::from(fd).write_all(b"a").unwrap();
            let mut byte = [0];
            other.read_exact(&mut byte).unwrap();
            assert_eq!(byte, *b"a");
        }
        let path = std::env::temp_dir().join(format!("macrdp-fd-test-{}", std::process::id()));
        let file = File::create_new(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        let msg = BrokerToPeer::Welcome {
            generation: 1,
            prelogin_user: "macrdp-prelogin".into(),
        };
        send_msg_with_fds(&a, &msg, &[file.as_raw_fd(); 2]).unwrap();
        let (got, fds) = recv_msg_with_fds::<BrokerToPeer>(&b).unwrap();
        assert_eq!(msg, got);
        assert_eq!(fds.len(), 2);
        for fd in fds {
            assert_private(&fd);
            expect_fd_kind(fd.as_raw_fd(), RegularFile).unwrap();
            assert!(expect_fd_kind(fd.as_raw_fd(), Socket).is_err());
        }
        send_msg_with_fds(
            &a,
            &BrokerToPeer::AttachBridge { conn_id: 3 },
            &[file.as_raw_fd()],
        )
        .unwrap();
        assert!(recv_msg_with_fds::<BrokerToPeer>(&b).is_err());
    }

    #[test]
    fn rejects_oversized_and_unexpected_rights() {
        let (mut a, b) = UnixStream::pair().unwrap();
        let msg = BrokerToPeer::AttachBridge { conn_id: 1 };
        assert!(send_msg_with_fds(&a, &msg, &[a.as_raw_fd(); 5]).is_err());
        let large = BrokerToPeer::Revoke {
            generation: 1,
            reason: "x".repeat(MAX_CONTROL),
        };
        assert!(send_msg_with_fds(&a, &large, &[]).is_err());
        a.write_all(&u32::MAX.to_be_bytes()).unwrap();
        assert!(recv_msg_with_fds::<BrokerToPeer>(&b).is_err());
        let (mut a, b) = UnixStream::pair().unwrap();
        let mut bytes = serde_json::to_vec(&PeerToBroker::SessionClosed {
            conn_id: 1,
            errored: false,
        })
        .unwrap();
        a.write_all(&(bytes.len() as u32).to_be_bytes()).unwrap();
        send_frame(&a, &mut bytes, &[a.as_raw_fd()]).unwrap();
        assert!(recv_msg_with_fds::<PeerToBroker>(&b).is_err());
    }

    #[test]
    fn excess_rights_are_closed_and_truncation_is_fatal() {
        use std::io::Read;
        assert!(check_ancillary(libc::MSG_CTRUNC, false, 0).is_err());
        for split in [false, true] {
            let (a, b) = UnixStream::pair().unwrap();
            let (passed, mut other) = UnixStream::pair().unwrap();
            let fd = passed.as_raw_fd();
            if split {
                send_frame(&a, &mut 1u32.to_be_bytes(), &[fd; 2]).unwrap();
                send_frame(&a, &mut [0], &[fd; 4]).unwrap();
            } else {
                send_frame(&a, &mut 1u32.to_be_bytes(), &[fd; 8]).unwrap();
            }
            drop(passed);
            let err = recv_msg_with_fds::<BrokerToPeer>(&b).unwrap_err();
            assert!(
                err.to_string().contains("invalid control descriptors"),
                "{err}"
            );
            // Even a single leaked right would keep this peer alive.
            other.set_nonblocking(true).unwrap();
            assert_eq!(other.read(&mut [0]).unwrap(), 0);
        }
    }

    #[test]
    fn exact_hash_required() {
        assert!(check_cdhash(&[], &[]).is_err());
        assert!(check_cdhash(&[1, 2], &[]).is_err());
        assert!(check_cdhash(&[1, 2], &[1]).is_err());
        assert!(check_cdhash(&[1, 2], &[1, 3]).is_err());
        check_cdhash(&[1, 2], &[1, 2]).unwrap();
    }

    fn login_window() -> serde_json::Value {
        json!({
            "CGSSessionUniqueSessionUUID":"78A4678F-A7B8-4778-A6B7-6C67741215F8",
            "kCGSSessionAuditIDKey":100021,
            "kCGSSessionGroupIDKey":88,
            "kCGSSessionIDKey":257,
            "kCGSSessionOnConsoleKey":true,
            "kCGSSessionUserIDKey":88,
            "kCGSSessionUserNameKey":"unknown",
            "kCGSessionLoginDoneKey":false,
            "kCGSessionLongUserNameKey":"Unknown User",
            "kSCSecuritySessionID":100021
        })
    }

    fn aqua() -> serde_json::Value {
        json!({
            "CGSSessionUniqueSessionUUID":"AB2EBA26-F824-421C-B143-5C821BFD7207",
            "kCGSSessionAuditIDKey":100003,
            "kCGSSessionGroupIDKey":20,
            "kCGSSessionIDKey":257,
            "kCGSSessionLoginwindowSafeLogin":false,
            "kCGSSessionOnConsoleKey":true,
            "kCGSSessionSystemSafeBoot":false,
            "kCGSSessionUserIDKey":501,
            "kCGSSessionUserNameKey":"alice",
            "kCGSessionLoginDoneKey":true,
            "kCGSessionLongUserNameKey":"Alice",
            "kSCSecuritySessionID":100003
        })
    }

    #[test]
    fn macos_26_login_window_and_aqua() {
        let lw = parse_session_info_entries(&[login_window()], |_, _, _| unreachable!()).unwrap();
        assert_eq!(
            lw.on_console_sessions,
            [ConsoleSession {
                uid: Some(88),
                uuid: None,
                login_done: false,
                audit_session_id: Some(100021)
            }]
        );
        let desktop = parse_session_info_entries(&[aqua()], |uid, name, _| {
            assert_eq!((uid, name), (501, "alice"));
            Ok("directory-uuid".into())
        })
        .unwrap();
        assert_eq!(
            desktop.on_console_sessions,
            [ConsoleSession {
                uid: Some(501),
                uuid: Some("directory-uuid".into()),
                login_done: true,
                audit_session_id: Some(100003)
            }]
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn membership_cache_tracks_only_the_current_console_tuple() {
        let mut reader = ConsoleReader::default();
        let mut entry = aqua();
        for change in [
            None,
            Some(("kCGSSessionAuditIDKey", json!(123))),
            Some(("kCGSSessionUserNameKey", json!("bob"))),
            Some(("kCGSSessionUserIDKey", json!(502))),
        ] {
            if let Some((key, value)) = change {
                entry[key] = value;
            }
            let entries = std::slice::from_ref(&entry);
            let mut called = false;
            let first = reader
                .resolve(entries, |_| {
                    called = true;
                    Ok("uuid".into())
                })
                .unwrap();
            assert!(called);
            assert_eq!(first, reader.resolve(entries, |_| unreachable!()).unwrap());
        }
        reader
            .resolve(&[login_window()], |_| unreachable!())
            .unwrap();
        assert!(reader.cached.is_none());
    }

    #[test]
    fn switching_and_ambiguous_entries() {
        let both = parse_session_info_entries(&[aqua(), login_window()], |_, _, _| unreachable!())
            .unwrap();
        assert_eq!(both.on_console_sessions.len(), 2);
        let mut background = aqua();
        background["kCGSSessionOnConsoleKey"] = json!(false);
        let switched =
            parse_session_info_entries(&[background, login_window()], |_, _, _| unreachable!())
                .unwrap();
        assert_eq!(switched.on_console_sessions.len(), 1);
        assert!(!switched.on_console_sessions[0].login_done);
        let alias = json!({"kCGSessionOnConsoleKey":true,"kCGSessionUserIDKey":0,"kCGSessionLoginDoneKey":false});
        let single = parse_session_info_entries(&[alias], |_, _, _| unreachable!()).unwrap();
        assert_eq!(single.on_console_sessions[0].uid, Some(0));
        for bad in [
            json!({}),
            json!({"kCGSSessionOnConsoleKey":true}),
            json!({"kCGSSessionOnConsoleKey":"true"}),
        ] {
            assert!(parse_session_info_entries(&[bad], |_, _, _| unreachable!()).is_err());
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires a live macOS user session and signed test executable"]
    fn live_mac_services() {
        use std::os::unix::net::UnixListener;
        let snapshot = ConsoleReader::default().read().unwrap();
        assert_eq!(snapshot.on_console_sessions.len(), 1);
        let s = &snapshot.on_console_sessions[0];
        assert!(!s.login_done || s.uuid.is_some());
        let path = std::env::temp_dir().join(format!("macrdp-peer-{}", std::process::id()));
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).unwrap();
        let (server, _) = listener.accept().unwrap();
        std::fs::remove_file(path).unwrap();
        let uid = unsafe { libc::geteuid() };
        for fd in [server.as_raw_fd(), client.as_raw_fd()] {
            let id = verify_peer_matches_self(fd, uid).unwrap();
            assert_eq!(id.pid as u32, std::process::id());
            assert!(verify_peer_matches_self(fd, uid + 1).is_err());
        }
    }
}
