//! A dedicated pre-login secret. Paths must live under a broker-verified,
//! root-controlled directory. Workers only receive a fresh read-only FD.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use anyhow::{ensure, Context, Result};
use zeroize::Zeroizing;

const SECRET_BYTES: usize = 24;
const SECRET_LEN: usize = SECRET_BYTES * 2;

pub fn generate() -> Result<Zeroizing<String>> {
    use std::fmt::Write;
    let mut random = Zeroizing::new([0u8; SECRET_BYTES]);
    getrandom::getrandom(&mut *random).map_err(|e| anyhow::anyhow!("OS random source: {e}"))?;
    let mut secret = Zeroizing::new(String::with_capacity(SECRET_LEN));
    for byte in random.iter() {
        write!(secret, "{byte:02x}")?;
    }
    Ok(secret)
}

fn validate(file: &File, owner: u32) -> Result<()> {
    let m = file.metadata()?;
    ensure!(
        m.is_file() && m.uid() == owner && m.nlink() == 1 && m.mode() & 0o7777 == 0o600,
        "expected private 0600 credential file"
    );
    Ok(())
}

fn open(path: &Path, write: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

fn verify_parent(path: &Path) -> Result<()> {
    let dir = path.parent().context("missing credential directory")?;
    super::config::verify_root_owned_dir(dir)?;
    ensure!(
        fs::symlink_metadata(dir)?.mode() & 0o7777 == 0o700,
        "expected private 0700 credential directory"
    );
    Ok(())
}

pub fn open_for_worker(path: &Path) -> Result<OwnedFd> {
    verify_parent(path)?;
    let file = open(path, false)?;
    validate(&file, 0)?;
    Ok(file.into())
}

pub fn read(path: &Path) -> Result<Zeroizing<String>> {
    read_fd(open_for_worker(path)?)
}

pub fn read_fd(fd: OwnedFd) -> Result<Zeroizing<String>> {
    read_owned(fd, 0)
}

fn read_owned(fd: OwnedFd, owner: u32) -> Result<Zeroizing<String>> {
    let file = File::from(fd);
    validate(&file, owner)?;
    let mut buf = Zeroizing::new([0u8; SECRET_LEN + 1]);
    let mut reader = file.take(buf.len() as u64);
    reader.read_exact(&mut buf[..SECRET_LEN])?;
    ensure!(
        reader.read(&mut buf[SECRET_LEN..])? == 0
            && buf[..SECRET_LEN].iter().all(u8::is_ascii_hexdigit),
        "malformed pre-login credential"
    );
    Ok(Zeroizing::new(
        std::str::from_utf8(&buf[..SECRET_LEN])?.to_owned(),
    ))
}

pub fn rotate(path: &Path) -> Result<Zeroizing<String>> {
    verify_parent(path)?;
    rotate_owned(path, 0)
}

fn rotate_owned(path: &Path, owner: u32) -> Result<Zeroizing<String>> {
    let secret = generate()?;
    let mut nonce = [0; 8];
    getrandom::getrandom(&mut nonce).map_err(|e| anyhow::anyhow!("OS random source: {e}"))?;
    let tmp = path.with_file_name(format!(".cred-{:016x}", u64::from_ne_bytes(nonce)));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    let publish = || -> Result<()> {
        validate(&file, owner)?;
        (&file).write_all(secret.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    };
    if let Err(e) = publish() {
        let _ = fs::remove_file(tmp);
        return Err(e);
    }
    Ok(secret)
}

pub fn revoke(path: &Path) -> Result<()> {
    verify_parent(path)?;
    revoke_owned(path, 0)
}

// Best-effort overwrite. Copy-on-write filesystems may retain older blocks.
fn revoke_owned(path: &Path, owner: u32) -> Result<()> {
    let mut file = open(path, true)?;
    validate(&file, owner)?;
    file.write_all(&[0; SECRET_LEN])?;
    file.set_len(0)?;
    file.sync_all()?;
    fs::remove_file(path)?;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Missing,
    Ready,
}

pub fn status(path: &Path) -> Result<Status> {
    match open(path, false) {
        Ok(file) => {
            verify_parent(path)?;
            read_fd(file.into())?;
            Ok(Status::Ready)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Status::Missing),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn format_and_freshness() {
        let a = generate().unwrap();
        assert_eq!(a.len(), 48);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(*a, *generate().unwrap());
    }

    #[test]
    fn rotation_fresh_fds_and_revoke() {
        let path = std::env::temp_dir().join(format!("macrdp-cred-test-{}", std::process::id()));
        let uid = unsafe { libc::geteuid() };
        assert_eq!(status(&path).unwrap(), Status::Missing);
        let first = rotate_owned(&path, uid).unwrap();
        let from_path = || read_owned(open(&path, false).unwrap().into(), uid);
        assert_eq!(*first, *from_path().unwrap());
        let second = rotate_owned(&path, uid).unwrap();
        assert_ne!(*first, *second);
        let fd = open(&path, false).unwrap();
        assert_eq!(*second, *from_path().unwrap());
        assert_eq!(*second, *read_owned(fd.into(), uid).unwrap());
        if uid != 0 {
            assert!(read(&path).is_err());
        }
        let held = File::open(&path).unwrap();
        revoke_owned(&path, uid).unwrap();
        assert_eq!(held.metadata().unwrap().len(), 0);
        assert!(!path.exists());
    }

    #[test]
    fn rejects_symlinks_permissions_and_malformed_files() {
        let path = std::env::temp_dir().join(format!("macrdp-cred-invalid-{}", std::process::id()));
        let uid = unsafe { libc::geteuid() };
        rotate_owned(&path, uid).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_owned(open(&path, false).unwrap().into(), uid).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let link = path.with_extension("hardlink");
        fs::hard_link(&path, &link).unwrap();
        assert!(read_owned(open(&path, false).unwrap().into(), uid).is_err());
        fs::remove_file(link).unwrap();
        for bytes in [vec![b'0'; 49], vec![b'0'; 47], vec![0; 48]] {
            fs::write(&path, bytes).unwrap();
            assert!(read_owned(open(&path, false).unwrap().into(), uid).is_err());
        }
        fs::remove_file(&path).unwrap();
        symlink("/dev/null", &path).unwrap();
        assert!(open(&path, false).is_err());
        assert!(revoke_owned(&path, uid).is_err());
        fs::remove_file(path).unwrap();
    }
}
