//! The broker's only configuration source. No environment or shell expansion.
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{ensure, Context, Result};

use super::{DEFAULT_PRELOGIN_USER, PRELOGIN_DIR};

#[derive(Debug, Clone)]
pub struct PreloginConfig {
    pub authorized_user: String,
    pub authorized_uid: u32,
    pub authorized_uuid: String,
    pub bind: SocketAddr,
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    pub prelogin_user: String,
    pub prelogin_cred_file: PathBuf,
    pub worker_user: String,
    pub worker_uid: u32,
    pub worker_gid: u32,
    pub log_dir: PathBuf,
    pub guard: GuardSettings,
}

#[derive(Debug, Clone, Copy)]
pub struct GuardSettings {
    pub rate_max: usize,
    pub rate_window: Duration,
    pub lockout_threshold: u32,
    pub lockout_base: Duration,
    pub lockout_max: Duration,
}

fn valid_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

impl PreloginConfig {
    pub fn parse(input: &str) -> Result<Self> {
        let mut fields = HashMap::new();
        for line in input
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
            let (key, value) = line.split_once('=').context("expected KEY=value")?;
            let (key, value) = (key.trim(), value.trim());
            ensure!(
                !value.is_empty() && !value.contains('\0'),
                "invalid value for {key}"
            );
            ensure!(fields.insert(key, value).is_none(), "duplicate key {key}");
        }
        let mut get = |key: &str, default: Option<&str>| -> Result<String> {
            fields
                .remove(key)
                .or(default)
                .map(String::from)
                .with_context(|| format!("missing {key}"))
        };
        let seconds = |value: String| -> Result<Duration> {
            let n = value.parse::<u64>()?;
            ensure!((1..=u32::MAX as u64).contains(&n), "invalid guard duration");
            Ok(Duration::from_secs(n))
        };
        let cfg = Self {
            authorized_user: get("AUTHORIZED_USER", None)?,
            authorized_uid: get("AUTHORIZED_UID", None)?.parse()?,
            authorized_uuid: get("AUTHORIZED_UUID", None)?,
            bind: get("BIND", None)?.parse().context("invalid BIND")?,
            tls_cert: Path::new(PRELOGIN_DIR).join("tls/cert.pem"),
            tls_key: Path::new(PRELOGIN_DIR).join("tls/key.pem"),
            prelogin_user: get("PRELOGIN_USER", Some(DEFAULT_PRELOGIN_USER))?,
            prelogin_cred_file: Path::new(PRELOGIN_DIR).join("cred/prelogin.cred"),
            worker_user: "_macrdp".into(),
            worker_uid: get("WORKER_UID", None)?.parse()?,
            worker_gid: get("WORKER_GID", None)?.parse()?,
            log_dir: "/Library/Logs/macrdp".into(),
            guard: GuardSettings {
                rate_max: get("GUARD_RATE_MAX", Some("10"))?.parse()?,
                rate_window: seconds(get("GUARD_RATE_WINDOW_SECS", Some("60"))?)?,
                lockout_threshold: get("GUARD_LOCKOUT_THRESHOLD", Some("5"))?.parse()?,
                lockout_base: seconds(get("GUARD_LOCKOUT_BASE_SECS", Some("30"))?)?,
                lockout_max: seconds(get("GUARD_LOCKOUT_MAX_SECS", Some("900"))?)?,
            },
        };
        if let Some(key) = fields.keys().next() {
            anyhow::bail!("unknown key {key}");
        }
        ensure!(
            cfg.authorized_uid > 0 && valid_uuid(&cfg.authorized_uuid),
            "invalid authorized identity"
        );
        ensure!(
            !cfg.prelogin_user.eq_ignore_ascii_case(&cfg.authorized_user),
            "pre-login and desktop names must differ"
        );
        ensure!(
            cfg.worker_user == "_macrdp"
                && (200..=499).contains(&cfg.worker_uid)
                && (200..=499).contains(&cfg.worker_gid)
                && cfg.worker_uid != cfg.authorized_uid,
            "expected dedicated _macrdp worker UID/GID in 200..=499"
        );
        ensure!(
            cfg.guard.lockout_base <= cfg.guard.lockout_max,
            "invalid lockout range"
        );
        Ok(cfg)
    }

    pub fn load_checked(path: &Path) -> Result<Self> {
        verify_root_owned_file(path)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file()
                && trusted(meta.uid(), meta.mode())
                && meta.mode() & 0o7777 == 0o644
                && !crate::has_extended_acl(&file)?,
            "expected root-owned 0644 pre-login config"
        );
        let mut s = String::new();
        const MAX_CONFIG: u64 = 64 * 1024;
        ensure!(meta.len() <= MAX_CONFIG, "oversized pre-login config");
        (&file).take(MAX_CONFIG).read_to_string(&mut s)?;
        ensure!(
            file.metadata()?.len() <= MAX_CONFIG,
            "oversized pre-login config"
        );
        Self::parse(&s)
    }
}

fn trusted(uid: u32, mode: u32) -> bool {
    uid == 0 && mode & 0o022 == 0
}

pub fn verify_root_owned_dir(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "expected absolute directory path");
    for dir in path.ancestors() {
        let meta = if dir.starts_with(PRELOGIN_DIR) {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(dir)?;
            ensure!(!crate::has_extended_acl(&file)?, "ACL on {}", dir.display());
            file.metadata()?
        } else {
            fs::symlink_metadata(dir)?
        };
        ensure!(
            meta.is_dir() && trusted(meta.uid(), meta.mode()),
            "untrusted directory {}",
            dir.display()
        );
    }
    Ok(())
}

pub(super) fn verify_private_parent(path: &Path) -> Result<()> {
    let dir = path.parent().context("missing secret directory")?;
    verify_root_owned_dir(dir)?;
    ensure!(
        fs::symlink_metadata(dir)?.mode() & 0o7777 == 0o700,
        "expected private 0700 secret directory"
    );
    Ok(())
}

pub fn verify_root_owned_file(path: &Path) -> Result<()> {
    verify_root_owned_dir(path.parent().context("missing parent directory")?)?;
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && trusted(meta.uid(), meta.mode()),
        "untrusted file {}",
        path.display()
    );
    Ok(())
}

#[cfg(test)]
pub(super) const CONFIG: &str = "AUTHORIZED_USER=alice
AUTHORIZED_UID=501
AUTHORIZED_UUID=12345678-1234-1234-1234-123456789ABC
WORKER_UID=300
WORKER_GID=301
BIND=127.0.0.1:3390
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_overrides() {
        let cfg = PreloginConfig::parse(CONFIG).unwrap();
        assert_eq!(cfg.bind.port(), 3390);
        assert_eq!(cfg.prelogin_user, DEFAULT_PRELOGIN_USER);
        assert_eq!(
            cfg.prelogin_cred_file,
            Path::new(PRELOGIN_DIR).join("cred/prelogin.cred")
        );
        assert_eq!(cfg.worker_user, "_macrdp");
        assert_eq!(cfg.tls_key, Path::new(PRELOGIN_DIR).join("tls/key.pem"));
        let cfg = PreloginConfig::parse(&format!(
            "{}# settings\nGUARD_RATE_MAX=7",
            CONFIG.replace("127.0.0.1:3390", "[::1]:3391")
        ))
        .unwrap();
        assert_eq!(cfg.bind.port(), 3391);
        assert_eq!(cfg.guard.rate_max, 7);
        assert_eq!(cfg.log_dir, Path::new("/Library/Logs/macrdp"));
    }

    #[test]
    fn rejects_unknown_duplicate_or_invalid_values() {
        assert!(PreloginConfig::parse(&CONFIG.replace("BIND=127.0.0.1:3390", "")).is_err());
        for key in [
            "TLS_CERT",
            "TLS_KEY",
            "PRELOGIN_CRED_FILE",
            "WORKER_USER",
            "LOG_DIR",
        ] {
            let err = PreloginConfig::parse(&format!("{CONFIG}{key}=/tmp/foo")).unwrap_err();
            assert_eq!(err.to_string(), format!("unknown key {key}"));
        }
        for line in [
            "PASSWORD=secret",
            "AUTHORIZED_UID=501",
            "PRELOGIN_USER=ALICE",
            "TLS_KEY=../foo",
            "LOG_DIR=/a/../b",
            "BIND=localhost:1234",
            "WORKER_USER=root",
            "GUARD_RATE_WINDOW_SECS=0",
            "GUARD_LOCKOUT_MAX_SECS=1",
            "bad",
        ] {
            assert!(
                PreloginConfig::parse(&format!("{CONFIG}{line}")).is_err(),
                "{line}"
            );
        }
        for value in ["300", "301", "501", "12345678"] {
            assert!(
                PreloginConfig::parse(&CONFIG.replace(value, "0")).is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn ownership_policy() {
        assert!(trusted(0, 0o100644));
        assert!(trusted(0, 0o40755));
        assert!(!trusted(501, 0o600));
        assert!(!trusted(0, 0o664));
        assert!(!trusted(0, 0o602));
        assert!(verify_root_owned_dir(Path::new("/")).is_ok());
        assert!(verify_root_owned_file(Path::new("/")).is_err());
    }
}
