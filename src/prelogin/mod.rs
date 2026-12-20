//! Primitives shared by the broker and its mutually authenticated peers.

pub mod bridge;
pub mod config;
pub mod cred;
pub mod ipc;
pub mod state;

pub const PRELOGIN_DIR: &str = "/Library/Application Support/macrdp";
pub const PRELOGIN_CONF: &str = "/Library/Application Support/macrdp/prelogin.conf";
pub const BROKER_SOCKET_DIR: &str = "/Library/Application Support/macrdp/run";
pub const BROKER_SOCKET: &str = "/Library/Application Support/macrdp/run/broker.sock";
pub const DEFAULT_PRELOGIN_USER: &str = "macrdp-prelogin";
pub const PROTOCOL_VERSION: u32 = 1;

#[cfg(target_os = "macos")]
pub mod broker;
#[cfg(not(target_os = "macos"))]
pub mod broker {
    pub fn run(_: &std::path::Path) -> anyhow::Result<()> {
        anyhow::bail!("broker requires macOS")
    }
}
// The daemon only runs on Darwin. Exercise the same socket policy in Linux CI.
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
fn set_keepalive(stream: &std::net::TcpStream) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    #[cfg(target_os = "macos")]
    let idle = libc::TCP_KEEPALIVE;
    #[cfg(target_os = "linux")]
    let idle = libc::TCP_KEEPIDLE;
    for (level, option, value) in [
        (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1_i32),
        (libc::IPPROTO_TCP, idle, 15),
        (libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 5),
        (libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3),
    ] {
        // SAFETY: each option takes a single C int, copied during the call.
        if unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                level,
                option,
                std::ptr::from_ref(&value).cast(),
                std::mem::size_of_val(&value) as _,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

pub mod broker_source;
pub mod helper;
pub mod worker;

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum CredentialCommand {
    Provision,
    Rotate,
    Revoke,
    Status,
}

impl CredentialCommand {
    pub fn run(self, path: &std::path::Path) -> anyhow::Result<()> {
        let cfg = config::PreloginConfig::load_checked(path)?;
        let file = &cfg.prelogin_cred_file;
        match self {
            Self::Provision | Self::Rotate => {
                if matches!(self, Self::Provision) {
                    anyhow::ensure!(
                        cred::status(file)? == cred::Status::Missing,
                        "already provisioned"
                    );
                }
                let password = cred::rotate(file)?;
                println!(
                    "Pre-login user: {}\nPassword (shown once): {}",
                    cfg.prelogin_user,
                    password.as_str()
                );
            }
            Self::Revoke => cred::revoke(file)?,
            Self::Status => println!("{:?}", cred::status(file)?),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
