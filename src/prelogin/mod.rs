//! Primitives shared by the broker and its mutually authenticated peers.
#![allow(dead_code)] // Runtime entry points are wired in the next slice.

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
