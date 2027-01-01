//! AtomHop's shared networking engine. The command line and native hosts
//! own their user interaction, lifecycle and control channels.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("AtomHop supports Linux and macOS only.");

#[cfg(all(target_os = "macos", not(feature = "cli")))]
mod bridge;
pub mod error;
pub mod selection;

#[cfg_attr(target_os = "macos", path = "capture/external.rs")]
pub mod capture;
mod inbound;
pub mod probe;
pub mod protocol;
pub mod service;

pub mod config;
mod target;

mod datagram;

mod tls;

pub mod state;
pub mod warp;
pub mod workspace;
