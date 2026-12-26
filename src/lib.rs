//! vpn-rs: a small Noise-based VPN. The tunnel core is portable; `net` sets up
//! a Linux desktop/server host, `android` exposes the core to the Android app.

pub mod config;
pub mod tunnel;

#[cfg(target_os = "linux")]
pub mod net;

#[cfg(target_os = "android")]
mod android;
