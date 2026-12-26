//! JNI bindings for the Android app (Kotlin object `com.nvmchris.vpnrs.Native`).
//!
//! Flow: parseConfig -> createSocket (app protects the fd from the VPN) ->
//! VpnService.Builder.establish() -> run (blocks until stop).

use crate::config::Config;
use crate::tunnel;
use anyhow::Context;
use jni::JNIEnv;
use jni::objects::{JClass, JString};
use jni::sys::{jint, jstring};
use std::net::UdpSocket;
use std::os::fd::AsRawFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// Socket created by `createSocket`, taken by `run`.
static SOCKET: Mutex<Option<UdpSocket>> = Mutex::new(None);
/// Stop flag of the running tunnel.
static STOP: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

/// Lock ignoring poison: the guarded data stays valid after a panic elsewhere.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Run `f`, turning a panic into `default` after throwing a Java exception,
/// so unwinding never crosses the JNI boundary.
fn guard<'a, T>(env: &mut JNIEnv<'a>, default: T, f: impl FnOnce(&mut JNIEnv<'a>) -> T) -> T {
    match catch_unwind(AssertUnwindSafe(|| f(env))) {
        Ok(v) => v,
        Err(_) => {
            throw(env, "internal error (panic in native code)");
            default
        }
    }
}

fn read_string(env: &mut JNIEnv, s: &JString) -> Result<String, String> {
    env.get_string(s)
        .map(Into::into)
        .map_err(|e| format!("invalid string from JNI: {e}"))
}

fn check_port(port: jint) -> Result<u16, String> {
    u16::try_from(port).map_err(|_| format!("port out of range (0-65535): {port}"))
}

fn to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn throw(env: &mut JNIEnv, msg: &str) {
    let _ = env.throw_new("java/lang/IllegalArgumentException", msg);
}

/// Validate a config and describe it for VpnService.Builder as lines:
/// `address=10.8.0.2/24`, `route=0.0.0.0/0`, `dns=1.1.1.1`, `port=0`.
/// Throws IllegalArgumentException if the config is invalid.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_nvmchris_vpnrs_Native_parseConfig<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    text: JString<'l>,
) -> jstring {
    guard(&mut env, std::ptr::null_mut(), |env| {
        parse_config(env, &text)
    })
}

fn parse_config(env: &mut JNIEnv, text: &JString) -> jstring {
    let text = match read_string(env, text) {
        Ok(t) => t,
        Err(e) => {
            throw(env, &e);
            return std::ptr::null_mut();
        }
    };
    match Config::parse(&text) {
        Ok(cfg) => {
            let mut out = format!("address={}\nport={}\n", cfg.address, cfg.listen_port);
            for c in cfg.peers.iter().flat_map(|p| &p.allowed_ips) {
                out += &format!("route={}\n", c.network());
            }
            for d in &cfg.dns {
                out += &format!("dns={d}\n");
            }
            to_jstring(env, &out)
        }
        Err(e) => {
            throw(env, &format!("{e:#}"));
            std::ptr::null_mut()
        }
    }
}

/// Bind the tunnel's UDP socket and return its fd, so the app can call
/// VpnService.protect(fd) to keep our own packets out of the VPN.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_nvmchris_vpnrs_Native_createSocket<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    port: jint,
) -> jint {
    guard(&mut env, -1, |env| {
        let port = match check_port(port) {
            Ok(p) => p,
            Err(e) => {
                throw(env, &e);
                return -1;
            }
        };
        // A failed earlier connect (protect/establish) leaves its socket
        // unconsumed. Close it first so a retry on the same port can bind.
        if lock(&SOCKET).take().is_some() {
            eprintln!("createSocket: closing unused socket from an earlier call");
        }
        match UdpSocket::bind(("0.0.0.0", port)) {
            Ok(sock) => {
                let fd = sock.as_raw_fd();
                *lock(&SOCKET) = Some(sock);
                fd
            }
            Err(e) => {
                throw(env, &format!("cannot bind UDP socket: {e}"));
                -1
            }
        }
    })
}

/// Run the tunnel on `tun_fd` (ownership passes to Rust) until `stop` is
/// called or the device closes. Returns null on a clean stop, else the error.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_nvmchris_vpnrs_Native_run<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    tun_fd: jint,
    text: JString<'l>,
) -> jstring {
    guard(&mut env, std::ptr::null_mut(), |env| {
        let text = match read_string(env, &text) {
            Ok(t) => t,
            Err(e) => return to_jstring(env, &e),
        };
        // A panic inside the tunnel is reported as an error string, and the
        // stop flag is always cleared.
        let result = catch_unwind(AssertUnwindSafe(|| {
            let cfg = Config::parse(&text)?;
            let sock = lock(&SOCKET)
                .take()
                .context("createSocket was not called")?;
            // SAFETY: the app hands over a valid TUN fd it no longer owns (detachFd).
            let tun = unsafe { tun_rs::SyncDevice::from_fd(tun_fd) }.context("invalid TUN fd")?;
            let stop = Arc::new(AtomicBool::new(false));
            *lock(&STOP) = Some(stop.clone());
            tunnel::run(cfg, tun, sock, stop)
        }))
        .unwrap_or_else(|_| Err(anyhow::anyhow!("internal error (panic in tunnel)")));
        *lock(&STOP) = None;
        match result {
            Ok(()) => std::ptr::null_mut(),
            Err(e) => to_jstring(env, &format!("{e:#}")),
        }
    })
}

/// Ask the running tunnel to stop; `run` returns within about a second.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_nvmchris_vpnrs_Native_stop<'l>(_: JNIEnv<'l>, _: JClass<'l>) {
    // Nothing here can panic except a poisoned lock, which `lock` tolerates.
    if let Some(stop) = lock(&STOP).as_ref() {
        stop.store(true, Ordering::SeqCst);
    }
}
