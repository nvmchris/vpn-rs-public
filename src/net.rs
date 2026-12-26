//! Host network setup: routes, full tunnel, kill switch, DNS and NAT.
//!
//! Every change pushes its undo command onto a stack that `cleanup` replays in
//! reverse on exit. Before applying a change, leftovers of the same change from
//! a crashed run are removed first, so rules never pile up.

use crate::config::{Cidr, Config};
use crate::tunnel;
use anyhow::{Context, Result, bail};
use std::net::{Ipv4Addr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex, MutexGuard};
use tun_rs::DeviceBuilder;

/// Interface name; fixed so firewall rules from a crashed run can be found again.
pub const DEVICE: &str = "vpn0";
/// Firewall mark on our UDP socket; marked packets bypass the tunnel routes.
pub const FWMARK: u32 = 51820;
const TABLE: &str = "51820";
const RESOLV: &str = "/etc/resolv.conf";
const RESOLV_BACKUP: &str = "/etc/resolv.conf.vpn-rs";

/// Undo commands, mirrored to `state_file()` so a run killed by SIGKILL or power
/// loss can be rolled back by the next start.
static UNDO: Mutex<Vec<Vec<String>>> = Mutex::new(Vec::new());

/// Poison-tolerant lock: cleanup must still work after a panic with the lock held.
fn undo_stack() -> MutexGuard<'static, Vec<Vec<String>>> {
    UNDO.lock().unwrap_or_else(|e| e.into_inner())
}

fn state_file() -> PathBuf {
    if cfg!(test) {
        std::env::temp_dir().join(format!("vpn-rs-state-{}", std::process::id()))
    } else {
        PathBuf::from("/run/vpn-rs/undo")
    }
}

/// One undo command per line, arguments separated by tabs.
fn save_undo(path: &Path, stack: &[Vec<String>]) -> Result<()> {
    if stack.is_empty() {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        };
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let text: String = stack.iter().map(|c| c.join("\t") + "\n").collect();
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn load_undo(path: &Path) -> Vec<Vec<String>> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|l| l.split('\t').map(String::from).collect())
        .collect()
}

fn persist(stack: &[Vec<String>]) {
    if let Err(e) = save_undo(&state_file(), stack) {
        eprintln!("warning: cannot save undo state: {e}");
    }
}

/// Undo changes left behind by a run that died without cleanup (SIGKILL, power loss).
fn recover_stale(path: &Path) {
    let stale = load_undo(path);
    if stale.is_empty() {
        return;
    }
    eprintln!(
        "warning: undoing {} change(s) from a crashed run",
        stale.len()
    );
    for undo in stale.iter().rev() {
        run_quiet(undo);
    }
    let _ = std::fs::remove_file(path);
}

/// Runs `cleanup` when dropped, including during a panic unwind.
struct CleanupGuard;

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        cleanup();
    }
}

fn run(args: &[&str]) -> Result<()> {
    let status = Command::new(args[0])
        .args(&args[1..])
        .status()
        .with_context(|| format!("cannot run {}", args[0]))?;
    if !status.success() {
        bail!("`{}` failed", args.join(" "));
    }
    Ok(())
}

fn run_quiet(args: &[String]) -> bool {
    Command::new(&args[0])
        .args(&args[1..])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Apply `cmd`, remembering `undo` for cleanup. Leftovers (`undo` still succeeding) are removed first.
fn apply(cmd: &[&str], undo: &[&str]) -> Result<()> {
    let undo: Vec<String> = undo.iter().map(|s| s.to_string()).collect();
    for _ in 0..16 {
        if !run_quiet(&undo) {
            break;
        }
    }
    // Record the undo before applying so a kill in between is still recoverable.
    let mut stack = undo_stack();
    stack.push(undo);
    persist(&stack);
    if let Err(e) = run(cmd) {
        stack.pop();
        persist(&stack);
        return Err(e);
    }
    Ok(())
}

/// Undo everything we changed, newest first (safe to call any time).
pub fn cleanup() {
    loop {
        let Some(undo) = undo_stack().pop() else {
            break;
        };
        run_quiet(&undo);
    }
    persist(&[]);
}

/// Route every allowed_ips network into the tunnel (0.0.0.0/0 is handled by `full_tunnel`).
pub fn add_routes(routes: &[Cidr]) -> Result<()> {
    for r in routes.iter().filter(|r| r.prefix > 0) {
        run(&[
            "ip",
            "route",
            "replace",
            &r.network().to_string(),
            "dev",
            DEVICE,
        ])?;
    }
    Ok(())
}

/// Send all traffic through the tunnel except our own (marked) UDP packets,
/// using policy routing like wg-quick. More specific routes in the main table
/// (e.g. the local LAN) keep working.
pub fn full_tunnel() -> Result<()> {
    std::fs::write("/proc/sys/net/ipv4/conf/all/src_valid_mark", "1")
        .context("cannot set src_valid_mark")?;
    run(&[
        "ip", "route", "replace", "default", "dev", DEVICE, "table", TABLE,
    ])?;
    let mark = FWMARK.to_string();
    apply(
        &["ip", "rule", "add", "not", "fwmark", &mark, "table", TABLE],
        &["ip", "rule", "del", "not", "fwmark", &mark, "table", TABLE],
    )?;
    apply(
        &[
            "ip",
            "rule",
            "add",
            "table",
            "main",
            "suppress_prefixlength",
            "0",
        ],
        &[
            "ip",
            "rule",
            "del",
            "table",
            "main",
            "suppress_prefixlength",
            "0",
        ],
    )?;
    eprintln!("full tunnel: all IPv4 traffic goes through {DEVICE}");
    Ok(())
}

/// Drop every outgoing packet that does not go through the tunnel, except our
/// own UDP packets and local traffic. All IPv6 is dropped (not tunneled).
pub fn kill_switch() -> Result<()> {
    let mark = FWMARK.to_string();
    let rule = |op| {
        [
            "iptables",
            op,
            "OUTPUT",
            "!",
            "-o",
            DEVICE,
            "-m",
            "mark",
            "!",
            "--mark",
            &mark,
            "-m",
            "addrtype",
            "!",
            "--dst-type",
            "LOCAL",
            "-j",
            "DROP",
        ]
    };
    apply(&rule("-I"), &rule("-D"))?;
    apply(
        &["ip6tables", "-I", "OUTPUT", "!", "-o", "lo", "-j", "DROP"],
        &["ip6tables", "-D", "OUTPUT", "!", "-o", "lo", "-j", "DROP"],
    )?;
    eprintln!("kill switch on: traffic outside the tunnel is blocked");
    Ok(())
}

/// Point the system resolver at `servers`.
pub fn set_dns(servers: &[Ipv4Addr]) -> Result<()> {
    let list: Vec<String> = servers.iter().map(|s| s.to_string()).collect();
    let uses_resolved =
        std::fs::read_link(RESOLV).is_ok_and(|t| t.to_string_lossy().contains("systemd/resolve"));
    if uses_resolved {
        let mut cmd = vec!["resolvectl", "dns", DEVICE];
        cmd.extend(list.iter().map(String::as_str));
        apply(&cmd, &["resolvectl", "revert", DEVICE])?;
        run(&["resolvectl", "domain", DEVICE, "~."])?;
    } else {
        // Keep an existing backup: it is the original from before a crashed run.
        {
            let mut stack = undo_stack();
            stack.push(["mv", RESOLV_BACKUP, RESOLV].map(String::from).to_vec());
            persist(&stack);
        }
        if !Path::new(RESOLV_BACKUP).exists() {
            std::fs::rename(RESOLV, RESOLV_BACKUP).context("cannot back up resolv.conf")?;
        }
        let text: String = list.iter().map(|s| format!("nameserver {s}\n")).collect();
        // Temp file + rename so resolv.conf is never half-written.
        let tmp = format!("{RESOLV}.vpn-rs-tmp");
        std::fs::write(&tmp, format!("# written by vpn-rs\n{text}"))
            .and_then(|()| std::fs::rename(&tmp, RESOLV))
            .context("cannot write resolv.conf")?;
    }
    eprintln!("DNS: {}", list.join(", "));
    Ok(())
}

/// Enable IPv4 forwarding and masquerade `subnet` out of `out_if`.
pub fn enable_nat(subnet: Cidr, out_if: &str) -> Result<()> {
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").context("cannot enable ip_forward")?;
    let s = subnet.to_string();
    let rule = |op| {
        [
            "iptables",
            "-t",
            "nat",
            op,
            "POSTROUTING",
            "-s",
            &s,
            "-o",
            out_if,
            "-j",
            "MASQUERADE",
        ]
    };
    apply(&rule("-A"), &rule("-D")).context("cannot set up NAT")?;
    // Hosts with FORWARD policy DROP (e.g. Docker sets it) would otherwise drop the
    // clients' traffic after a successful handshake. Insert at the top so the rules
    // win over chains added by other tools.
    let out = |op| ["iptables", op, "FORWARD", "-s", &s, "-j", "ACCEPT"];
    apply(&out("-I"), &out("-D")).context("cannot allow forwarding from clients")?;
    let back = |op| {
        [
            "iptables",
            op,
            "FORWARD",
            "-d",
            &s,
            "-m",
            "conntrack",
            "--ctstate",
            "RELATED,ESTABLISHED",
            "-j",
            "ACCEPT",
        ]
    };
    apply(&back("-I"), &back("-D")).context("cannot allow forwarding to clients")?;
    eprintln!("NAT: {subnet} -> {out_if}");
    Ok(())
}

/// Desktop entry point: create the TUN device, configure the host, run the
/// tunnel and undo everything on exit.
pub fn up(cfg: Config) -> Result<()> {
    let tun = DeviceBuilder::new()
        .name(DEVICE)
        .ipv4(cfg.address.addr, cfg.address.prefix, None)
        .mtu(tunnel::MTU)
        .build_sync()
        .context("cannot create TUN device (need CAP_NET_ADMIN)")?;
    let sock = UdpSocket::bind(("0.0.0.0", cfg.listen_port)).context("cannot bind UDP socket")?;
    eprintln!(
        "tunnel {DEVICE} up, address {}, udp {}",
        cfg.address,
        sock.local_addr()?
    );

    ctrlc::set_handler(|| {
        cleanup();
        std::process::exit(0);
    })?;
    recover_stale(&state_file());
    // Undo host changes on every exit path, including a panic unwind.
    let _guard = CleanupGuard;
    setup_host(&cfg, &sock)
        .and_then(|()| tunnel::run(cfg, tun, sock, Arc::new(AtomicBool::new(false))))
}

/// Routes, full tunnel, kill switch, DNS and NAT; undone by `cleanup`.
fn setup_host(cfg: &Config, sock: &UdpSocket) -> Result<()> {
    let routes: Vec<Cidr> = cfg
        .peers
        .iter()
        .flat_map(|p| p.allowed_ips.clone())
        .collect();
    add_routes(&routes)?;
    if cfg.full_tunnel() {
        set_mark(sock, FWMARK)?;
        full_tunnel()?;
    }
    if cfg.kill_switch {
        kill_switch()?;
    }
    if !cfg.dns.is_empty() {
        set_dns(&cfg.dns)?;
    }
    if let Some(out) = &cfg.nat_interface {
        enable_nat(cfg.address.network(), out)?;
    }
    Ok(())
}

/// Set SO_MARK so our own UDP packets skip the tunnel routes (and the kill switch).
fn set_mark(sock: &UdpSocket, mark: u32) -> Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: valid socket fd and a correctly sized u32 option value.
    let r = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const u32).cast(),
            size_of::<u32>() as libc::socklen_t,
        )
    };
    if r != 0 {
        return Err(std::io::Error::last_os_error()).context("cannot set SO_MARK");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(args: &[&str]) -> Vec<String> {
        args.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn constants_are_consistent() {
        assert!(DEVICE.len() <= 15, "Linux interface name limit");
        assert_eq!(TABLE, FWMARK.to_string());
    }

    #[test]
    fn run_quiet_reports_exit_status() {
        assert!(run_quiet(&s(&["true"])));
        assert!(!run_quiet(&s(&["false"])));
        assert!(!run_quiet(&s(&["/nonexistent/vpn-rs-test-cmd"])));
    }

    #[test]
    fn run_errors() {
        assert!(run(&["true"]).is_ok());
        let e = run(&["false"]).unwrap_err().to_string();
        assert_eq!(e, "`false` failed");
        let e = run(&["sh", "-c", "exit 3"]).unwrap_err().to_string();
        assert!(e.contains("exit 3"), "{e}");
        let e = run(&["/nonexistent/vpn-rs-test-cmd"])
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("cannot run /nonexistent"), "{e}");
    }

    #[test]
    fn add_routes_skips_default_route_and_empty_list() {
        assert!(add_routes(&[]).is_ok());
        // prefix 0 is handled by full_tunnel, so no `ip` command runs
        assert!(add_routes(&[Cidr::parse("0.0.0.0/0").unwrap()]).is_ok());
    }

    // Only test touching the global UNDO stack, so it cannot race other tests.
    #[test]
    fn apply_removes_leftovers_then_cleanup_undoes() {
        let dir = std::env::temp_dir().join(format!("vpn-rs-net-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("marker");
        let fs = f.to_str().unwrap();

        // A failing command is an error and registers no undo.
        assert!(apply(&["false"], &["false"]).is_err());
        assert!(undo_stack().is_empty());

        // Leftover from a "crashed run": undo succeeds once, then fails, so it
        // is removed exactly once before the command re-creates it.
        std::fs::write(&f, "old").unwrap();
        apply(&["sh", "-c", &format!("echo new > {fs}")], &["rm", fs]).unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "new\n");
        assert_eq!(undo_stack().len(), 1);

        cleanup();
        assert!(!f.exists());
        assert!(undo_stack().is_empty());
        cleanup(); // safe to call again
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn state_file_roundtrip_and_recovery() {
        let dir = std::env::temp_dir().join(format!("vpn-rs-state-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("sub").join("undo");
        let marker = dir.join("marker");
        let ms = marker.to_str().unwrap();

        assert!(load_undo(&path).is_empty());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&marker, "x").unwrap();
        // Replayed newest first: `rm` runs before the (then failing) second `rm`.
        let stack = vec![s(&["rm", ms]), s(&["sh", "-c", &format!("test -e {ms}")])];
        save_undo(&path, &stack).unwrap();
        assert_eq!(load_undo(&path), stack);

        recover_stale(&path);
        assert!(!marker.exists(), "stale undo was replayed");
        assert!(!path.exists(), "state file removed");
        recover_stale(&path); // no file: no-op

        save_undo(&path, &stack).unwrap();
        save_undo(&path, &[]).unwrap();
        assert!(!path.exists());
        save_undo(&path, &[]).unwrap(); // already gone is fine
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
