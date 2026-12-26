//! Tunnel protocol.
//!
//! Wire format (all over UDP, integers big-endian):
//!   [1][sender idx u32][noise IK msg 1]                  handshake init, payload = u64 timestamp
//!   [2][sender idx u32][receiver idx u32][noise IK msg 2] handshake response
//!   [3][receiver idx u32][nonce u64][ciphertext]          data; empty plaintext = keepalive
//!
//! Every session gets a random local index; the other side puts it in each data
//! packet so we find the peer and session without relying on its UDP address.
//! A peer with an endpoint is the initiator: it re-handshakes every REKEY_AFTER,
//! or when it has heard nothing for DEAD_AFTER. The previous session is kept so
//! in-flight packets still decrypt during a rekey.

use crate::config::{Config, PeerConfig};
use anyhow::{Context, Result, bail};
use snow::{Builder, HandshakeState, StatelessTransportState};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tun_rs::SyncDevice;

const PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
const MSG_INIT: u8 = 1;
const MSG_RESP: u8 = 2;
const MSG_DATA: u8 = 3;
const DATA_HEADER: usize = 13;
pub const MTU: u16 = 1420;
const KEEPALIVE_AFTER: Duration = Duration::from_secs(10);
const REKEY_AFTER: Duration = Duration::from_secs(120);
const REJECT_AFTER: Duration = Duration::from_secs(180);
const DEAD_AFTER: Duration = Duration::from_secs(30);
const HANDSHAKE_RETRY: Duration = Duration::from_secs(5);
const BUF: usize = 65535;
/// How often blocking loops wake up to check the stop flag.
const TICK: Duration = Duration::from_secs(1);

/// Sliding window replay protection (last 128 nonces).
#[derive(Default)]
struct ReplayWindow {
    highest: u64,
    bitmap: u128,
    seen_any: bool,
}

impl ReplayWindow {
    /// Returns true if `n` is new; records it.
    fn accept(&mut self, n: u64) -> bool {
        if !self.seen_any || n > self.highest {
            let shift = if self.seen_any { n - self.highest } else { 0 };
            self.bitmap = if shift >= 128 {
                0
            } else {
                self.bitmap << shift
            };
            self.bitmap |= 1;
            self.highest = n;
            self.seen_any = true;
            return true;
        }
        let back = self.highest - n;
        if back >= 128 || self.bitmap & (1 << back) != 0 {
            return false;
        }
        self.bitmap |= 1 << back;
        true
    }
}

struct Session {
    transport: StatelessTransportState,
    local_index: u32,
    remote_index: u32,
    send_nonce: u64,
    replay: ReplayWindow,
    created: Instant,
}

impl Session {
    fn expired(&self) -> bool {
        self.created.elapsed() > REJECT_AFTER
    }
}

struct Peer {
    cfg: PeerConfig,
    current: Option<Session>,
    previous: Option<Session>,
    /// Initiator: handshake (and its local index) waiting for a response.
    pending: Option<(HandshakeState, u32)>,
    last_init_sent: Option<Instant>,
    /// Responder: newest handshake timestamp accepted (blocks replayed inits).
    last_timestamp: u64,
    /// Initiator: last handshake timestamp sent; keeps ours strictly increasing
    /// even if the wall clock steps back.
    last_ts_sent: u64,
    addr: Option<SocketAddr>,
    last_sent: Instant,
    last_received: Instant,
}

struct State {
    peers: Vec<Peer>,
    /// Local session index -> peer position.
    index: HashMap<u32, usize>,
}

impl State {
    fn new_index(&self) -> u32 {
        loop {
            let i = getrandom::u32().expect("system RNG");
            let pending = self
                .peers
                .iter()
                .any(|p| p.pending.as_ref().is_some_and(|x| x.1 == i));
            if !self.index.contains_key(&i) && !pending {
                return i;
            }
        }
    }

    /// Make `s` the peer's current session; the old current becomes previous.
    fn install(&mut self, p: usize, s: Session) {
        self.index.insert(s.local_index, p);
        let peer = &mut self.peers[p];
        if let Some(old) = peer.previous.take() {
            self.index.remove(&old.local_index);
        }
        peer.previous = peer.current.replace(s);
        peer.last_received = Instant::now();
    }

    /// Peer whose allowed_ips best (longest prefix) match `ip`.
    fn route(&self, ip: Ipv4Addr) -> Option<usize> {
        self.peers
            .iter()
            .enumerate()
            .flat_map(|(i, p)| p.cfg.allowed_ips.iter().map(move |c| (i, c)))
            .filter(|(_, c)| c.contains(ip))
            .max_by_key(|(_, c)| c.prefix)
            .map(|(i, _)| i)
    }
}

/// Pre-crypto limiter for handshake initiations: a token bucket per source IP
/// (bounded map) plus a global bucket. Single-threaded use (udp_loop only).
struct InitLimiter {
    per_ip: HashMap<std::net::IpAddr, Bucket>,
    global: Bucket,
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn take(&mut self, now: Instant, burst: f64, rate: f64) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * rate).min(burst);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

const INIT_IP_BURST: f64 = 5.0;
const INIT_IP_RATE: f64 = 1.0; // per second
const INIT_GLOBAL_BURST: f64 = 100.0;
const INIT_GLOBAL_RATE: f64 = 100.0; // per second
const INIT_MAX_TRACKED: usize = 1024;

impl InitLimiter {
    fn new(now: Instant) -> Self {
        Self {
            per_ip: HashMap::new(),
            global: Bucket {
                tokens: INIT_GLOBAL_BURST,
                last: now,
            },
        }
    }

    /// True if an init from `ip` may proceed to crypto.
    fn allow(&mut self, ip: std::net::IpAddr, now: Instant) -> bool {
        if !self.global.take(now, INIT_GLOBAL_BURST, INIT_GLOBAL_RATE) {
            return false;
        }
        if !self.per_ip.contains_key(&ip) && self.per_ip.len() >= INIT_MAX_TRACKED {
            // shortcut: O(n) eviction of the oldest entry, fine at n=1024 and
            // only reached under flood; use an LRU if the cap grows.
            if let Some(oldest) = self
                .per_ip
                .iter()
                .min_by_key(|(_, b)| b.last)
                .map(|(k, _)| *k)
            {
                self.per_ip.remove(&oldest);
            }
        }
        let b = self.per_ip.entry(ip).or_insert(Bucket {
            tokens: INIT_IP_BURST,
            last: now,
        });
        b.take(now, INIT_IP_BURST, INIT_IP_RATE)
    }
}

struct Tunnel {
    private_key: zeroize::Zeroizing<[u8; 32]>,
    sock: UdpSocket,
    tun: SyncDevice,
    state: Mutex<State>,
    stop: Arc<AtomicBool>,
}

/// Run the tunnel on an existing TUN device and UDP socket until `stop` is set
/// or the TUN device fails. Host setup (routes, DNS, ...) is the caller's job.
pub fn run(cfg: Config, tun: SyncDevice, sock: UdpSocket, stop: Arc<AtomicBool>) -> Result<()> {
    sock.set_read_timeout(Some(TICK))?;
    let now = Instant::now();
    let peers = cfg
        .peers
        .into_iter()
        .map(|cfg| Peer {
            addr: cfg.endpoint,
            cfg,
            current: None,
            previous: None,
            pending: None,
            last_init_sent: None,
            last_timestamp: 0,
            last_ts_sent: 0,
            last_sent: now,
            last_received: now,
        })
        .collect();
    let t = Arc::new(Tunnel {
        private_key: cfg.private_key,
        sock,
        tun,
        state: Mutex::new(State {
            peers,
            index: HashMap::new(),
        }),
        stop,
    });

    let t2 = t.clone();
    let tun_thread = thread::spawn(move || t2.tun_loop());
    let t3 = t.clone();
    let timer_thread = thread::spawn(move || t3.timer_loop());
    let udp = t.udp_loop();
    t.stop.store(true, Ordering::SeqCst);
    let tun = tun_thread.join().expect("tun thread panicked");
    timer_thread.join().expect("timer thread panicked");
    udp.and(tun)
}

/// Wall-clock nanoseconds since the Unix epoch (wire format), saturating at u64::MAX.
fn wall_nanos() -> Result<u64> {
    let n = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    Ok(u64::try_from(n).unwrap_or(u64::MAX))
}

/// Handshake timestamp to send: the wall clock, but strictly after `last_sent`
/// so a backwards clock step cannot make the responder see a replay. The
/// responder's replay check stays strict. shortcut: not persisted, so a
/// restart with a clock behind the previous run still waits for it to catch up.
fn next_timestamp(wall: u64, last_sent: u64) -> u64 {
    wall.max(last_sent.saturating_add(1))
}

/// Take the peer's pending handshake and process `resp` with it. The state is
/// dropped even on failure: snow cannot roll back a failed read, so reusing it
/// would let a forged response corrupt it (RUSTSEC-2026-0626). The retry timer
/// starts a fresh handshake.
fn finish_pending(peer: &mut Peer, resp: &[u8]) -> Result<HandshakeState> {
    let (mut hs, _) = peer.pending.take().context("no pending handshake")?;
    hs.read_message(resp, &mut [0u8; 64])?;
    Ok(hs)
}

/// IPv4 source or destination address of a packet (None for non-IPv4).
fn ipv4_addr(packet: &[u8], dst: bool) -> Option<Ipv4Addr> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let at = if dst { 16 } else { 12 };
    Some(Ipv4Addr::new(
        packet[at],
        packet[at + 1],
        packet[at + 2],
        packet[at + 3],
    ))
}

/// Wait up to `timeout` for the device to have a packet.
fn readable(dev: &impl AsRawFd, timeout: Duration) -> std::io::Result<bool> {
    let mut fds = libc::pollfd {
        fd: dev.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd.
    let r = unsafe { libc::poll(&mut fds, 1, timeout.as_millis() as libc::c_int) };
    match r {
        0 => Ok(false),
        r if r > 0 && fds.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 => {
            Err(std::io::Error::other("TUN device closed"))
        }
        r if r > 0 => Ok(true),
        _ => {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                Ok(false)
            } else {
                Err(e)
            }
        }
    }
}

fn be_u32(b: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(..4)?.try_into().ok()?))
}

impl Tunnel {
    fn builder(&self) -> Builder<'_> {
        Builder::new(PATTERN.parse().expect("valid pattern"))
            .local_private_key(&self.private_key[..])
            .expect("key length")
    }

    /// Encrypt and send one plaintext packet to peer `p` (empty = keepalive).
    fn send_data(&self, st: &mut State, p: usize, plain: &[u8]) {
        let peer = &mut st.peers[p];
        let (Some(s), Some(addr)) = (peer.current.as_mut(), peer.addr) else {
            return;
        };
        if s.expired() {
            return;
        }
        let mut out = vec![0u8; DATA_HEADER + plain.len() + 16];
        out[0] = MSG_DATA;
        out[1..5].copy_from_slice(&s.remote_index.to_be_bytes());
        out[5..13].copy_from_slice(&s.send_nonce.to_be_bytes());
        let Ok(n) = s
            .transport
            .write_message(s.send_nonce, plain, &mut out[DATA_HEADER..])
        else {
            return;
        };
        s.send_nonce += 1;
        if self.sock.send_to(&out[..DATA_HEADER + n], addr).is_ok() {
            peer.last_sent = Instant::now();
        }
    }

    fn send_init(&self, st: &mut State, p: usize) -> Result<()> {
        let local_index = st.new_index();
        let peer = &mut st.peers[p];
        let mut hs = self
            .builder()
            .remote_public_key(&peer.cfg.public_key)?
            .build_initiator()?;
        let ts = next_timestamp(wall_nanos()?, peer.last_ts_sent);
        peer.last_ts_sent = ts;
        let mut out = [0u8; 256];
        out[0] = MSG_INIT;
        out[1..5].copy_from_slice(&local_index.to_be_bytes());
        let n = hs.write_message(&ts.to_be_bytes(), &mut out[5..])?;
        peer.pending = Some((hs, local_index));
        peer.last_init_sent = Some(Instant::now());
        if let Some(addr) = peer.addr {
            self.sock.send_to(&out[..5 + n], addr)?;
        }
        Ok(())
    }

    /// Responder: authenticate the initiator, reply and switch to the new session.
    fn handle_init(&self, st: &mut State, msg: &[u8], from: SocketAddr) -> Result<()> {
        let remote_index = be_u32(msg).context("short packet")?;
        let mut hs = self.builder().build_responder()?;
        let mut payload = [0u8; 64];
        let n = hs.read_message(&msg[4..], &mut payload)?;
        let key = hs.get_remote_static().context("no static key")?;
        let p = st
            .peers
            .iter()
            .position(|p| p.cfg.public_key == key)
            .context("unknown peer key")?;
        let ts = u64::from_be_bytes(payload[..n].try_into().context("bad timestamp")?);
        if ts <= st.peers[p].last_timestamp {
            bail!("replayed handshake");
        }

        let local_index = st.new_index();
        let mut out = [0u8; 256];
        out[0] = MSG_RESP;
        out[1..5].copy_from_slice(&local_index.to_be_bytes());
        out[5..9].copy_from_slice(&remote_index.to_be_bytes());
        let n = hs.write_message(&[], &mut out[9..])?;
        self.sock.send_to(&out[..9 + n], from)?;

        let session = Session {
            transport: hs.into_stateless_transport_mode()?,
            local_index,
            remote_index,
            send_nonce: 0,
            replay: ReplayWindow::default(),
            created: Instant::now(),
        };
        st.install(p, session);
        st.peers[p].last_timestamp = ts;
        st.peers[p].addr = Some(from);
        eprintln!("handshake with peer #{} at {from} complete", p + 1);
        Ok(())
    }

    /// Initiator: finish the handshake matching the response's receiver index.
    fn handle_resp(&self, st: &mut State, msg: &[u8], from: SocketAddr) -> Result<()> {
        let remote_index = be_u32(msg).context("short packet")?;
        let local_index = be_u32(&msg[4..]).context("short packet")?;
        let p = st
            .peers
            .iter()
            .position(|p| p.pending.as_ref().is_some_and(|x| x.1 == local_index))
            .context("no matching handshake")?;
        let hs = finish_pending(&mut st.peers[p], &msg[8..])?;
        let session = Session {
            transport: hs.into_stateless_transport_mode()?,
            local_index,
            remote_index,
            send_nonce: 0,
            replay: ReplayWindow::default(),
            created: Instant::now(),
        };
        st.install(p, session);
        eprintln!("handshake with peer #{} at {from} complete", p + 1);
        Ok(())
    }

    /// Decrypt a data packet; returns the plaintext length.
    fn handle_data(
        &self,
        st: &mut State,
        msg: &[u8],
        from: SocketAddr,
        out: &mut [u8],
    ) -> Result<usize> {
        let index = be_u32(msg).context("short packet")?;
        let nonce = u64::from_be_bytes(msg.get(4..12).context("short packet")?.try_into()?);
        let &p = st.index.get(&index).context("unknown session")?;
        let peer = &mut st.peers[p];
        let s = [peer.current.as_mut(), peer.previous.as_mut()]
            .into_iter()
            .flatten()
            .find(|s| s.local_index == index)
            .context("session gone")?;
        if s.expired() {
            bail!("session expired");
        }
        let n = s
            .transport
            .read_message(nonce, &msg[12..], out)
            .ok()
            .context("decrypt failed")?;
        if !s.replay.accept(nonce) {
            bail!("replayed packet");
        }
        // Authenticated: the peer is really at `from` now (roaming).
        peer.addr = Some(from);
        peer.last_received = Instant::now();
        if n > 0 {
            let src = ipv4_addr(&out[..n], false).context("not IPv4")?;
            if !peer.cfg.allowed_ips.iter().any(|c| c.contains(src)) {
                bail!("source {src} not in peer's allowed_ips");
            }
        }
        Ok(n)
    }

    fn udp_loop(&self) -> Result<()> {
        let mut buf = vec![0u8; BUF];
        let mut plain = vec![0u8; BUF];
        let mut limiter = InitLimiter::new(Instant::now());
        while !self.stop.load(Ordering::SeqCst) {
            let (len, from) = match self.sock.recv_from(&mut buf) {
                Ok(r) => r,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let Some((&kind, msg)) = buf[..len].split_first() else {
                continue;
            };
            if kind == MSG_INIT && !limiter.allow(from.ip(), Instant::now()) {
                continue; // dropped before any DH/crypto or lock
            }
            // shortcut: handshake crypto still runs under the state lock; the
            // limiter bounds its cost. Moving it out needs a State refactor.
            let mut st = self.state.lock().unwrap();
            let result = match kind {
                MSG_INIT => self.handle_init(&mut st, msg, from),
                MSG_RESP => self.handle_resp(&mut st, msg, from),
                MSG_DATA => self.handle_data(&mut st, msg, from, &mut plain).map(|n| {
                    drop(st);
                    if n > 0 {
                        let _ = self.tun.send(&plain[..n]);
                    }
                }),
                _ => Ok(()),
            };
            if let Err(e) = result {
                eprintln!("dropped packet from {from}: {e}");
            }
        }
        Ok(())
    }

    fn tun_loop(&self) -> Result<()> {
        let mut buf = vec![0u8; BUF];
        let result = loop {
            if self.stop.load(Ordering::SeqCst) {
                break Ok(());
            }
            match readable(&self.tun, TICK) {
                Ok(false) => continue,
                Ok(true) => {}
                Err(e) => break Err(e),
            }
            let n = match self.tun.recv(&mut buf) {
                Ok(n) => n,
                Err(e) => break Err(e),
            };
            let Some(dst) = ipv4_addr(&buf[..n], true) else {
                continue;
            };
            let mut st = self.state.lock().unwrap();
            if let Some(p) = st.route(dst) {
                self.send_data(&mut st, p, &buf[..n]);
            }
        };
        self.stop.store(true, Ordering::SeqCst);
        result.context("TUN device failed")
    }

    fn timer_loop(&self) {
        while !self.stop.load(Ordering::SeqCst) {
            {
                let mut st = self.state.lock().unwrap();
                let now = Instant::now();
                for p in 0..st.peers.len() {
                    let peer = &st.peers[p];
                    if peer.cfg.endpoint.is_some() {
                        let need = match &peer.current {
                            None => true,
                            Some(s) => {
                                now - s.created > REKEY_AFTER
                                    || now - peer.last_received > DEAD_AFTER
                            }
                        };
                        let can_retry = peer
                            .last_init_sent
                            .is_none_or(|t| now - t > HANDSHAKE_RETRY);
                        if need
                            && can_retry
                            && let Err(e) = self.send_init(&mut st, p)
                        {
                            eprintln!("handshake send to peer #{} failed: {e}", p + 1);
                        }
                    }
                    if now - st.peers[p].last_sent > KEEPALIVE_AFTER {
                        self.send_data(&mut st, p, &[]);
                    }
                }
            }
            thread::sleep(TICK);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timestamp_survives_backwards_clock_step() {
        let a = next_timestamp(1_000, 0);
        assert_eq!(a, 1_000);
        // clock stepped back: still strictly increasing
        let b = next_timestamp(500, a);
        assert!(b > a);
        // same instant twice
        assert!(next_timestamp(500, b) > b);
        // clock recovers
        assert_eq!(next_timestamp(5_000, b), 5_000);
        assert_eq!(next_timestamp(1, u64::MAX), u64::MAX);
    }

    #[test]
    fn limiter_burst_refill_and_bound() {
        let t0 = Instant::now();
        let mut l = InitLimiter::new(t0);
        let ip = "10.0.0.1".parse().unwrap();
        for _ in 0..INIT_IP_BURST as usize {
            assert!(l.allow(ip, t0));
        }
        assert!(!l.allow(ip, t0));
        assert!(l.allow(ip, t0 + Duration::from_secs(2)));
        // other sources unaffected
        assert!(l.allow("10.0.0.2".parse().unwrap(), t0));
        // bounded memory
        let mut l = InitLimiter::new(t0);
        for i in 0..(INIT_MAX_TRACKED as u32 * 2) {
            let ip = std::net::IpAddr::from(Ipv4Addr::from(i));
            let _ = l.allow(ip, t0 + Duration::from_secs(i as u64 / 50));
        }
        assert!(l.per_ip.len() <= INIT_MAX_TRACKED);
    }
    #[test]
    fn limiter_global_cap() {
        let t0 = Instant::now();
        let mut l = InitLimiter::new(t0);
        let ok = (0..300u32)
            .filter(|i| l.allow(std::net::IpAddr::from(Ipv4Addr::from(*i)), t0))
            .count();
        assert_eq!(ok, INIT_GLOBAL_BURST as usize);
    }
    use super::{Peer, ReplayWindow, be_u32, finish_pending, ipv4_addr};
    use crate::config::PeerConfig;
    use std::time::Instant;

    #[test]
    fn replay_window() {
        let mut w = ReplayWindow::default();
        assert!(w.accept(0));
        assert!(!w.accept(0));
        assert!(w.accept(5));
        assert!(w.accept(3));
        assert!(!w.accept(3));
        assert!(w.accept(200));
        assert!(!w.accept(5)); // too old
        assert!(w.accept(199));
    }

    #[test]
    fn replay_window_extremes() {
        let mut w = ReplayWindow::default();
        assert!(w.accept(u64::MAX));
        assert!(!w.accept(u64::MAX));
        assert!(!w.accept(0));
        assert!(w.accept(u64::MAX - 1));
    }

    #[test]
    fn malformed_packets_do_not_panic() {
        assert_eq!(be_u32(&[]), None);
        assert_eq!(be_u32(&[0, 0, 1]), None);
        assert_eq!(be_u32(&[0, 0, 0, 7, 9]), Some(7));
        assert_eq!(ipv4_addr(&[], true), None);
        assert_eq!(ipv4_addr(&[0x45; 19], false), None); // too short
        assert_eq!(ipv4_addr(&[0x60; 40], false), None); // IPv6
        let mut p = [0u8; 20];
        p[0] = 0x45;
        p[16..20].copy_from_slice(&[10, 8, 0, 2]);
        assert_eq!(ipv4_addr(&p, true), Some("10.8.0.2".parse().unwrap()));
    }

    #[test]
    fn failed_response_drops_pending_handshake() {
        let key = [7u8; 32];
        let hs = snow::Builder::new(super::PATTERN.parse().unwrap())
            .local_private_key(&key)
            .unwrap()
            .remote_public_key(&[9u8; 32])
            .unwrap()
            .build_initiator()
            .unwrap();
        let now = Instant::now();
        let mut peer = Peer {
            cfg: PeerConfig {
                public_key: [9u8; 32],
                allowed_ips: vec![],
                endpoint: None,
            },
            current: None,
            previous: None,
            pending: Some((hs, 1)),
            last_init_sent: None,
            last_timestamp: 0,
            last_ts_sent: 0,
            addr: None,
            last_sent: now,
            last_received: now,
        };
        assert!(finish_pending(&mut peer, &[0u8; 48]).is_err());
        assert!(peer.pending.is_none());
    }
}
