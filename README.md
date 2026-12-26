# vpn-rs

Own VPN written in Rust: a Noise-encrypted UDP tunnel between a Linux server and client
with an Android app.

## Protocol
- Handshake: `Noise_IK_25519_ChaChaPoly_BLAKE2s` with static keys; the init carries a
  timestamp so replayed handshakes are rejected.
- Data: ChaCha20-Poly1305 per packet with an explicit 64-bit nonce and a 128-packet replay window.
  Each packet carries the receiver's random session index, so the server finds the peer
  without relying on its UDP address.
- Initiators rekey every 120 s (or after 30 s of silence); sessions older than 180 s are rejected.
  Keepalives every 10 s.
- The server follows a client to its new address after any authenticated packet (roaming).

## Routing
- Outgoing packets go to the peer whose `allowed_ips` match the destination best (longest prefix).
- Incoming packets are dropped unless their source is in the sending peer's `allowed_ips`.
- On start, a route into the tunnel is added for every `allowed_ips` network.
- `nat_interface` (server) enables IPv4 forwarding and adds an `iptables` MASQUERADE rule for the
  tunnel subnet, removed again on exit. Forwarding also lets clients reach each other.
  If your firewall has a `FORWARD` drop policy, allow the tunnel interface there.

## Full tunnel, kill switch and DNS (client)
- `allowed_ips = ["0.0.0.0/0"]` sends all IPv4 traffic through the tunnel. Our own UDP packets
  carry fwmark 51820 and bypass it via policy routing (like wg-quick); more specific routes in
  the main table, such as the local LAN, keep working.
- `kill_switch = true` drops every outgoing packet that does not leave through the tunnel
  (except local traffic and our own UDP packets), and all IPv6, which is not tunneled.
  Without the kill switch, IPv6 traffic bypasses the VPN.
- `dns = ["1.1.1.1"]` sets the resolver: through `resolvectl` if `/etc/resolv.conf` points to
  systemd-resolved, otherwise by swapping `/etc/resolv.conf` (backup: `/etc/resolv.conf.vpn-rs`).
- The interface is always named `vpn0`.
- On exit (Ctrl-C, SIGTERM) every change is undone. After a crash (`kill -9`) the kill switch stays
  on (fail closed); the next `vpn up` removes the leftovers before setting up again.

## Usage
```
cargo build --release
vpn genkey > server.key
vpn pubkey < server.key
```

`server.toml`:
```toml
private_key = "<server private key>"
address = "10.8.0.1/24"
listen_port = 51820
nat_interface = "eth0"    # optional: give clients internet access through the server

[[peer]]
public_key = "<client 1 public key>"
allowed_ips = ["10.8.0.2/32"]

[[peer]]
public_key = "<client 2 public key>"
allowed_ips = ["10.8.0.3/32"]
```

`client.toml`:
```toml
private_key = "<client private key>"
address = "10.8.0.2/24"

[[peer]]
public_key = "<server public key>"
allowed_ips = ["10.8.0.0/24"]   # add more networks to send them through the server
endpoint = "vpn.example.com:51820"
```

Full-tunnel client: use `allowed_ips = ["0.0.0.0/0"]` and optionally add above `[[peer]]`:
```toml
dns = ["1.1.1.1"]
kill_switch = true
```

Run `sudo vpn up server.toml` on the server and `sudo vpn up client.toml` on each client
(needs `CAP_NET_ADMIN`). Then `ping 10.8.0.1` from a client.

## Server on a Raspberry Pi (on demand)
`scripts/pi-vpn` runs the server on a 64-bit Raspberry Pi as the systemd service `vpn-rs`. It never starts at
boot and is memory-capped (`LimitAS=256M`, plus `MemoryMax=64M` where cgroups allow; `deploy/vpn-rs.service`), so it only uses memory while you need it.
Control it over SSH from another computer (asks for the Pi's sudo password):
```
export VPN_HOST=pi@raspberrypi.local   # SSH name or address of your Pi
scripts/pi-vpn deploy    # cross-compile (cargo-zigbuild), copy binary + server.toml, install unit
scripts/pi-vpn start     # or: stop, restart, status (shows memory use), logs
```
The port forward is opened via UPnP when the service starts and removed when it stops
(`deploy/vpn-upnp`), so the port is only open while the VPN runs and survives router reboots.
It handles chained NAT (ISP modem + own router): copy `deploy/upnp.env.example` to `upnp.env`
(git-ignored) and list each router, innermost first; find them with an SSDP `M-SEARCH`.
`scripts/pi-vpn status` shows memory use and the current forwards. `server.toml`, `client*.toml` and `*.key`
contain private keys and are git-ignored.

Setting up another machine for `pi-vpn` (start/stop/status/logs only need SSH to the Pi):
```
rustup target add aarch64-unknown-linux-gnu
cargo install cargo-zigbuild --locked   # also needs zig on PATH (ziglang.org or your distro)
scp <first machine>:<repo>/server.toml <first machine>:<repo>/upnp.env .   # only for deploy; umask 077 first
```
The first SSH connection asks you to confirm the Pi's host key.

## Android app
`android/` holds the app: the Rust core is built as `libvpn_rs.so` (`src/android.rs` has the JNI
bindings) and runs inside an Android `VpnService`.

Build (needs the Android SDK + NDK and rustup with the Android targets):
```
rustup target add aarch64-linux-android x86_64-linux-android
cd android && ./gradlew assembleDebug   # runs build-rust.sh first
adb install app/build/outputs/apk/debug/app-debug.apk
```

No Android SDK? CI builds a debug APK on every run (artifact `vpn-rs-debug-apk`):
```
gh run download -R nvmchris/vpn-rs-public -n vpn-rs-debug-apk
```

Import a client config by pasting it, or by scanning `vpn qr client.toml` (the QR code contains
the private key). Allowed IPs become routes, `dns` becomes the VPN's DNS. `kill_switch` and
`nat_interface` are ignored on Android: for a kill switch, enable *Always-on VPN* and
*Block connections without VPN* for vpn-rs in the Android VPN settings.

## Tests
```
cargo test
./tests/netns.sh   # rootless: server, three clients and a "wan" host in network namespaces;
                   # checks client<->server, client<->client, NAT, roaming, full tunnel,
                   # kill switch, DNS, crash recovery and clean teardown
tests/emulator.sh split   # Android app on the emulator against a rootless local server:
tests/emulator.sh full    # connect, ping through the tunnel, full tunnel, disconnect, reconnect
```

The emulator test needs an AVD named `vpnrs-test` (override with `AVD=...`):
```
sdkmanager "emulator" "system-images;android-36;default;x86_64"
avdmanager create avd -n vpnrs-test -k "system-images;android-36;default;x86_64" -d pixel_6
```
It boots the emulator headless if none is running, runs the server in a user namespace behind a
UDP relay on `127.0.0.1:51820` (the emulator's `10.0.2.2`), imports the config and grants VPN
consent via adb.

## Workflow
- One issue + one branch per feature: `feat/<issue>-<name>`
- Commits: Conventional Commits (`feat(scope): add thing`)
- Merge via pull request into `main`

## License
[MIT](LICENSE). Owner: nvmchris
