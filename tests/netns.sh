#!/usr/bin/env bash
# Rootless integration test in network namespaces:
#   c1 --veth-- srv --veth-- c2      clients with split tunnel (10.8.0.0/24 + wan)
#              /  \
#   c3 --veth-/    wan (198.51.100.2)   c3: full tunnel + kill switch + DNS
# wan is reachable from clients only through the tunnel and server NAT.
set -euo pipefail

BIN="$(realpath "${BIN:-target/debug/vpn}")"
if [ -z "${IN_NS:-}" ]; then
  exec unshare -Urnm env IN_NS=1 BIN="$BIN" bash "$0"
fi

dir="$(mktemp -d)"
umask 077 # key files must not be group/world readable
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$dir"' EXIT
mount -t tmpfs none /run/netns 2>/dev/null || true
# Writable private copy of /etc so the DNS change can be tested.
mkdir "$dir/upper" "$dir/work"
mount -t overlay overlay -o "lowerdir=/etc,upperdir=$dir/upper,workdir=$dir/work" /etc
rm -f /etc/resolv.conf && echo "nameserver 192.0.2.53" > /etc/resolv.conf
original_resolv="$(cat /etc/resolv.conf)"

for ns in srv c1 c2 c3 wan; do ip netns add $ns; ip -n $ns link set lo up; done
link() { # link <ns-a> <ns-b> <subnet-prefix>  -> a gets .1, b gets .2
  ip link add "v-$2" netns "$1" type veth peer name "v-$1" netns "$2"
  ip -n "$1" addr add "$3.1/24" dev "v-$2"; ip -n "$1" link set "v-$2" up
  ip -n "$2" addr add "$3.2/24" dev "v-$1"; ip -n "$2" link set "v-$1" up
}
link srv c1 192.168.77
link srv c2 192.168.78
link srv c3 192.168.79
link srv wan 198.51.100
# c3 has a normal default gateway, but the server refuses to forward its
# non-tunnel traffic: reaching wan proves the tunnel carries it.
ip -n c3 route add default via 192.168.79.1
ip netns exec srv iptables -A FORWARD -i v-c3 -j DROP
# Like Docker: forwarding is denied unless the server allows its clients explicitly.
ip netns exec srv iptables -P FORWARD DROP

key() { "$BIN" genkey; }
pub() { echo "$1" | "$BIN" pubkey; }
s_key=$(key); c1_key=$(key); c2_key=$(key); c3_key=$(key)

cat > "$dir/srv.toml" <<CONF
private_key = "$s_key"
address = "10.8.0.1/24"
listen_port = 51820
nat_interface = "v-wan"
[[peer]]
public_key = "$(pub "$c1_key")"
allowed_ips = ["10.8.0.2/32"]
[[peer]]
public_key = "$(pub "$c2_key")"
allowed_ips = ["10.8.0.3/32"]
[[peer]]
public_key = "$(pub "$c3_key")"
allowed_ips = ["10.8.0.4/32"]
CONF
client() { # client <name> <private key> <tunnel ip> <server ip> <allowed_ips> [extra config]
  cat > "$dir/$1.toml" <<CONF
private_key = "$2"
address = "$3/24"
${6:-}
[[peer]]
public_key = "$(pub "$s_key")"
allowed_ips = $5
endpoint = "$4:51820"
CONF
}
split='["10.8.0.0/24", "198.51.100.0/24"]'
client c1 "$c1_key" 10.8.0.2 192.168.77.1 "$split"
client c2 "$c2_key" 10.8.0.3 192.168.78.1 "$split"
client c3 "$c3_key" 10.8.0.4 192.168.79.1 '["0.0.0.0/0"]' \
  $'dns = ["198.51.100.2"]\nkill_switch = true'

ip netns exec srv "$BIN" up "$dir/srv.toml" & srv=$!
sleep 0.5
ip netns exec c1 "$BIN" up "$dir/c1.toml" &
ip netns exec c2 "$BIN" up "$dir/c2.toml" &
ip netns exec c3 "$BIN" up "$dir/c3.toml" & c3=$!
sleep 1.5

check() { echo "== $1"; shift; "$@" >/dev/null 2>&1 && echo ok || { echo FAIL; exit 1; }; }
fails() { ! "$@"; }
nsx() { ip netns exec "$@"; }
check "c1 -> server"        nsx c1 ping -c 2 -W 2 10.8.0.1
check "c2 -> server"        nsx c2 ping -c 2 -W 2 10.8.0.1
check "server -> c2"        nsx srv ping -c 2 -W 2 10.8.0.3
check "large packet"        nsx c1 ping -c 2 -W 2 -s 1300 10.8.0.1
check "c1 -> c2"            nsx c1 ping -c 2 -W 2 10.8.0.3
check "c1 -> wan via NAT"   nsx c1 ping -c 2 -W 2 198.51.100.2

# Roaming: c1 changes its underlay address; the server must follow it.
ip -n c1 addr del 192.168.77.2/24 dev v-srv
ip -n c1 addr add 192.168.77.9/24 dev v-srv
check "c1 roams -> server"  nsx c1 ping -c 2 -W 2 10.8.0.1
check "server -> roamed c1" nsx srv ping -c 2 -W 2 10.8.0.2

# Full tunnel, kill switch and DNS on c3.
check "c3 full tunnel -> wan"         nsx c3 ping -c 2 -W 2 198.51.100.2
check "c3 kill switch blocks LAN"     fails nsx c3 ping -c 1 -W 1 192.168.79.1
srv_ll="$(ip -n srv -6 -o addr show dev v-c3 scope link | awk '{print $4}' | cut -d/ -f1)%v-srv"
check "c3 IPv6 blocked"               fails nsx c3 ping -6 -c 1 -W 1 "$srv_ll"
check "c3 DNS set"                    grep -qx "nameserver 198.51.100.2" /etc/resolv.conf

# Crash: kill switch stays (fail closed); restart must not duplicate rules.
kill -KILL $c3; sleep 0.3
check "after crash: still blocked"    fails nsx c3 ping -c 1 -W 1 192.168.79.1
ip netns exec c3 "$BIN" up "$dir/c3.toml" & c3=$!
sleep 1.5
check "after restart: works"          nsx c3 ping -c 2 -W 2 198.51.100.2
check "no duplicate kill rule"        test "$(nsx c3 iptables -S OUTPUT | grep -c DROP)" = 1
check "no duplicate ip rule"          test "$(nsx c3 ip rule | grep -c 'lookup 51820')" = 1

# Clean teardown restores everything.
kill -TERM $c3; sleep 0.5
check "teardown: LAN reachable"       nsx c3 ping -c 1 -W 1 192.168.79.1
check "teardown: IPv6 reachable"      nsx c3 ping -6 -c 1 -W 1 "$srv_ll"
check "teardown: no kill rule"        fails bash -c "ip netns exec c3 iptables -S OUTPUT | grep -q DROP"
check "teardown: no ip rules"         fails bash -c "ip netns exec c3 ip rule | grep -q 51820"
check "teardown: resolv.conf restored" test "$(cat /etc/resolv.conf)" = "$original_resolv"

kill -TERM $srv; sleep 0.5
check "server: NAT cleaned up"        fails bash -c "ip netns exec srv iptables -t nat -S POSTROUTING | grep -q MASQUERADE"
check "server: FORWARD cleaned up"    fails bash -c "ip netns exec srv iptables -S FORWARD | grep -q 10.8.0.0/24"
echo PASS
