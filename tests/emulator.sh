#!/usr/bin/env bash
# End-to-end test of the Android app on the emulator against a rootless local server.
#   tests/emulator.sh [split|full]
# Needs the AVD "vpnrs-test" (override with AVD=...), see README.
set -euo pipefail
cd "$(dirname "$0")/.."

MODE="${1:-split}"
SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
ADB="$SDK/platform-tools/adb"
AVD="${AVD:-vpnrs-test}"
PKG=com.nvmchris.vpnrs
BIN=target/debug/vpn

dir="$(mktemp -d)"
umask 077 # key files must not be group/world readable
cleanup() { kill $(jobs -p) 2>/dev/null || true; rm -rf "$dir"; }
trap cleanup EXIT

cargo build -q
s_key=$("$BIN" genkey); c_key=$("$BIN" genkey)
cat > "$dir/server.toml" <<CONF
private_key = "$s_key"
address = "10.8.0.1/24"
listen_port = 51820
[[peer]]
public_key = "$(echo "$c_key" | "$BIN" pubkey)"
allowed_ips = ["10.8.0.2/32"]
CONF
if [ "$MODE" = full ]; then allowed='["0.0.0.0/0"]'; else allowed='["10.8.0.0/24"]'; fi
cat > "$dir/client.toml" <<CONF
private_key = "$c_key"
address = "10.8.0.2/24"
dns = ["10.8.0.1"]
[[peer]]
public_key = "$(echo "$s_key" | "$BIN" pubkey)"
allowed_ips = $allowed
endpoint = "10.0.2.2:51820"
CONF

python3 tests/emulator-server.py "$BIN" "$dir/server.toml" > "$dir/server.log" 2>&1 &

if ! "$ADB" get-state >/dev/null 2>&1; then
  echo "== booting emulator $AVD"
  "$SDK/emulator/emulator" -avd "$AVD" -no-window -no-audio -no-boot-anim -no-snapshot \
    -gpu swiftshader_indirect > "$dir/emulator.log" 2>&1 &
  disown
fi
"$ADB" wait-for-device
until [ "$("$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; do sleep 2; done

echo "== installing app"
(cd android && ./gradlew -q assembleDebug)
for _ in 1 2 3 4 5; do # the package manager may not be ready right after boot
  "$ADB" install -r android/app/build/outputs/apk/debug/app-debug.apk >/dev/null && break
  sleep 5
done
"$ADB" shell am force-stop $PKG
{
  echo "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>"
  echo "<map><string name=\"config\">$(sed 's/&/\&amp;/g; s/</\&lt;/g' "$dir/client.toml")</string></map>"
} | "$ADB" shell "run-as $PKG sh -c 'mkdir -p shared_prefs && cat > shared_prefs/vpn-rs.xml'"
"$ADB" shell appops set $PKG ACTIVATE_VPN allow # VPN consent without the dialog

ui() { "$ADB" shell uiautomator dump /sdcard/ui.xml >/dev/null && "$ADB" shell cat /sdcard/ui.xml; }
tap() { # tap the view with id $1
  local b; b=$(ui | grep -o "resource-id=\"$PKG:id/$1\"[^>]*bounds=\"[^\"]*\"" | grep -o '\[[0-9,]*\]\[[0-9,]*\]' | head -1)
  local x1 y1 x2 y2; IFS='[],' read -r _ x1 y1 _ x2 y2 _ <<< "$b"
  "$ADB" shell input tap $(((x1 + x2) / 2)) $(((y1 + y2) / 2))
}
status() { ui | grep -o 'text="[^"]*" resource-id="'$PKG':id/status"' | sed 's/text="\([^"]*\)".*/\1/'; }
check() { echo "== $1"; shift; if "$@" >/dev/null 2>&1; then echo ok; else echo FAIL; echo "--- server log"; cat "$dir/server.log"; exit 1; fi; }
fails() { ! "$@"; }
ping_() { "$ADB" shell ping -c 2 -W 3 "$1"; }

"$ADB" shell am start -n $PKG/.MainActivity >/dev/null
sleep 2
internet=no; ping_ 8.8.8.8 >/dev/null 2>&1 && internet=yes

tap connect
sleep 3
echo "status: $(status)"
check "app reports tunnel running"  bash -c "[ \"$(status)\" = 'Tunnel running' ]"
check "ping server through tunnel"  ping_ 10.8.0.1
check "handshake on server"         grep -q "handshake with peer #1" "$dir/server.log"
if [ "$MODE" = full ] && [ $internet = yes ]; then
  check "full tunnel: internet goes into tunnel" fails ping_ 8.8.8.8
fi

tap disconnect
sleep 2
echo "status: $(status)"
check "app reports disconnected"    bash -c "[ \"$(status)\" = 'Disconnected' ]"
check "tunnel gone"                 fails ping_ 10.8.0.1
if [ $internet = yes ]; then
  check "internet works again"      ping_ 8.8.8.8
fi

tap connect
sleep 3
check "reconnect works"             ping_ 10.8.0.1
tap disconnect
sleep 2
echo PASS
