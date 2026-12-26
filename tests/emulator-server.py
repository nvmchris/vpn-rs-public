#!/usr/bin/env python3
"""Rootless vpn-rs server for the Android emulator (the guest reaches it at 10.0.2.2:51820).

Usage: emulator-server.py <vpn binary> <server config with listen_port = 51820>

Runs `vpn up` as root of a new user + network namespace, and relays UDP between
127.0.0.1:51820 on the host and the server inside the namespace. The host socket
is opened before entering the namespace, so it stays in the host network.
"""
import os
import select
import socket
import subprocess
import sys

PORT = 51820
binary, config = sys.argv[1], sys.argv[2]

host = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
host.bind(("127.0.0.1", PORT))

uid, gid = os.getuid(), os.getgid()
os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
for path, text in (("setgroups", "deny"), ("uid_map", f"0 {uid} 1"), ("gid_map", f"0 {gid} 1")):
    with open(f"/proc/self/{path}", "w") as f:
        f.write(text)
subprocess.run(["ip", "link", "set", "lo", "up"], check=True)

inner = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
inner.bind(("127.0.0.1", 0))
server = subprocess.Popen([binary, "up", config])
print(f"relay 127.0.0.1:{PORT} -> namespaced server", flush=True)

client = None
try:
    while server.poll() is None:
        ready, _, _ = select.select([host, inner], [], [], 1)
        if host in ready:
            data, client = host.recvfrom(65535)
            inner.sendto(data, ("127.0.0.1", PORT))
        if inner in ready:
            data, _ = inner.recvfrom(65535)
            if client:
                host.sendto(data, client)
finally:
    server.terminate()
