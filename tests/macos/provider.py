"""Contract double. No OS API, settings, permissions or external network."""
import json
import os
from pathlib import Path
import signal
import sys
import time

assert os.environ["ATOMHOP_LOOPBACK_LAB"] == "1" and Path.cwd() == Path.home()
assert sys.argv[1:] == ["--cli", "--profile", "-", "--verbose", "0"]
data = sys.stdin.buffer.read(16384)
profile = json.loads(data)
assert b"password" not in data and b"server" not in data and b"secret" not in data
assert profile["name"] == "AtomHop" and not profile["dnsEnabled"]
assert not profile["trafficLoggingEnabled"] and not profile["runAtStartup"]
assert profile["proxyConfigs"] == [{"id": "atomhop", "name": "AtomHop", "type": "socks5",
    "host": "127.0.0.1", "port": int(os.environ["PEER_PORT"]), "sendDomain": False}]
rules = profile["proxyRules"]
assert [r["action"] for r in rules] == ["DIRECT", "DIRECT", "atomhop"]
assert all(r["processNames"] == "org.example.fixture" for r in rules)
case = os.environ["PEER_CASE"]
events = Path("peer-" + case)


def log(message):
    with events.open("a") as f:
        print(message, file=f, flush=True)


def stop(sig, _frame):
    log("stop")
    if case != "unconfirmed":
        print("Rules cleared, tunnel stopped.", flush=True)
        log("cleared")
    sys.exit(0)


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
log("started")
print("Extension: active", flush=True)
if case == "pending":
    print("Extension: waiting for your approval.", flush=True)
else:
    print("DNS proxy: on" if case == "wrongdns" else "DNS proxy: off (host name rules and send hostname do not work)")
    n = 2 if case == "partial" else len(rules)
    print(f'Profile "AtomHop": 1 proxies, {n} rules applied')
    print("Redirecting traffic. Press Ctrl+C to stop.", flush=True)
    log("active")
    if case == "crash":
        sys.exit(7)
for _ in range(300):
    time.sleep(.2)
sys.exit(8)
