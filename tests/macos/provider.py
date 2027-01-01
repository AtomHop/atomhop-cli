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
case = os.environ["PEER_CASE"]
rules = profile["proxyRules"]
assert profile["name"] == "AtomHop"
assert not profile["trafficLoggingEnabled"] and not profile["runAtStartup"]
if case == "workspace":
    assert profile["dnsEnabled"]
    if parser := os.environ.get("ATOMHOP_PROFILE_PARSER"):
        import subprocess
        check = subprocess.run([parser], input=data, capture_output=True, timeout=4)
        assert check.returncode == 0 and b"accepted desktop routes" in check.stdout, check.stdout
    if not profile["proxyConfigs"]:
        assert len(rules) == 1 and rules[0]["action"] == "DIRECT"
        assert rules[0]["processNames"] == "io.atomhop.desktop"
    else:
        assert len(profile["proxyConfigs"]) == 3
        assert all(c["host"] == "127.0.0.1" and c["sendDomain"] and c["type"] == "socks5"
                   for c in profile["proxyConfigs"])
        assert [r["action"] for r in rules] == ["DIRECT", "DIRECT", "agent-0", "agent-1", "system"]
        assert rules[1]["protocol"] == "TCP"
        assert rules[-1]["processNames"] == "*" and all(r["targetPorts"] == "*" for r in rules)
        assert rules[2]["processNames"] == "org.example.agent"
        assert rules[3]["processNames"] == "org.example.editor;/Applications/Editor.app/*"
else:
    assert not profile["dnsEnabled"]
    assert profile["proxyConfigs"] == [{"id": "atomhop", "name": "AtomHop", "type": "socks5",
        "host": "127.0.0.1", "port": int(os.environ["PEER_PORT"]), "sendDomain": False}]
    assert [r["action"] for r in rules] == ["DIRECT", "DIRECT", "atomhop"]
    assert all(r["processNames"] == "org.example.fixture" for r in rules)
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
    print("DNS proxy: on" if case in ("wrongdns", "workspace") else "DNS proxy: off (host name rules and send hostname do not work)")
    n = 2 if case == "partial" else len(rules)
    print(f'Profile "AtomHop": {len(profile["proxyConfigs"])} proxies, {n} rules applied')
    print("Redirecting traffic. Press Ctrl+C to stop.", flush=True)
    log("active")
    if case == "crash":
        sys.exit(7)
for _ in range(600 if case == "workspace" else 300):
    time.sleep(.2)
sys.exit(8)
