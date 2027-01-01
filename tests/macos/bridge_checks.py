"""Profile isolation, CLI contracts and cancellation. Run under guard.py."""
import copy
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time


def offline(cli, cfg, conf, root, run):
    for name in ["", "*", "code*", "a,b", "a;b", "a b", "/usr/bin/ssh", "com.interceptsuite.ProxyBridge",
                 "com.apple.foo", "dihomo", "AtomHop", "proxybridge", "ssh", "a\nx", "a..b", "a?"]:
        conf["atomhop"]["capture"] = {"mode": "transparent", "include": [{"platform": "macos", "process": name}]}
        cfg.write_text(json.dumps(conf))
        run(cli, "check", "-c", cfg, expected=2)
    app = {"platform": "macos", "process": "org.example.agent"}
    for rules in [[{"platform": "macos", "signing-id": "org.example.agent"}],
                  [{**app, "team-id": "ABCDEFGHIJ"}], [app, {**app, "process": "org.example.Agent"}],
                  [{"platform": "linux", "uid": 19001}], [{"platform": "windows", "process": "a.exe"}]]:
        conf["atomhop"]["capture"]["include"] = rules
        cfg.write_text(json.dumps(conf))
        run(cli, "check", "-c", cfg, expected=2)
    conf["atomhop"]["capture"]["include"] = [app]
    for ttl in [9, 10, 120, 121]:
        conf["atomhop"]["capture"]["trial-seconds"] = ttl
        cfg.write_text(json.dumps(conf))
        run(cli, "check", "-c", cfg, expected=0 if 10 <= ttl <= 120 else 2)
    conf["atomhop"]["capture"].pop("trial-seconds")
    cfg.write_text(json.dumps(conf))
    text = run(cli, "bridge-profile", "-c", cfg)
    profile = json.loads(text)
    assert "fixture-only" not in text and "synthetic" not in text
    assert profile["proxyConfigs"][0]["port"] == conf["mixed-port"]
    assert len(profile["proxyRules"]) == 3 and not profile["dnsEnabled"]
    assert profile["proxyRules"][0]["action"] == "DIRECT" and "169.254." in profile["proxyRules"][0]["targetHosts"]
    assert profile["proxyRules"][1]["targetPorts"] == "22"
    assert profile["proxyRules"][2]["action"] == profile["proxyConfigs"][0]["id"]
    if parser := os.environ.get("ATOMHOP_PROFILE_PARSER"):
        for count in [1, 2, 7, 32]:
            conf["atomhop"]["capture"]["include"] = [
                {"platform": "macos", "process": f"org.example.fixture-{i}"} for i in range(count)]
            cfg.write_text(json.dumps(conf))
            text = run(cli, "bridge-profile", "-c", cfg)
            assert run(parser, input=text).strip() == f"upstream parser accepted {3*count} rules"
        print("upstream macOS parser accepted 3, 6, 21 and 96 rules")
    # Do not start a real transparent profile even on a machine with the provider installed.
    private = root / "imported"
    args = ["--state-dir", private]
    source = json.dumps({**conf, "allow-lan": True, "tun": {"enable": True}})
    msg = run(cli, "import", *args, "--mixed-port", str(conf["mixed-port"]), input=source)
    assert "fixture-only" not in msg and "synthetic" in msg
    saved = private / "profile.json"
    assert saved.stat().st_mode & 0o777 == 0o600
    data = json.loads(saved.read_text())
    assert data["atomhop"]["capture"]["mode"] == "explicit" and not data["allow-lan"] and "tun" not in data
    assert data["atomhop"]["warp"]["mode"] == "off" and data["rules"][-1] == "MATCH,PROXY"
    old = hashlib.sha256(saved.read_bytes()).digest()
    for invalid in ["broken[", "proxies: []", "proxies: [{}]", "x" * (4 * 1024 * 1024 + 1)]:
        result = subprocess.run([cli, "import", *args], input=invalid.encode(), capture_output=True, timeout=5)
        assert result.returncode and hashlib.sha256(saved.read_bytes()).digest() == old
    for url in ["file:///tmp/fixture-only", "http://localhost/fixture-only", "https://me:secret@example.com/"]:
        result = subprocess.run([cli, "import", *args, "--url-stdin"], input=url.encode(), capture_output=True, timeout=4)
        assert result.returncode and not any(t in result.stdout + result.stderr for t in [b"fixture-only", b"secret"])
        assert hashlib.sha256(saved.read_bytes()).digest() == old
    assert json.loads(run(cli, "profile", *args))["nodes"] == json.loads(msg)["nodes"]
    proc = subprocess.Popen([cli, "run", *args, "--watch-stdin", "--events"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE)
    try:
        until = time.monotonic() + 5
        while not (private / "control.sock").exists():
            assert time.monotonic() < until and proc.poll() is None
            time.sleep(.05)
        import select
        assert select.select([proc.stdout], [], [], 5)[0]
        event = json.loads(proc.stdout.readline())
        assert event["service"] == "running" and "fixture-only" not in str(event)
        assert event["traffic"]["active_tcp"] == 0
        run(cli, "import", *args, "--reuse", expected=6)
        proc.stdin.close()
        assert proc.wait(timeout=8) == 0 and not (private / "control.sock").exists()
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
    run(cli, "import", *args, "--reuse", "--app", "org.example.agent", "--trial-seconds", "10")
    assert json.loads(run(cli, "profile", *args))["capture"]["applications"] == ["org.example.agent"]
    print("provider selectors, import isolation, failed updates, saved source and parent shutdown passed")


def sessions(cli, test, matrix, conf, env, port, cert, labels, request, root):
    for case in ["normal", "pending", "partial", "wrongdns", "crash", "unconfirmed", "lost", "stalled", "trial"]:
        events = root / ("peer-" + case)
        def wait(message, duration=12):
            end = time.monotonic() + duration
            while time.monotonic() < end:
                if events.exists() and message in events.read_text().splitlines():
                    return
                time.sleep(.04)
            raise RuntimeError(("missing provider event", case, message))

        config = copy.deepcopy(conf)
        if case == "trial":
            config["atomhop"]["capture"]["trial-seconds"] = 10
        matrix.cfg.write_text(json.dumps(config))
        cmd = [test, "--ignored", "--nocapture", "service::isolated_daemon"]
        daemon = subprocess.Popen(cmd, env=dict(env, PEER_CASE=case, PEER_PORT=str(port)),
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        matrix.daemon = daemon
        try:
            wait("started")
            if case in ("normal", "lost", "trial", "stalled", "unconfirmed"):
                wait("active")
                time.sleep(.2)
                s = matrix.state()
                assert s["capture"]["backend"] == "proxybridge-fixture"
                assert not s["capture"]["verified"] and not s["capture"]["tun"]
            if case == "normal":
                request(port, cert, "socks", labels[s["node"]], 10)
                assert matrix.state()["node"] == s["node"]
            if case in ("normal", "pending", "unconfirmed"):
                stop = subprocess.run([cli, "stop"], capture_output=True, timeout=21)
                assert (stop.returncode == 0) == (case != "unconfirmed"), (case, stop.returncode)
            elif case == "lost":
                daemon.kill()
            elif case == "stalled":
                daemon.send_signal(signal.SIGSTOP)
                wait("cleared", 14)
                daemon.send_signal(signal.SIGCONT)
            code = daemon.wait(timeout=18)
            assert (code == 0) == (case in ("normal", "trial", "pending")), (case, code)
            if case not in ("unconfirmed", "crash"):
                wait("cleared")
                assert events.read_text().splitlines().count("stop") == 1
            if case == "trial":
                assert time.time() - events.stat().st_birthtime >= 9.8
            print("external contract", case, "passed", flush=True)
        finally:
            if daemon.poll() is None:
                daemon.send_signal(signal.SIGCONT)
                daemon.terminate()
                daemon.wait(timeout=15)
