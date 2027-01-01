"""Local-only macOS test worker. Start this file through guard.py."""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import time
import uuid


tests = Path(__file__).resolve().parents[1]
clients = tests / "linux"
mode, cli, test, reference, count, *peer = sys.argv[1:]
scenario = mode if mode in {"routing", "routing-base", "bench5", "faultwarp"} else None
if scenario:
    mode = "ordinary"
has_flow = mode in {"flow", "flow-h2", "flow-h3", "rollback"}
if has_flow:
    assert len(peer) == 1 and Path(peer[0]).is_file()
    import flows
    fixture = peer[0]
    original_mode = mode
    mode = {"flow": "ordinary", "flow-h2": "h2", "flow-h3": "h3", "rollback": "ordinary"}[mode]
count = int(count)
root = Path.cwd()
state = Path(os.environ["ATOMHOP_STATE_DIR"])
if (sys.platform != "darwin" or os.geteuid() == 0 or os.getpid() != os.getpgrp()
        or os.environ.get("ATOMHOP_LOOPBACK_LAB") != "1" or state.parent != root
        or Path.home() != root or state.exists() or not __debug__):
    raise SystemExit("use guard.py in a new private test directory")
os.umask(0o077)


def run(*args, expected=0, **opts):
    opts.setdefault("timeout", 12)
    result = subprocess.run(list(args), capture_output=True, text=True, **opts)
    if result.returncode != expected:
        # Include stack locations but no file paths, command arguments, logs or secrets.
        frames = re.findall(r'File "[^"]*/([a-z_]+\.py)", line (\d+)', result.stderr)
        op = Path(str(args[1])).name
        raise RuntimeError((Path(args[0]).name, op, result.returncode, expected, frames[-3:]))
    return result.stdout


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def check_cli():
    checks = run(test, "--test-threads=2", timeout=30)
    match = re.search(r"test result: ok\. (\d+) passed; 0 failed; (\d+) ignored", checks)
    assert match and int(match[1]) > 0
    print("macOS CLI Rust checks", match[1], "passed and", match[2], "fixture entries", flush=True)
    result = run(sys.executable, clients / "boundaries.py", cli, timeout=38)
    print("macOS CLI", result.strip(), flush=True)
    local = run(sys.executable, clients / "cli.py", cli, timeout=24)
    assert local.count("UDP source pinning") == 2 and "malformed IPC" in local
    print("macOS CLI HTTP limits, SOCKS frames, UDP ownership and IPC checks passed", flush=True)
    run(sys.executable, clients / "trojan_wire.py", cli, timeout=20)
    mixed = run(cli, "check", "-c", tests / "fixtures" / "mixed.yaml")
    assert "valid=5 skipped=6" in mixed
    cfg = root / "fixture.yaml"
    conf = {"mixed-port": free_port(), "proxies": [
        {"name": "synthetic", "type": "trojan", "server": "127.0.0.1",
         "port": 9, "password": "fixture-only"}], "rules": ["MATCH,REJECT"],
        "atomhop": {"warp": {"mode": "off"}, "capture": {"mode": "explicit"}}}
    cfg.write_text(json.dumps(conf))
    status = run(cli, "doctor", "-c", cfg)
    assert "backend=explicit-only" in status and "network_extension=separate-signed-host" in status
    # A piped string must never enroll. The command gets no consent flag.
    run(cli, "warp", "init", expected=1, input="no\n")
    for rule in [{"platform": "macos", "signing-id": "org.example.no-client"},
                 {"platform": "macos", "signing-id": "com.openai.codex"},
                 {"platform": "linux", "uid": 19001}]:
        conf["atomhop"]["capture"] = {"mode": "transparent", "include": [rule]}
        cfg.write_text(json.dumps(conf))
        valid = rule.get("signing-id") == "org.example.no-client"
        run(cli, "check", "-c", cfg, expected=0 if valid else 2)
        for command in (["doctor"], []):
            run(cli, *command, "-c", cfg, expected=3 if valid else 2)
    # Standalone executable in a private directory. This should never reach
    # the extension API, even when a signed installation exists elsewhere.
    run(cli, "macos", "inspect", expected=3)
    if Path(cli).parent.name == "MacOS":
        # Re-entering the embedded host directly must reject an untrusted
        # caller before any framework request is submitted.
        run(cli, "--capture-host", "inspect", expected=4)
    assert not (state / "control.sock").exists()
    assert not (state / "warp-device.json").exists()
    print("macOS CLI, offline tests, wire peer, mixed YAML, transparent rejection and consent passed")


def request(port, cert, method, expected, n=1, family="4", action=None):
    assert method in {"http", "socks", "socks-udp"}
    extra = [] if action is None else [action]
    value = run(sys.executable, clients / "lab_client.py", method, str(n), family,
                str(port), *extra, input=cert, timeout=35)
    assert value.strip() == expected, (method, expected)


def check_matrix():
    assert mode in {"ordinary", "h2", "h3"}
    if not ssl.HAS_TLSv1_3:
        raise RuntimeError("use a Python interpreter with TLS 1.3 for the REALITY fixture")
    via = mode != "ordinary"
    # Fail before launching the peer or sending readiness requests to a
    # possibly occupied port. Only use the IPv4 loopback address.
    tcp = [*range(38170, 38174), *range(38175, 38178), 38179, 38180, 38181,
           *range(39200, 39210), 39600]
    udp = [38174, *range(39300, 39310)]
    for kind, ports in ((socket.SOCK_STREAM, tcp), (socket.SOCK_DGRAM, udp)):
        for reserved in ports:
            with socket.socket(socket.AF_INET, kind) as check:
                if kind == socket.SOCK_STREAM:
                    check.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                check.bind(("127.0.0.1", reserved))
    assert Path(reference).is_file() and not Path(reference).is_symlink()
    os.environ.update(LAB_WORK=str(root), LAB_BIN=cli, ATOMHOP_LAB_SERVER=reference,
                      ATOMHOP_LAB_TEST=test, LAB_SCOPE="unused")
    sys.path.insert(0, str(clients))
    import matrix
    directory = root / "peers"
    run(sys.executable, tests / "fixtures" / "make_lab.py", directory)
    conf = json.loads((directory / "client.yaml").read_bytes())
    server = json.loads((directory / "server.json").read_bytes())
    if mode == "ordinary" and has_flow:
        # Validate the signed test's local peer and config without installing
        # that build or making any live request.
        import live
        trial, local = live.peer_config(copy.deepcopy(conf), copy.deepcopy(server), 28304, 38170, 39200, 39300)
        candidate = directory / "trial-check.json"
        candidate.write_text(json.dumps(local))
        run(reference, "check", "-c", candidate)
        candidate.write_text(json.dumps(trial))
        run(cli, "check", "-c", candidate)
        run(cli, "doctor", "-c", candidate, expected=3)
        for invalid in [
            {**trial, "rules": ["MATCH,DIRECT"]},
            {**trial, "mixed-port": 7897},
            {**trial, "proxies": [{**trial["proxies"][0], "server": "node.test"}]},
            {**trial, "atomhop": {**trial["atomhop"], "warp": {"mode": "auto"}}},
        ]:
            candidate.write_text(json.dumps(invalid))
            run(cli, "check", "-c", candidate, expected=2)
        print("fixture live-trial configuration, independent peer and restrictions checked offline")
    cert = (directory / "cert.pem").read_text()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(directory / "cert.pem", directory / "key.pem")
    tls.set_alpn_protocols(["http/1.1"])
    matrix.responder("127.0.0.1", 39600, "handshake", tls)
    matrix.add_reality(server, conf)
    if scenario == "faultwarp":
        # Two independent destinations for each node. Only the isolated
        # tunnel's virtual TCP endpoint can reach the second marker.
        for i in range(2):
            original = copy.deepcopy(server["inbounds"][i])
            original.update(tag="warp-" + original["tag"], listen_port=38175+i)
            server["inbounds"][i+5] = original
    # No listener outside IPv4 loopback. Each inbound has its own local
    # HTTPS and DNS destination. Unknown requests are denied at the server.
    routes = []
    labels = {}
    for i, listener in enumerate(server["inbounds"]):
        name = listener["tag"]
        assert listener["listen"] == "127.0.0.1"
        marker = mode + "-" + name if via else name
        labels[name] = marker
        matrix.ports[marker] = i
        matrix.responder("127.0.0.1", 39200+i, marker, tls)
        matrix.dns("127.0.0.1", 39300+i, f"192.0.2.{100+i}")
        for kind, base in [("tcp", 39200), ("udp", 39300)]:
            routes.append(dict(inbound=[name], network=kind, action="route", outbound="direct",
                               override_address="127.0.0.1", override_port=base+i))
    assert len(labels) == 10
    server["route"] = {"rules": [*routes, {"action": "reject"}]}
    server_file = directory / "peers.json"
    server_file.write_text(json.dumps(server))
    run(reference, "check", "-c", server_file)
    port = free_port()
    conf["mixed-port"] = port
    conf["atomhop"]["capture"] = {"mode": "explicit"}
    if has_flow:
        conf["atomhop"]["capture"] = {"mode": "transparent", "include": [
            {"platform": "macos", "signing-id": "org.example.flow", "team-id": "ABCDEFGHIJ"}]}
        conf["rules"] = ["DOMAIN,deny.invalid,REJECT", "MATCH,PROXY"]
    conf["atomhop"]["warp"] = {"mode": "required" if via else "off"}
    if scenario:
        limit = {"faultwarp": 2, "bench5": 5}.get(scenario, 3)
        conf["proxies"] = conf["proxies"][:limit]
        if scenario == "faultwarp":
            conf["atomhop"]["warp"]["mode"] = "auto"
    for node in conf["proxies"]:
        assert node["server"] == "127.0.0.1"
        if via:
            # Virtual IP is reachable exclusively via the Rust test
            # transport. Required mode forbids an ordinary fallback.
            node["server"] = "192.0.2.77"
    matrix.cfg.write_text(json.dumps(conf))
    env = dict(os.environ, ATOMHOP_TEST_CONFIG=str(matrix.cfg),
               ATOMHOP_TEST_PIN=hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest())
    if via:
        env["LAB_MASQUE"] = "1"
        env["LAB_H3" if mode == "h3" else "LAB_IP_FRAGMENT"] = "1"
    if scenario == "faultwarp":
        env.update(LAB_MASQUE="1", LAB_H3="1", LAB_DUAL_INGRESS="1")
    health = socket.socket()
    # Reserve the synthetic data-plane check destination. An occupied
    # fixture port always aborts the test, never an existing listener.
    health.bind(("127.0.0.1", 38179))
    health.listen(64)
    server_proc = None
    daemon = None
    session = None
    try:
        server_proc = subprocess.Popen([reference, "run", "-c", server_file],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(70):
            if server_proc.poll() is not None:
                raise RuntimeError("test server failed to bind")
            with socket.socket() as s:
                s.settimeout(.2)
                if s.connect_ex(("127.0.0.1", 38170)) == 0:
                    break
            time.sleep(.04)
        else:
            raise RuntimeError("test server did not listen")
        time.sleep(.2)
        assert server_proc.poll() is None
        if not via and not has_flow and not scenario:
            # Stock binary checks run before the test-only trust anchor is enabled.
            matrix.stock_checks()
        if has_flow:
            if original_mode == "rollback":
                flows.rollback(root, env, test, matrix, conf, port)
                return
            session = flows.Session(root, env)
        daemon = subprocess.Popen([test, "--ignored", "--nocapture", "service::isolated_daemon"],
                                  env=env, stdout=subprocess.DEVNULL)
        matrix.daemon = daemon
        if session:
            session.accept()
        first = matrix.wait_for(lambda v: v["node"] in labels, 13)
        assert first["platform"] == "macos" and first["bind"] == "127.0.0.1"
        assert first["mixed_port"] == port
        assert not first["capture"]["attached"] and not first["capture"]["tun"]
        assert first["capture"]["backend"] == ("macos-flow-fixture" if session else "explicit-only")
        assert first["warp"]["in_use"] == via
        if scenario:
            import routing
            routing.exercise(scenario, matrix, port, cert, request, count)
            run(cli, "stop")
            assert daemon.wait(timeout=8) == 0 and not (state / "control.sock").exists()
            return
        if session:
            assert first["capture"]["requested"] and not first["capture"]["verified"]
            n = flows.denied(session)
            with flows.app(fixture, session, hostname="deny.invalid", invalid=True):
                pass
            assert matrix.state()["connections"]["transparent"] == 0
            print("fixture invalid, stale, protected and rejected flows", n+1, "blocked", flush=True)
        for i, node in enumerate(conf["proxies"]):
            assert server_proc.poll() is None
            name = node["name"]
            run(cli, "use", name, *(["--warp"] if via else []))
            saved = matrix.state()
            assert saved["node"] == name and saved["warp"]["in_use"] == via
            if session:
                requests = flows.verify(fixture, session, cert, labels[name], f"192.0.2.{100+i}", count)
                after = matrix.state()
                assert not after["capture"]["verified"] and not after["capture"]["attached"]
                assert after["connections"]["transparent"] >= saved["connections"]["transparent"] + requests + 2
                assert after["connections"]["explicit"] == saved["connections"]["explicit"]
                print("verified", json.dumps(dict(mode="flow-" + mode, node=name, count=requests,
                      udp=True, ipv6=True, system=False)), flush=True)
                continue
            timings = {}
            for method in ("http", "socks"):
                before = time.monotonic()
                request(port, cert, method, labels[name], count)
                timings[method] = round(1000*(time.monotonic()-before))
            request(port, cert, "http", labels[name], family="6")
            request(port, cert, "socks-udp", f"192.0.2.{100+i}")
            if name == "trojan":
                # Do not include these additional connections in the batch count.
                matrix.workloads.release.set()
                request(port, cert, "http", labels[name], action="stream")
                request(port, cert, "socks", labels[name], action="ws")
                assert matrix.workloads.entered.is_set()
                print("macOS CLI stream and WebSocket passed", mode, flush=True)
            invalid = copy.deepcopy(node)
            if "password" in invalid:
                invalid["password"] = "intentionally-wrong"
            else:
                invalid["uuid"] = str(uuid.uuid4())
            matrix.cfg.write_text(json.dumps({**conf, "proxies": [invalid]}))
            run(cli, "reload", expected=5)
            matrix.cfg.write_text(json.dumps(conf))
            after = matrix.state()
            assert after["config_generation"] == saved["config_generation"]
            assert after["route_generation"] == saved["route_generation"]
            assert after["connections"]["transparent"] == 0
            request(port, cert, "socks", labels[name])
            print("verified", json.dumps(dict(mode=mode, node=name, count=count,
                  batch_ms=timings, udp=True, ipv6=True, preserved=True)), flush=True)
        run(cli, "reload")
        run(cli, "use", "auto")
        assert matrix.state()["selection"] == "auto"
        run(cli, "stop")
        assert daemon.wait(timeout=8) == 0
        assert not (state / "control.sock").exists()
        if session:
            session.checked()
    finally:
        if session:
            session.close()
        health.close()
        for child in [daemon, server_proc]:
            if child is not None and child.poll() is None:
                child.terminate()
                child.wait(timeout=6)


if mode == "cli":
    check_cli()
else:
    check_matrix()
