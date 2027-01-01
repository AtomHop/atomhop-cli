"""Signed trial for a clean test Mac only. Never registers or replaces an extension."""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import subprocess
import sys
import time


APP = Path("/Applications/AtomHop Capture.app")
CLI = APP / "Contents/MacOS/atomhop"
FIXTURE = "80e165694161a24acdd538dfe456a8036f19fbb4f19d3e62dbc6860a9dd05e6d"


def run(*args, **kwargs):
    kwargs.setdefault("timeout", 15)
    result = subprocess.run(args, capture_output=True, **kwargs)
    if result.returncode:
        raise RuntimeError("trial command failed", Path(args[0]).name, result.returncode)
    return result.stdout


def peer_config(template, server, mixed, upstream, site, dns):
    # The reference server only accepts the trial addresses and AtomHop's
    # normal HTTPS health checks. There is no Internet catch-all.
    node = next(p for p in template["proxies"] if p["name"] == "trojan")
    service = next(p for p in server["inbounds"] if p["tag"] == "trojan")
    assert node["server"] == service["listen"] == "127.0.0.1"
    node["port"] = service["listen_port"] = upstream
    server["inbounds"] = [service]
    rules = [dict(action="route", network="tcp", domain=["cp.cloudflare.com", "www.gstatic.com"],
                  port=443, outbound="direct")]
    for kind, original, port in [("tcp", 443, site), ("udp", 53535, dns)]:
        rules.append(dict(action="route", network=kind, ip_cidr=["192.0.2.76/32", "2001:db8::76/128"],
                          port=original, outbound="direct", override_address="127.0.0.1", override_port=port))
    server["route"] = {"rules": [*rules, {"action": "reject"}]}
    selector = {"platform": "macos", "signing-id": "io.atomhop.capture.probe"}
    capture = {"mode": "transparent", "trial-seconds": 50, "include": [selector]}
    conf = {"mixed-port": mixed, "proxies": [node], "rules": ["MATCH,PROXY"],
            "atomhop": {"warp": {"mode": "off"}, "capture": capture}}
    return conf, server


def verify_binary(path, identifier):
    requirement = ('=identifier "' + identifier + '" and anchor apple generic and '
                   'certificate leaf[field.1.2.840.113635.100.6.1.13] exists')
    run("/usr/bin/codesign", "--verify", "--deep", "--strict", "-R", requirement, path)
    info = subprocess.run(["/usr/bin/codesign", "-dv", "--verbose=4", path],
                          capture_output=True, check=True, timeout=5)
    return re.search(rb"^TeamIdentifier=([A-Z0-9]{10})$", info.stderr, re.M)[1]


def preflight(probe, control, server):
    clients = run("/bin/ps", "-axo", "comm=").lower()
    extensions = run("/usr/bin/systemextensionsctl", "list").lower()
    for word in (b"dihomo", b"proxybridge", b"/mihomo"):
        if word in clients or word in extensions:
            raise RuntimeError("existing network client detected, refusing signed trial")
    if b"io.atomhop.capture.extension" not in extensions:
        raise RuntimeError("requires a manually approved AtomHop extension")
    assert APP.is_dir() and not APP.is_symlink() and CLI.is_file() and not CLI.is_symlink()
    team = verify_binary(APP, "io.atomhop.capture")
    for binary, name in [(probe, "probe"), (control, "control")]:
        assert binary.is_file() and not binary.is_symlink()
        assert verify_binary(binary, "io.atomhop.capture." + name) == team
    assert server.is_file() and not server.is_symlink() and hashlib.sha256(server.read_bytes()).hexdigest() == FIXTURE
    assert b"manager=idle" in run(CLI, "macos", "inspect")


def https(probe, family, trust):
    app, source = socket.socketpair()
    app.settimeout(6)
    sender = subprocess.Popen([probe, "tcp", family], stdin=source, stdout=source, stderr=subprocess.DEVNULL)
    source.close()
    try:
        with trust.wrap_socket(app, server_hostname="node.test") as channel:
            channel.sendall(b"GET /test HTTP/1.1\r\nHost: node.test\r\nConnection: close\r\n\r\n")
            received = b""
            while b"\r\n\r\n" not in received and len(received) < 8192:
                part = channel.recv(2048)
                assert part
                received += part
            assert b"HTTP/1.1 204" in received and b"\r\nX-Fixture: signed-trial\r\n" in received
        assert sender.wait(timeout=4) == 0
    finally:
        app.close()
        if sender.poll() is None:
            sender.terminate()
            sender.wait(timeout=3)


def udp(probe, family):
    request = os.urandom(2) + struct.pack("!HHHHH", 256, 1, 0, 0, 0) + b"\x04node\x04test\0\0\x01\0\x01"
    packet = run(probe, "udp", family, input=request, timeout=6)
    assert packet[:2] == request[:2] and socket.inet_ntoa(packet[-4:]) == "192.0.2.90"


def main():
    # In addition to the OS lease and the host reaper, guard.py must have
    # armed the external deadman before this process may open any sockets.
    if not (__debug__ and sys.platform == "darwin" and os.geteuid() != 0
            and os.environ.get("ATOMHOP_SIGNED_TRIAL") == "1"
            and os.getpid() == os.getpgrp() and Path.cwd() == Path.home()
            and Path(os.environ["ATOMHOP_STATE_DIR"]).parent == Path.cwd()):
        raise SystemExit("use the signed mode of guard.py on a dedicated Mac")
    probe, control, server = map(Path, sys.argv[1:])
    preflight(probe, control, server)
    root = Path.cwd()
    tests = Path(__file__).resolve().parents[1]
    os.environ.update(LAB_WORK=str(root), LAB_BIN=str(CLI), LAB_SCOPE="unused",
                      ATOMHOP_LAB_SERVER=str(server), ATOMHOP_LAB_TEST="unused")
    sys.path.insert(0, str(tests / "linux"))
    import matrix
    peers = root / "temporary"
    run(sys.executable, tests / "fixtures/make_lab.py", peers)
    reserved = [socket.socket() for _ in range(3)] + [socket.socket(type=socket.SOCK_DGRAM)]
    for item in reserved:
        item.bind(("127.0.0.1", 0))
    ports = [item.getsockname()[1] for item in reserved]
    config, reference = peer_config(json.loads((peers/"client.yaml").read_bytes()),
                                    json.loads((peers/"server.json").read_bytes()), *ports)
    matrix.cfg.write_text(json.dumps(config))
    location = peers / "signed.json"
    location.write_text(json.dumps(reference))
    run(server, "check", "-c", location)
    run(CLI, "check", "-c", matrix.cfg)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(peers/"cert.pem", peers/"key.pem")
    trust = ssl.create_default_context(cafile=str(peers/"cert.pem"))
    reserved[2].close()
    reserved[3].close()
    matrix.responder("127.0.0.1", ports[2], "signed-trial", ctx)
    matrix.dns("127.0.0.1", ports[3], "192.0.2.90")
    reserved[1].close()
    node = subprocess.Popen([server, "run", "-c", location], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    daemon = None
    try:
        time.sleep(.4)
        assert node.poll() is None
        reserved[0].close()
        started = time.monotonic()
        daemon = subprocess.Popen([CLI, "-c", matrix.cfg], stdout=subprocess.DEVNULL)
        matrix.daemon = daemon
        ready = matrix.wait_for(lambda v: v["capture"]["attached"] and v["node"] == "trojan", 25)
        assert ready["capture"]["backend"] == "macos-network-extension" and not ready["capture"]["verified"]
        assert ready["capture"]["targets"]["trial_seconds"] == 50
        assert ready["connections"]["transparent"] == 0
        run(control, "control", "4", timeout=6)
        assert matrix.state()["connections"]["transparent"] == 0
        for family in ("4", "6"):
            before = matrix.state()["connections"]
            https(probe, family, trust)
            udp(probe, family)
            after = matrix.state()
            assert after["capture"]["verified"] and after["connections"]["transparent"] >= before["transparent"]+2
            assert after["connections"]["explicit"] == before["explicit"]
            print("signed trial HTTPS and UDP passed IPv"+family, flush=True)
        assert daemon.wait(timeout=55) == 0 and 48 <= time.monotonic()-started < 68
        assert not (root / "s/control.sock").exists()
    finally:
        if daemon and daemon.poll() is None:
            daemon.terminate()
            daemon.wait(timeout=14)
        node.terminate()
        node.wait(timeout=5)
        assert b"manager=idle" in run(CLI, "macos", "inspect")
    print("signed trial expired, confirmed no AtomHop manager remains")


if __name__ == "__main__":
    main()
