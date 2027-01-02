"""Exercise the same CLI engine against an independent reference server.

Run using capture.sh with ATOMHOP_LAB_SERVER and ATOMHOP_LAB_TEST set.
All addresses, keys, HTTPS targets and route markers are local test fixtures.
"""
import hashlib
import workloads
import http.server
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

work = Path(os.environ["LAB_WORK"])
base = Path(__file__).resolve().parent
gen = base / "make_lab.py"
if not gen.is_file():
    gen = base.parent / "fixtures" / "make_lab.py"
scope = os.environ["LAB_SCOPE"]
binary = os.environ["LAB_BIN"]
reference = os.environ["ATOMHOP_LAB_SERVER"]
test = os.environ["ATOMHOP_LAB_TEST"]
cfg = work / "client.yaml"
reference_processes = []
daemon = None
ports = {}
blocked = set()
latency = {}
calls = {}
seen = {}
arrivals = {}
tcp_arrivals = {}
dns_arrivals = {}
hops = set()
dropped = []
cert = ""


class Responder(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        tag = self.server.marker
        if workloads.response(self, tag):
            return
        name = self.headers.get("Host", "")
        calls[tag] = calls.get(tag, 0) + 1
        seen[tag, name] = seen.get((tag, name), 0) + 1
        if name in {"primary.test", "secondary.test"}:
            arrivals[tag, name] = time.monotonic()
            time.sleep(latency.get((tag, name), latency.get(tag, 0)))
            # A wins its first probe but its independent confirmation stalls.
            # B's reply arrives during the stall. It must keep its own deadline.
            if (os.getenv("LAB_MODE") == "parallel-start" and tag == "trojan"
                    and seen[tag, name] == 2):
                time.sleep(2.35)
        bad = tag in blocked or (tag, name) in blocked
        try:
            self.send_response(503 if bad else 204)
            self.send_header("X-Fixture", tag)
            self.send_header("Connection", "close")
            self.end_headers()
        except OSError:
            pass  # intentional timeout or superseded probe

    def log_message(self, *args):
        pass


class ConcurrentTls(http.server.ThreadingHTTPServer):
    # The standard Python backlog can be only five. A six-client batch
    # and a simultaneous probe can arrive at the same TLS origin.
    request_queue_size = 128

    def process_request_thread(self, request, client_address):
        # REALITY can buffer the origin handshake during a failed attempt.
        # One stalled TLS client must not monopolize the accept loop.
        try:
            request.settimeout(7)
            tcp_arrivals[self.marker] = tcp_arrivals.get(self.marker, 0) + 1
            with self.context.wrap_socket(request, server_side=True) as secure:
                super().process_request_thread(secure, client_address)
        except OSError:
            request.close()


class V6(ConcurrentTls):
    address_family = socket.AF_INET6


def responder(host, port, tag, tls):
    listener = (V6 if ":" in host else ConcurrentTls)((host, port), Responder)
    listener.marker = tag
    listener.context = tls
    threading.Thread(target=listener.serve_forever, daemon=True).start()


def dns(host, port, address):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((host, port))

    def answer():
        while True:
            data, source = s.recvfrom(1500)
            if len(data) < 17:
                continue
            end = data.find(b"\0", 12) + 5
            if end < 17 or end > len(data):
                continue
            dns_arrivals[port] = dns_arrivals.get(port, 0) + 1
            body = data[:2] + b"\x81\x80\x00\x01\x00\x01" + b"\0" * 4 + data[12:end]
            body += b"\xc0\x0c\0\x01\0\x01\0\0\0\x1e\0\x04" + socket.inet_aton(address)
            s.sendto(body, source)
    threading.Thread(target=answer, daemon=True).start()


def cli(*args, check=True):
    return subprocess.run([binary, *args], capture_output=True, text=True, timeout=45, check=check)


def state():
    return json.loads(cli("status", "--json").stdout)


def wait_for(predicate, seconds=10):
    start = time.monotonic()
    while time.monotonic() - start < seconds:
        if daemon is not None and daemon.poll() is not None:
            raise RuntimeError("test daemon stopped")
        try:
            view = state()
            if predicate(view):
                return view
        except subprocess.CalledProcessError:
            pass
        time.sleep(.5 if seconds > 30 else .1)
    raise RuntimeError("selection timed out")


def request(mode, expected, uid=19001, count=1, family="4"):
    # No proxy variables, no service credentials, no ambient capabilities.
    cmd = ["setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups",
           "env", "-i", "PATH=/usr/bin:/bin", sys.executable, "-c",
           (base / "lab_client.py").read_text(), mode, str(count), family]
    actual = subprocess.run(cmd, input=cert, capture_output=True, text=True, timeout=60, cwd="/")
    if actual.returncode:
        print(mode, expected, "client error", actual.stderr[-240:], flush=True)
        raise RuntimeError("client failure")
    assert actual.stdout.strip() == expected, (mode, expected, actual.stdout.strip())


def add_reality(server, conf):
    import copy
    import secrets
    # The reference implementation creates a new ephemeral pair per laboratory.
    # Pass neither side of the pair on a process command line.
    pair = subprocess.check_output([reference, "generate", "reality-keypair"], text=True)
    keys = [line.strip().split()[-1] for line in pair.splitlines() if line.strip()]
    assert len(keys) == 2
    sid = secrets.token_hex(8)
    for i, name in enumerate(["reality", "vision"]):
        svc = copy.deepcopy(next(s for s in server["inbounds"] if s["tag"] == "vless"))
        node = copy.deepcopy(next(n for n in conf["proxies"] if n["name"] == "vless"))
        svc.update(tag=name, listen_port=38180+i)
        node.update(name=name, port=svc["listen_port"])
        svc["tls"] = {"enabled": True, "server_name": "node.test", "reality": {
            "enabled": True, "handshake": {"server": "127.0.0.1", "server_port": 39600},
            "private_key": keys[0], "short_id": [sid]}}
        del node["fingerprint"]
        node["reality-opts"] = {"public-key": keys[1], "short-id": sid}
        if i:
            svc["users"][0]["flow"] = "xtls-rprx-vision"
            node["flow"] = "xtls-rprx-vision"
            node["packet-encoding"] = "xudp"
        server["inbounds"].append(svc)
        conf["proxies"].append(node)


def hopping_fixture(conf):
    # Two test ports lead to a single reference QUIC service. The adapter
    # accepts loopback only and is used solely by the dedicated one-node lab.
    import select
    assert len(conf["proxies"]) == 1 and conf["proxies"][0]["type"] == "hysteria2"
    assert not os.getenv("LAB_MASQUE")
    node = conf["proxies"][0]
    upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    upstream.connect(("127.0.0.1", node["port"]))
    front = []
    for port in (38185, 38186):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", port))
        front.append(sock)
    del node["port"]
    node.update(ports="38185-38186", up="50 Mbps", down=50, **{"hop-interval": "1-5", "udp-mtu": 1100})

    def output():
        last = None
        while True:
            for s in select.select([*front, upstream], [], [])[0]:
                if s == upstream:
                    try:
                        answer = s.recv(65535)
                    except ConnectionRefusedError:
                        continue
                    if workloads.entered.is_set() and len(answer) >= 1000 and len(dropped) < 2:
                        dropped.append(len(answer))
                        continue
                    if last:
                        last[0].sendto(answer, last[1])
                else:
                    packet, origin = s.recvfrom(65535)
                    hops.add(s.getsockname()[1])
                    last = s, origin
                    upstream.send(packet)
    threading.Thread(target=output, daemon=True).start()


def hopping():
    view = state()
    assert view["node"] == "hysteria2"
    request("native", "hysteria2")
    assert len(hops) == 1
    time.sleep(5.3)
    for mode in ["socks", "native", "http"]:
        request(mode, "hysteria2")
    assert hops == {38185, 38186}
    assert state()["route_generation"] == view["route_generation"]
    workloads.release.set()
    request("stream", "hysteria2")
    assert len(dropped) == 2, "no large datagrams dropped"
    request("native", "hysteria2")
    assert state()["route_generation"] == view["route_generation"]
    print("QUIC port hop and 1.5 MiB after losing two datagrams passed", flush=True)


def setup():
    global cert, daemon
    subprocess.run(["ip", "route", "add", "default", "dev", "lo"], check=True)
    d = work / "lab"
    subprocess.run([sys.executable, str(gen), str(d)], check=True)
    cert = (d / "cert.pem").read_text()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(str(d / "cert.pem"), str(d / "key.pem"))
    tls.set_alpn_protocols(["http/1.1"])
    responder("192.0.2.77", 443, "control", tls)
    responder("2001:db8::77", 443, "control", tls)
    dns("192.0.2.77", 53, "192.0.2.1")
    server = json.loads((d / "server.json").read_text())
    conf = json.loads((d / "client.yaml").read_text())
    if os.environ.get("LAB_REALITY"):
        responder("127.0.0.1", 39600, "handshake", tls)
        add_reality(server, conf)
    subset = os.environ.get("LAB_SUBSET", "").split(",")
    if subset[0]:
        conf["proxies"] = [n for n in conf["proxies"] if n["name"] in subset]
    conf["atomhop"]["capture"] = {"mode": "transparent", "scope": scope,
                                  "include": [{"platform": "linux", "uid": 19001}]}
    if os.environ.get("LAB_MASQUE"):
        conf["atomhop"]["warp"]["mode"] = "auto"
        for node in conf["proxies"]:
            node["server"] = "192.0.2.77"
        endpoints = [(dict(n, listen="192.0.2.77"), "") for n in server["inbounds"]]
        endpoints.extend((dict(n, listen="127.0.0.2"), "warp-") for n in server["inbounds"])
    else:
        endpoints = [(n, "") for n in server["inbounds"]]
    for i, (inbound, prefix) in enumerate(endpoints):
        name = inbound["tag"]
        if subset[0] and name not in subset:
            continue
        name = prefix + name
        ports[name] = i
        responder("127.0.0.1", 39200 + i, name, tls)
        dns("127.0.0.1", 39300 + i, f"192.0.2.{100+i}")
        path = d / f"{name}.json"
        rules = [{"network": net, "action": "route", "outbound": "direct",
                  "override_address": "127.0.0.1", "override_port": p + i}
                 for net, p in [("tcp", 39200), ("udp", 39300)]]
        if os.getenv("LAB_VERBOSE"):
            server["log"] = {"level": "debug", "timestamp": False, "output": str(d / (name+".log"))}
        path.write_text(json.dumps({**server, "inbounds": [inbound], "route": {"rules": rules}}))
        subprocess.run([reference, "check", "-c", str(path)], check=True)
        proc = subprocess.Popen([reference, "run", "-c", str(path)], stdout=subprocess.DEVNULL)
        reference_processes.append(proc)
        kind = "udp" if inbound["type"] == "hysteria2" else "tcp"
        address = socket.inet_aton(inbound["listen"])[::-1].hex().upper()
        listener = f"{address}:{inbound['listen_port']:04X}"
        for _ in range(250):
            if proc.poll() is not None:
                raise RuntimeError("reference service failed to start")
            if listener in Path("/proc/net/" + kind).read_text():
                break
            time.sleep(.02)
        else:
            raise RuntimeError("reference service unavailable")
    if os.getenv("LAB_MODE") == "hop":
        hopping_fixture(conf)
    cfg.write_text(json.dumps(conf))
    if os.environ.get("LAB_MODE") == "stock":
        return
    if os.getenv("LAB_MODE") == "parallel-start":
        latency["anytls"] = .32
        blocked.add(("anytls", "secondary.test"))
    env = dict(os.environ, ATOMHOP_TEST_CONFIG=str(cfg),
               ATOMHOP_TEST_PIN=hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest())
    daemon = subprocess.Popen([test, "--ignored", "--nocapture", "service::isolated_daemon"], env=env)
    try:
        wait_for(lambda v: v["node"] in ports, 18)
    except RuntimeError:
        if os.getenv("LAB_VERBOSE"):
            for f in d.glob("*.log"):
                # Only counts of protocol-layer events. Raw logs stay inside
                # the disposable private namespace fixture and are deleted.
                logs = f.read_text().lower()
                stages = ["connection from", "connection to", "error", "authenticated", "tls",
                          "reality", "handshake", "verification", "certificate", "bad record",
                          "wrong", "short", "invalid", "hmac", "timeout", "cipher", "signature",
                          "reset by peer", "refused", "eof", "fallback", "unknown"]
                print(f.stem, {s: logs.count(s) for s in stages if s in logs}, flush=True)
        raise


def stock():
    """The distribution binary has no fixture CA or test-only health sites."""
    assert daemon is None and not os.getenv("LAB_MASQUE")
    assert socket.if_nameindex() == [(1, "lo")]
    stock_checks()


def stock_checks():
    original = json.loads(cfg.read_bytes())
    assert original["atomhop"]["warp"]["mode"] == "off"
    assert all(n["server"] == "127.0.0.1" for n in original["proxies"])
    for node in original["proxies"]:
        name = node["name"]
        port = 39300 + ports[name]
        tcp = tcp_arrivals.get(name, 0)
        udp = dns_arrivals.get(port, 0)
        result = cli("probe", "-c", cfg, name, "--udp", check=False)
        assert result.returncode == 5 and "error=target_tls" in result.stderr, name
        assert "kind=https status=failed" in result.stdout
        assert "kind=udp status=ok" in result.stdout, name
        assert tcp_arrivals.get(name, 0) > tcp and dns_arrivals.get(port, 0) > udp
        assert calls.get(name, 0) == 0, "untrusted application TLS was accepted"
        if name in ("anytls", "hysteria2"):
            untrusted = dict(node)
            del untrusted["fingerprint"]
            untrusted["skip-cert-verify"] = False
            check = work / "untrusted-peer.yaml"
            check.write_text(json.dumps({"proxies": [untrusted]}))
            count = tcp_arrivals.get(name, 0)
            failure = cli("probe", "-c", check, name, check=False)
            assert failure.returncode == 5 and "error=node_certificate" in failure.stderr, name
            assert tcp_arrivals.get(name, 0) == count, name
            skipped = dict(untrusted)
            skipped["skip-cert-verify"] = True
            check.write_text(json.dumps({"proxies": [skipped]}))
            allowed = cli("probe", "-c", check, name, check=False)
            assert allowed.returncode == 5 and "error=target_tls" in allowed.stderr, name
            assert tcp_arrivals.get(name, 0) > count, name
        for key in ("uuid", "password", "obfs-password"):
            assert node.get(key, "absent-key") not in result.stdout + result.stderr
        print("stock transport", name, "TCP reached, untrusted site rejected, DNS verified", flush=True)


def established(path):
    server = json.loads((work / "lab" / (path + ".json")).read_text())["inbounds"][0]
    address = socket.inet_aton(server["listen"])[::-1].hex().upper()
    needle = f"{address}:{server['listen_port']:04X}"
    rows = (line.split() for line in Path("/proc/net/tcp").read_text().splitlines()[1:])
    return {row[9] for row in rows if row[1] == needle and row[3] == "01"}


def select_path(path):
    via = path.startswith("warp-")
    node = path.removeprefix("warp-")
    cli("use", node, *(["--warp"] if via else []))
    info = state()
    assert info["node"] == node and info["warp"]["in_use"] == via


def transactional_reload():
    assert set(ports) == {"trojan", "anytls", "warp-trojan", "warp-anytls"}
    original = cfg.read_bytes()
    wait_for(lambda v: v["warp"]["state"] == "tunnel_ready")
    for path in ("anytls", "warp-anytls"):
        select_path(path)
        cli("use", "auto")
        start = state()
        assert start["node"] == "anytls"
        assert start["warp"]["in_use"] == path.startswith("warp-")
        bad = json.loads(original)
        next(n for n in bad["proxies"] if n["name"] == "anytls")["password"] = "wrong-test-value"
        cfg.write_text(json.dumps(bad))
        try:
            res = cli("reload", check=False)
        finally:
            cfg.write_bytes(original)
        current = state()
        assert res.returncode == 5, ("accepted broken active path", current["node"], current["ingress"])
        assert current["route_generation"] == start["route_generation"]
        assert current["config_generation"] == start["config_generation"]
        request("native", path)
    print("auto mode rejected invalid active credentials despite a healthy alternative", flush=True)


def release_old_pools():
    wait_for(lambda v: v["warp"]["state"] == "tunnel_ready")
    select_path("anytls")
    request("native", "anytls")
    first = established("anytls")
    assert len(first) == 1
    new = json.loads(cfg.read_bytes())
    new["proxies"].reverse()
    cfg.write_text(json.dumps(new))
    prior = state()
    cli("reload")
    assert state()["config_generation"] == prior["config_generation"] + 1
    assert state()["node"] == "anytls"
    request("native", "anytls")
    start = time.monotonic()
    while first & established("anytls") and time.monotonic()-start < 9:
        time.sleep(.1)
    current = established("anytls")
    assert len(current) == 1 and not first & current, "superseded AnyTLS session retained"
    print("previous gateway released after successful reload", round(time.monotonic()-start, 2), flush=True)


def quic_lifetime():
    assert set(ports) == {"trojan", "hysteria2"}
    server = json.loads((work / "lab/hysteria2.json").read_text())["inbounds"][0]
    peer = socket.inet_aton(server["listen"])[::-1].hex().upper()
    needle = f"{peer}:{server['listen_port']:04X}"

    def connected():
        rows = (l.split() for l in Path("/proc/net/udp").read_text().splitlines()[1:])
        return {r[9] for r in rows if r[2] == needle}

    select_path("hysteria2")
    request("native", "hysteria2")
    before = connected()
    assert len(before) == 1
    gen = state()["route_generation"]
    started = time.monotonic()
    for at in [*range(30, 601, 30), 615]:
        time.sleep(max(0, started + at - time.monotonic()))
        request("http", "hysteria2")
        assert before == connected() and state()["route_generation"] == gen
        if at % 120 == 0 or at == 615:
            print("active QUIC session retained", at, flush=True)
    select_path("trojan")
    started = time.monotonic()
    while before & connected():
        assert time.monotonic()-started < 150, "idle QUIC socket retained"
        time.sleep(.5)
    print("idle QUIC socket released", round(time.monotonic()-started, 2), flush=True)
    select_path("hysteria2")
    request("native", "hysteria2")
    now = connected()
    assert len(now) == 1 and not now & before
    print("fresh QUIC session verified", flush=True)


def renew():
    # Only the independent reference listener for the selected path is
    # stopped. No reset, restart or configuration reload in the client.
    for position, name in enumerate(ports):
        select_path(name)
        request("native", name)
        previous = state()["route_generation"]
        pool = name.removeprefix("warp-") == "anytls"
        if pool:
            before = established(name)
            request("http", name, count=32)
            assert len(before) == 1 and established(name) == before
        proc = reference_processes[position]
        proc.terminate()
        proc.wait(timeout=6)
        time.sleep(.14)
        # An outage must not leak the destination to the plain listener
        # or silently replace a manually locked path with another exit.
        try:
            cmd = ["setpriv", "--reuid=19001", "--regid=19001", "--clear-groups",
                   "env", "-i", "PATH=/usr/bin:/bin", sys.executable, "-c",
                   (base / "lab_client.py").read_text(), "native", "1", "4"]
            outcome = subprocess.run(cmd, input=cert, text=True, capture_output=True,
                                     timeout=9, cwd="/")
            assert outcome.returncode != 0 and not outcome.stdout.strip(), name
            assert state()["route_generation"] == previous, name
        finally:
            reference_processes[position] = subprocess.Popen(
                proc.args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        started = time.monotonic()
        time.sleep(.25)
        while True:
            if reference_processes[position].poll() is not None:
                raise RuntimeError("reference failed to restart")
            retry = subprocess.run(cmd, input=cert, text=True, capture_output=True,
                                   timeout=9, cwd="/")
            if not retry.returncode:
                assert retry.stdout.strip() == name
                break
            if time.monotonic() - started >= 45:
                raise RuntimeError("path did not recover " + name)
            time.sleep(.8)
        request("http", name)
        request("socks", name)
        if pool:
            assert len(established(name)) == 1 and not (before & established(name))
        print("reference restart", name, round(time.monotonic()-started, 2), "pass", flush=True)


def idle():
    assert set(ports) == {"anytls", "trojan", "warp-anytls", "warp-trojan"}
    snapshots = {}
    for name in ["anytls", "warp-anytls"]:
        select_path(name)
        request("http", name)
        snapshots[name] = established(name)
        assert len(snapshots[name]) == 1
    select_path("trojan")
    start = time.monotonic()
    while any(established(name) for name in snapshots):
        assert time.monotonic() - start < 78, "AnyTLS idle sessions retained"
        time.sleep(.5)
    print("AnyTLS idle release on both ingresses", round(time.monotonic() - start, 2), flush=True)
    for name, old in snapshots.items():
        select_path(name)
        request("native", name, count=12)
        current = established(name)
        assert len(current) == 1 and not (old & current)
    print("AnyTLS sessions rebuilt independently", flush=True)


def matrix():
    count = int(os.environ.get("LAB_COUNT", "3"))
    request("native", "control", 19002, count=count)
    for name, i in ports.items():
        warp = name.startswith("warp-")
        node = name.removeprefix("warp-")
        cli("use", node, *(["--warp"] if warp else []))
        assert state()["node"] == node and state()["warp"]["in_use"] == warp
        timings = {}
        for mode in ["http", "socks", "native"]:
            start = time.monotonic()
            request(mode, name, count=count)
            timings[mode] = round(1000 * (time.monotonic() - start))
        request("native", name, family="6")
        request("dns", f"192.0.2.{100+i}")
        request("socks-udp", f"192.0.2.{100+i}")
        request("dns", "192.0.2.1", 19002)
        print("matrix", name, "count_per_entry", count, "batch_ms", timings, "pass", flush=True)
    info = state()
    original = cfg.read_bytes()
    cfg.write_text("invalid: [")
    assert cli("reload", check=False).returncode != 0
    assert state()["config_generation"] == info["config_generation"]
    request("native", ("warp-" if info["warp"]["in_use"] else "") + info["node"])
    cfg.write_bytes(original)
    cli("reload")
    assert state()["config_generation"] == info["config_generation"] + 1
    print("reloaded; client counts", state()["connections"], flush=True)


def warp_fault():
    assert set(ports) == {"trojan", "anytls", "warp-trojan", "warp-anytls"}
    a, b, wa = "trojan", "anytls", "warp-trojan"
    wait_for(lambda v: v["warp"]["state"] == "tunnel_ready")
    cli("use", a)
    cli("use", "auto")
    baseline = state()
    assert baseline["node"] == a and baseline["ingress"] == "ordinary"
    for mode in ["socks", "http", "native"]:
        request(mode, a)
    # Only the ordinary version of A is unavailable. B has a slower reference
    # responder. Both candidates must still be considered, even during hold.
    latency[b] = .19
    blocked.add(a)
    start = time.monotonic()
    view = wait_for(lambda v: v["warp"]["in_use"], 85)
    assert view["switch_reason"] == "failure" and view["node"] == a
    assert view["route_generation"] == baseline["route_generation"] + 1
    for mode in ["socks", "http", "native"]:
        request(mode, wa)
    print("A ordinary to A via MASQUE", round(time.monotonic()-start, 2), flush=True)
    latency[wa] = .11
    blocked.remove(a)
    samples = seen.get((a, "primary.test"), 0)
    start = time.monotonic()
    view = wait_for(lambda v: v["ingress"] == "ordinary", 230)
    elapsed = time.monotonic() - start
    cycles = seen[a, "primary.test"] - samples
    assert cycles >= 4 and elapsed >= 119, (elapsed, cycles)  # 3 rounds + fresh verification
    assert view["switch_reason"] == "return" and view["node"] == a
    assert view["route_generation"] == baseline["route_generation"] + 2
    print("returned to ordinary after three rounds", round(elapsed, 2), "samples", cycles, flush=True)
    for mode in ["socks", "http", "native"]:
        request(mode, a)
    blocked.update([a, wa])
    start = time.monotonic()
    view = wait_for(lambda v: v["node"] == b, 85)
    assert view["switch_reason"] == "failure" and view["ingress"] == "ordinary"
    for mode in ["socks", "http", "native"]:
        request(mode, b)
    print("A completely unavailable, recovered on B", round(time.monotonic()-start, 2), flush=True)


def applications():
    import concurrent.futures
    assert set(ports) == {"trojan", "anytls"}
    blob = workloads.prepare(work)
    original = json.loads(cfg.read_bytes())
    original["rules"] = ["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "MATCH,PROXY"]
    cfg.write_text(json.dumps(original))
    cli("reload")
    cli("use", "trojan")
    for mode in ["git-http", "git-socks", "git-native"]:
        request(mode, blob)
        assert workloads.git_calls[-1] == "trojan"
    assert len(workloads.git_calls) == 3
    print("git ls-remote HTTPS via HTTP/SOCKS/transparent OK", flush=True)
    request("ws", "trojan")
    with concurrent.futures.ThreadPoolExecutor(1) as thread:
        stream = thread.submit(request, "stream", "trojan")
        assert workloads.entered.wait(5)
        try:
            cli("use", "anytls")
            request("ws", "anytls")
            assert state()["node"] == "anytls"
        finally:
            workloads.release.set()
        stream.result(8)
    print("WebSocket and 1.5 MiB stream across selection change OK", flush=True)
    workloads.half_close()
    print("pipelined CONNECT and write half close OK", flush=True)


def lifecycle():
    import concurrent.futures
    import stat
    global daemon
    assert not os.getenv("LAB_MASQUE") and set(ports) == {"trojan", "anytls"}
    private = Path(os.environ["ATOMHOP_STATE_DIR"])
    receipt = private / "last-path.json"

    def restart():
        global daemon
        env = dict(os.environ, ATOMHOP_TEST_CONFIG=str(cfg),
                   ATOMHOP_TEST_PIN=hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest())
        daemon = subprocess.Popen([test, "--ignored", "--nocapture", "service::isolated_daemon"], env=env)
        info = wait_for(lambda v: v["proxy_state"] == "verified" and v["capture"]["attached"])
        assert info["selection"] == "auto" and info["switch_reason"] == "startup"
        return info

    select_path("anytls")
    assert json.loads(receipt.read_bytes()) == {"node": "anytls", "warp": False}
    assert stat.S_IMODE(receipt.stat().st_mode) == 0o600
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        active = pool.submit(request, "stream", "anytls")
        assert workloads.entered.wait(5)
        stopping = pool.submit(cli, "stop")
        try:
            # The old stream is deliberately blocked. Wait for the listener
            # to close, then check that a fresh target connection goes direct.
            until = time.monotonic() + 2
            while True:
                with socket.socket() as observer:
                    observer.settimeout(.2)
                    if observer.connect_ex(("127.0.0.1", 17897)):
                        break
                assert time.monotonic() < until
                time.sleep(.05)
            assert not stopping.done()
            request("native", "control")
            assert not active.done()
        finally:
            workloads.release.set()
        active.result(8)
        assert stopping.result(8).stdout.strip() == "stopped"
        assert daemon.wait(timeout=6) == 0
    assert not (private / "control.sock").exists()
    # Keep both candidates healthy. A slower previous choice must still win
    # the restart before the regular comparison policy can take over.
    latency["anytls"] = .11
    assert restart()["node"] == "anytls"
    request("socks", "anytls")
    request("native", "anytls")
    daemon.kill()
    assert daemon.wait(timeout=5) < 0
    request("native", "control")
    # Both health probes for the previous choice now fail on the server.
    blocked.add("anytls")
    assert restart()["node"] == "trojan"
    request("http", "trojan")
    request("native", "trojan")
    print("detached before stream drain, persisted choice, crash and fallback passed", flush=True)


def reconnect_tunnel():
    """Only the synthetic HTTP/2 tunnel has both TCP ends in the daemon."""
    assert [n[1] for n in socket.if_nameindex()] == ["lo"]
    assert set(ports) == {"trojan", "warp-trojan"}
    assert os.getenv("LAB_MASQUE") and not os.getenv("LAB_H3")

    def tunnel():
        handles = set()
        for fd in Path(f"/proc/{daemon.pid}/fd").iterdir():
            try:
                handles.add(os.readlink(fd))
            except FileNotFoundError:
                pass
        ends = set()
        for row in Path("/proc/net/tcp").read_text().splitlines()[1:]:
            data = row.split()
            if data[3] == "01" and f"socket:[{data[9]}]" in handles:
                ends.add((data[1], data[2]))
        return {(a, b) for a, b in ends if a < b and (b, a) in ends}

    wait_for(lambda v: v["warp"]["state"] == "tunnel_ready")
    cli("use", "trojan", "--warp")
    request("native", "warp-trojan")
    receipt = Path(os.environ["ATOMHOP_STATE_DIR"]) / "warp-device.json"
    device = receipt.read_bytes()
    time.sleep(.3)
    first = tunnel()
    assert len(first) == 1
    subprocess.run(["ip", "route", "del", "default", "dev", "lo"], check=True)
    wait_for(lambda v: not v["online"] and not v["warp"]["in_use"], 5)
    wait_for(lambda _: not tunnel(), 7)
    subprocess.run(["ip", "route", "add", "default", "dev", "lo"], check=True)
    view = wait_for(lambda v: v["warp"]["in_use"] and v["warp"]["state"] == "tunnel_ready", 10)
    assert view["selection"] == "warp" and view["switch_reason"] == "network_changed"
    request("native", "warp-trojan")
    time.sleep(.3)
    second = tunnel()
    assert len(second) == 1 and first.isdisjoint(second)
    assert receipt.read_bytes() == device
    print("network change retired the previous MASQUE connection and reused the identity", flush=True)


def long_recovery():
    assert set(ports) == {"trojan", "anytls"}
    assert not os.getenv("LAB_MASQUE")
    cli("use", "anytls")
    cli("use", "auto")
    doc = json.loads(cfg.read_bytes())
    slow = next(n for n in doc["proxies"] if n["name"] == "trojan")
    doc["proxies"].extend(dict(slow, name=f"slow-{n}") for n in range(59))
    cfg.write_text(json.dumps(doc))
    latency["trojan"] = 2.2
    cli("reload")
    saved = state()
    assert saved["node"] == "anytls" and saved["nodes"] == 61
    key = ("anytls", "secondary.test")
    start = seen.get(key, 0)
    blocked.add("anytls")
    wait_for(lambda _: seen.get(key, 0) >= start + 2, 41)
    time.sleep(.15)
    blocked.remove("anytls")
    begin = time.monotonic()
    # Ten cohorts with two 2 s deadlines would take at least 40 s.
    view = wait_for(lambda v: v["route_generation"] > saved["route_generation"], 27)
    delta = time.monotonic() - begin
    assert view["node"] == "anytls" and view["switch_reason"] == "recovery"
    assert 12 <= delta < 25
    request("native", "anytls")
    print("active route recovered during search across 60 slow peers", round(delta, 3), flush=True)


def network():
    import copy
    assert set(ports) == {"trojan", "anytls"}
    assert not os.getenv("LAB_MASQUE")
    assert [n[1] for n in socket.if_nameindex()] == ["lo"]
    cli("use", "anytls")
    cli("use", "auto")
    original = json.loads(cfg.read_bytes())
    bad_route = next(node for node in original["proxies"] if node["name"] == "trojan")
    large = copy.deepcopy(original)
    large["proxies"].extend(dict(bad_route, name=f"delay-{i}") for i in range(34))
    cfg.write_text(json.dumps(large))
    latency["trojan"] = 2.5
    cli("reload")
    view = state()
    assert view["node"] == "anytls" and view["nodes"] == 36
    start = time.monotonic()
    count = seen.get(("anytls", "primary.test"), 0)
    # One initial sweep, then the independent health check even while
    # 35 unhealthy candidates fill the five background slots for >=28s.
    wait_for(lambda v: seen.get(("anytls", "primary.test"), 0) >= count + 2, 20)
    delta = time.monotonic() - start
    assert 13 <= delta < 20, delta
    assert seen.get(("trojan", "primary.test"), 0) < 35
    print("current path checked during slow sweep", round(delta, 2), flush=True)
    latency["trojan"] = 0
    cli("use", "trojan")
    request("native", "trojan")
    assert state()["route_generation"] == view["route_generation"] + 1
    # A client command supersedes a delayed proposal. Release the delayed
    # server afterwards, then make sure its response cannot publish a route.
    capture = state()
    latency["anytls"] = 1.25
    count = seen.get(("anytls", "primary.test"), 0)
    proposal = subprocess.Popen([binary, "use", "anytls"], stderr=subprocess.PIPE,
                                stdout=subprocess.PIPE)
    wait_for(lambda v: seen.get(("anytls", "primary.test"), 0) > count)
    cli("use", "trojan")
    proposal.communicate(timeout=6)
    assert proposal.returncode != 0
    assert state()["route_generation"] == capture["route_generation"] + 1
    assert state()["node"] == "trojan"
    latency["anytls"] = 0
    request("socks", "trojan")
    print("stale request discarded, no intermediate commit", flush=True)
    # This command is exclusively for capture.sh's loopback-only namespace.
    subprocess.run(["ip", "route", "del", "default", "dev", "lo"], check=True)
    snapshot = wait_for(lambda v: not v["online"], 6)
    assert snapshot["proxy_state"] == "offline" and snapshot["node"] is None
    time.sleep(17)
    assert state()["route_generation"] == snapshot["route_generation"]
    subprocess.run(["ip", "route", "add", "default", "dev", "lo"], check=True)
    actual = wait_for(lambda v: v["online"] and v["node"] == "trojan", 7)
    assert actual["selection"] == "node" and actual["switch_reason"] == "network_changed"
    request("native", "trojan")
    print("offline paused, same locked exit revalidated after reconnect", flush=True)


def negative():
    import copy
    import uuid
    original = json.loads(cfg.read_bytes())
    prefix = "warp-" if os.getenv("LAB_MASQUE") else ""
    for node in original["proxies"]:
        name = prefix + node["name"]
        select_path(name)
        initial = state()
        wrong = copy.deepcopy(node)
        if "password" in wrong:
            wrong["password"] = "invalid-test-account"
        else:
            wrong["uuid"] = str(uuid.uuid4())
        bad_pin = copy.deepcopy(node)
        if "reality-opts" in bad_pin:
            bad_pin["reality-opts"]["short-id"] = "0102030405060708"
        else:
            bad_pin["fingerprint"] = "5A" * 32
        for bad in [wrong, bad_pin]:
            cfg.write_text(json.dumps({**original, "proxies": [bad]}))
            outcome = cli("reload", check=False)
            cfg.write_text(json.dumps(original))
            assert outcome.returncode == 5, (name, outcome.returncode)
            for field in ["uuid", "password", "fingerprint", "obfs-password"]:
                secret = bad.get(field, "not-present")
                assert secret not in outcome.stdout + outcome.stderr
                assert secret not in json.dumps(state())
            assert state()["config_generation"] == initial["config_generation"]
            assert state()["route_generation"] == initial["route_generation"]
            request("socks", name)
        print("authentication and identity failures preserved", name, flush=True)
    first = original["proxies"][0]
    for invalid in [
        {**original, "rules": ["MATCH,does-not-exist"]},
        {**original, "proxies": [first, first]},
        {**original, "proxies": []},
        {**original, "proxies": [dict(first, network="unsupported")]},
        {**original, "proxies": [dict(first, password=None)]},
        {**original, "allow-lan": True},
        {**original, "mixed-port": True},
        {**original, "atomhop": {"capture": {"mode": "transparent", "include": []}}},
        {**original, "tun": {"enable": True}},
    ]:
        cfg.write_text(json.dumps(invalid))
        assert cli("reload", check=False).returncode == 2
        assert state()["route_generation"] == initial["route_generation"]
    cfg.write_text(json.dumps(original))
    request("native", prefix + initial["node"])
    print("bad configuration retained last verified route", flush=True)


def fault():
    assert set(ports) == {"trojan", "anytls"}
    a, b = "trojan", "anytls"
    original = json.loads(cfg.read_bytes())
    original["rules"] = ["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "MATCH,PROXY"]
    cfg.write_text(json.dumps(original))
    cli("reload")
    cli("use", a)
    cli("use", "auto")
    version = state()["route_generation"]
    blocked.add((a, "primary.test"))
    second = seen.get((a, "secondary.test"), 0)
    wait_for(lambda v: seen.get((a, "secondary.test"), 0) > second, 22)
    assert state()["route_generation"] == version
    print("primary outage recovered via secondary", flush=True)
    # Simultaneous probe failure with attributable two-way business.
    blocked.add((a, "secondary.test"))
    for _ in range(4):
        request("native", a)
        time.sleep(10)
        assert state()["route_generation"] == version
    print("dual target outage, live traffic preserved", flush=True)
    # Stop requests, let the last business observation expire.
    start = time.monotonic()
    view = wait_for(lambda v: v["node"] == b, 75)
    assert view["switch_reason"] == "failure"
    print("failure A to B", round(time.monotonic() - start, 2), flush=True)
    for mode in ["socks", "native", "http"]:
        request(mode, b)
    assert cli("use", a, check=False).returncode
    assert state()["node"] == b
    blocked.add(b)
    start = time.monotonic()
    view = wait_for(lambda v: v["proxy_state"] == "reject", 75)
    assert view["node"] is None and view["switch_reason"] == "all_failed"
    print("all failed", round(time.monotonic() - start, 2), flush=True)
    with socket.create_connection(("127.0.0.1", 17897), timeout=2) as client:
        client.sendall(b"CONNECT node.test:443 HTTP/1.1\r\nHost: node.test\r\n\r\n")
        assert not client.recv(1024).startswith(b"HTTP/1.1 200")
    assert state()["connections"]["rejected"] > 0
    with socket.create_connection(("127.0.0.1", 17897), timeout=2) as client:
        client.sendall(b"CONNECT 127.0.0.1:39200 HTTP/1.1\r\nHost: node.test\r\n\r\n")
        assert client.recv(1024).startswith(b"HTTP/1.1 200")
    assert state()["connections"]["direct"] > 0
    request("native", "control", uid=19002)
    start = time.monotonic()
    blocked.clear()
    blocked.add(b)
    view = wait_for(lambda v: v["node"] == a, 30)
    assert view["switch_reason"] == "recovery"
    for mode in ["socks", "native", "http"]:
        request(mode, a)
    print("recovered A", round(time.monotonic() - start, 2), "pass", flush=True)


def soak():
    minutes = int(os.environ.get("LAB_MINUTES", "120"))
    assert 1 <= minutes <= 1440
    force_warp = bool(os.getenv("LAB_SOAK_WARP"))
    cli("use", "anytls", *(["--warp"] if force_warp else []))
    cli("use", "auto")
    initial = state()
    assert initial["warp"]["in_use"] == force_warp
    assert initial["selection"] == "auto" and initial["node"] == "anytls"
    start = time.monotonic()
    records = []
    for sample in range(minutes):
        time.sleep(max(0, start + sample * 60 - time.monotonic()))
        for i, tag in enumerate(ports):
            # The same workload, bounded pseudo-jitter on both probe targets.
            latency[tag] = .004 + ((sample * 7 + i * 3) % 10) / 1000
        stamp = time.monotonic()
        try:
            snapshot = state()
            mode = ["native", "socks", "http"][sample % 3]
            request(mode, ("warp-" if snapshot["warp"]["in_use"] else "") + snapshot["node"])
            ok = True
        except (AssertionError, RuntimeError, subprocess.SubprocessError):
            ok = False
            snapshot = state()
        proc = Path(f"/proc/{daemon.pid}")
        rss = int(next(s for s in (proc / "status").read_text().splitlines()
                       if s.startswith("VmRSS:")).split()[1])
        rec = dict(minute=sample, seconds=round(stamp-start, 2), ok=ok,
                   ms=round(1000 * (time.monotonic()-stamp)), rss_kib=rss,
                   fds=len(list((proc / "fd").iterdir())), node=snapshot["node"],
                   generation=snapshot["route_generation"], reason=snapshot["switch_reason"],
                   ingress=snapshot["ingress"])
        records.append(rec)
        print("sample", json.dumps(rec, sort_keys=True), flush=True)
    time.sleep(max(0, start + minutes * 60 - time.monotonic()))
    delta = state()["route_generation"] - initial["route_generation"]
    good = sum(r["ok"] for r in records)
    summary = dict(samples=minutes, success=good, changes=delta,
                   duration=round(time.monotonic()-start), checks=calls)
    for name in ["ms", "rss_kib", "fds"]:
        values = sorted(r[name] for r in records)
        summary[name] = [values[0], values[len(values)//2], values[-1]]
    print("soak", json.dumps(summary, sort_keys=True), flush=True)
    assert delta == 0 and good / minutes >= .99


def run():
    setup()
    if os.environ.get("LAB_MODE") == "stock":
        stock()
        return
    if os.environ.get("LAB_MODE") == "soak":
        soak()
    elif os.environ.get("LAB_MODE") == "apps":
        applications()
    elif os.environ.get("LAB_MODE") == "parallel-start":
        view = state()
        assert seen.get(("trojan", "primary.test"), 0) >= 2
        assert view["node"] == "anytls" and view["switch_reason"] == "startup", (
            view["node"], view["switch_reason"], seen)
        assert not seen.get(("anytls", "secondary.test"))
        request("native", "anytls")
        print("independent probe deadline during slow startup confirmation passed", flush=True)
    elif os.environ.get("LAB_MODE") == "resolver":
        import resolver
        wait_for(lambda v: v["warp"]["state"] == "tunnel_ready")
        for path in ["trojan", "warp-trojan"]:
            select_path(path)
            resolver.verify(work, path, ports[path], state, dns_arrivals)
    elif os.environ.get("LAB_MODE") == "lifecycle":
        lifecycle()
    elif os.environ.get("LAB_MODE") == "network":
        network()
    elif os.environ.get("LAB_MODE") == "tunnel-reconnect":
        reconnect_tunnel()
    elif os.environ.get("LAB_MODE") == "long-recovery":
        long_recovery()
    elif os.environ.get("LAB_MODE") == "transaction":
        transactional_reload()
    elif os.environ.get("LAB_MODE") == "pool-release":
        release_old_pools()
    elif os.environ.get("LAB_MODE") == "quic-lifetime":
        quic_lifetime()
    elif os.environ.get("LAB_MODE") == "renew":
        renew()
    elif os.environ.get("LAB_MODE") == "idle":
        idle()
    elif os.environ.get("LAB_MODE") == "negative":
        negative()
    elif os.environ.get("LAB_MODE") == "hop":
        hopping()
    elif os.environ.get("LAB_MODE") == "warp-fault":
        warp_fault()
    elif os.environ.get("LAB_MODE") == "fault":
        fault()
    else:
        matrix()
    cli("stop")
    assert daemon.wait(timeout=9) == 0


if __name__ == "__main__":
    try:
        run()
    finally:
        for p in [daemon, *reference_processes]:
            if p is not None and p.poll() is None:
                p.terminate()
                p.wait(timeout=10)
