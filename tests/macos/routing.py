"""End-to-end local routing and timing fixtures. Only invoked by guard.py."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import ssl
import statistics
import time


def header(stream):
    data = bytearray()
    while len(data) < 8192 and not data.endswith(b"\r\n\r\n"):
        more = stream.recv(8192 - len(data))
        if not more:
            raise ConnectionError("truncated response")
        data.extend(more)
    assert data.endswith(b"\r\n\r\n")
    return data


def bench(m, port, cert, count):
    context = ssl.create_default_context(cadata=cert)

    def connect(_):
        start = time.perf_counter_ns()
        with socket.create_connection(("127.0.0.1", port), timeout=6) as stream:
            stream.sendall(b"CONNECT node.test:443 HTTP/1.1\r\nHost: node.test\r\n\r\n")
            assert header(stream).startswith(b"HTTP/1.1 200")
            with context.wrap_socket(stream, server_hostname="node.test") as secure:
                secure.sendall(b"GET /test HTTP/1.1\r\nHost: node.test\r\nConnection: close\r\n\r\n")
                reply = header(secure)
                elapsed = time.perf_counter_ns() - start
                assert reply.startswith(b"HTTP/1.1 204")
                assert b"X-Fixture: " + name.encode() in reply.splitlines()
                return elapsed / 1e3

    with ThreadPoolExecutor(max_workers=6) as pool:
        for name in ("trojan", "anytls", "vmess", "vless", "hysteria2"):
            m.cli("use", name)
            before = m.state()
            assert before["node"] == name
            list(pool.map(connect, range(12)))
            begin = time.perf_counter()
            values = sorted(pool.map(connect, range(count)))
            total = time.perf_counter() - begin
            after = m.state()
            assert before["route_generation"] == after["route_generation"]
            assert after["connections"]["explicit"] >= before["connections"]["explicit"] + count
            print("perf", json.dumps(dict(node=name, count=count,
                p50_us=round(statistics.median(values)), p95_us=round(values[(95*count-1)//100]),
                rps=round(count/total, 1))), flush=True)


def ordinary(m, port, cert, request, baseline):
    a, b, slow = "trojan", "anytls", "vmess"
    primary, secondary = "primary.test", "secondary.test"
    m.blocked.add((a, primary))
    m.latency[slow] = 2.15
    m.cli("use", a)
    m.cli("use", "auto")
    seq = m.state()["route_generation"]
    before = m.seen.get((b, secondary), 0)
    m.wait_for(lambda _: (slow, secondary) in m.seen, 9)
    time.sleep(2.5)
    comparisons = m.seen.get((b, secondary), 0) - before
    view = m.state()
    assert view["node"] == a and view["route_generation"] == seq and view["last_probe_ms"] is not None
    if not baseline:
        assert comparisons == 1, comparisons
    print("route-test", "matched_secondary", comparisons, flush=True)

    # B works immediately. The third node consumes both two-second budgets.
    # Measure from A's second failed secondary GET, not from the first outage.
    m.blocked.add(a)
    previous = m.seen[a, secondary]
    while_waiting = m.wait_for(lambda _: m.seen[a, secondary] > previous, 22)
    assert while_waiting["route_generation"] == seq
    first = m.arrivals[a, secondary]
    m.wait_for(lambda _: m.seen[a, secondary] >= previous + 2, 23)
    second = m.arrivals[a, secondary]
    assert second - first >= 14.8, second - first
    moved = m.wait_for(lambda v: v["node"] == b, 9)
    delay = time.monotonic() - second
    assert moved["switch_reason"] == "failure" and moved["route_generation"] == seq + 1
    if not baseline:
        assert delay < 1.8, delay
    request(port, cert, "http", b)
    print("route-test", "failure_to_B_ms", round(1000*delay), "interval_s",
          round(second-first, 3), flush=True)

    # A manual request waiting for a slow probe is superseded by another
    # command. Its old result must never be visible to a client.
    m.latency[slow] = 1.1
    epoch = m.state()["route_generation"]
    arrivals = m.seen[slow, primary]
    with ThreadPoolExecutor(max_workers=1) as worker:
        older = worker.submit(m.cli, "use", slow, check=False)
        m.wait_for(lambda _: m.seen[slow, primary] > arrivals, 4)
        begin = time.monotonic()
        m.cli("use", b)
        elapsed = time.monotonic() - begin
        assert older.result(timeout=5).returncode != 0
    live = m.state()
    assert live["node"] == b and live["route_generation"] == epoch + 1
    request(port, cert, "socks", b)
    print("route-test", "superseded_ms", round(elapsed * 1000), flush=True)
    if baseline:
        return
    assert elapsed < .85, elapsed

    # A second generation cannot use the previous business proof.
    m.cli("use", "auto")
    m.blocked.update([b, slow])
    m.latency.clear()
    rejected = m.wait_for(lambda v: v["proxy_state"] == "reject", 47)
    assert rejected["node"] is None and rejected["switch_reason"] == "all_failed"
    with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
        client.sendall(b"CONNECT node.test:443 HTTP/1.1\r\nHost: node.test\r\n\r\n")
        assert not client.recv(1024).startswith(b"HTTP/1.1 200")
    assert m.state()["connections"]["rejected"] > 0
    m.blocked.remove(b)
    restored = m.wait_for(lambda v: v["node"] == b, 25)
    assert restored["switch_reason"] == "recovery"
    request(port, cert, "socks", b)
    print("route-test", "all_failed, rejected, recovered on B", flush=True)


def via_tunnel(m, port, cert, request):
    a, b, wa = "trojan", "anytls", "warp-trojan"
    m.wait_for(lambda v: v["warp"]["state"] == "tunnel_ready", 10)
    m.cli("use", a)
    m.cli("use", "auto")
    initial = m.state()
    assert initial["node"] == a and initial["ingress"] == "ordinary"
    request(port, cert, "http", a)
    m.latency[b] = .28
    m.blocked.add(a)
    start = time.monotonic()
    moved = m.wait_for(lambda v: v["warp"]["in_use"], 66)
    assert moved["node"] == a and moved["switch_reason"] == "failure"
    assert moved["route_generation"] == initial["route_generation"] + 1
    request(port, cert, "http", wa)
    request(port, cert, "socks", wa)
    print("route-test", "A to WARP-A seconds", round(time.monotonic()-start, 3), flush=True)

    # A returns, but can only reach the secondary site. WARP-A's primary
    # remains healthy. Comparing unlike targets would prevent a correct return.
    m.latency[wa] = .14
    m.blocked.add((a, "primary.test"))
    m.blocked.remove(a)
    first = time.monotonic()
    def count(tag):
        return m.seen.get((tag, "secondary.test"), 0)
    ordinary_samples, alternate_samples = count(a), count(wa)
    view = m.wait_for(lambda v: v["ingress"] == "ordinary", 214)
    elapsed = time.monotonic() - first
    cycles = count(wa) - alternate_samples
    assert elapsed >= 119 and cycles >= 3 and count(a) - ordinary_samples >= 4, (elapsed, cycles)
    assert view["node"] == a and view["switch_reason"] == "return"
    assert view["route_generation"] == initial["route_generation"] + 2
    request(port, cert, "http", a)
    request(port, cert, "socks", a)
    print("route-test", "WARP-A to A seconds", round(elapsed, 3), "matched", cycles, flush=True)
    start = time.monotonic()
    m.blocked.update([a, wa])
    moved = m.wait_for(lambda v: v["node"] == b, 60)
    assert moved["switch_reason"] == "failure" and moved["ingress"] == "ordinary"
    assert moved["route_generation"] == initial["route_generation"] + 3
    request(port, cert, "http", b)
    request(port, cert, "socks", b)
    print("route-test", "both A down to B seconds", round(time.monotonic()-start, 3), flush=True)


def exercise(scenario, matrix, port, cert, request, count):
    assert __debug__ and os.getpid() == os.getpgrp() and Path.home() == Path.cwd()
    assert os.environ.get("ATOMHOP_LOOPBACK_LAB") == "1" and os.geteuid() != 0
    if scenario == "bench5":
        bench(matrix, port, cert, count)
    elif scenario in {"routing", "routing-base"}:
        ordinary(matrix, port, cert, request, scenario == "routing-base")
    else:
        assert scenario == "faultwarp"
        via_tunnel(matrix, port, cert, request)
