"""Measure the stock mixed listener and relay under the independent macOS guard."""
import json
import math
import os
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import threading
import time

state = Path(os.environ["ATOMHOP_STATE_DIR"])
if (sys.platform != "darwin" or os.geteuid() == 0 or os.getpid() != os.getpgrp()
        or os.environ.get("ATOMHOP_LOOPBACK_LAB") != "1" or state.parent != Path.cwd()
        or Path.home() != Path.cwd() or state.exists() or not __debug__):
    raise SystemExit("run via guard.py perf as an unprivileged user")
cli, count = sys.argv[1], int(sys.argv[2])
assert 1 <= count <= 100
loop = "127.0.0.1"
with socket.socket() as s:
    s.bind((loop, 0))
    port = s.getsockname()[1]
config = Path("perf.yaml")
config.write_text(json.dumps({"mixed-port": port,
    "proxies": [{"name": "test-only", "type": "trojan", "server": loop, "port": 9,
                 "password": "not-a-credential"}],
    "atomhop": {"capture": {"mode": "explicit"}, "warp": {"mode": "off"}},
    "rules": ["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "MATCH,REJECT"]}))
marker = b"fixture\r\n\r\n\x00\xff"
chunk = bytes(range(256)) * 256
blocks = 128
stream_bytes = blocks * len(chunk)
ok = b"HTTP/1.1 200 Connection Established\r\n\r\n"


def receive(sock, expected):
    view = memoryview(expected)
    buf = bytearray(len(view))
    dest = memoryview(buf)
    while dest:
        n = sock.recv_into(dest)
        assert n, "truncated response"
        dest = dest[n:]
    assert buf == view


def server(listener):
    while True:
        try:
            sock, _ = listener.accept()
        except OSError:
            return
        with sock:
            sock.settimeout(4)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            op = sock.recv(1)
            if op == b"M":
                receive(sock, marker)
                sock.sendall(marker)
            elif op == b"S":
                for _ in range(blocks):
                    sock.sendall(chunk)
            else:
                raise AssertionError("unknown test payload")


def report(label, samples):
    print("perf", label, json.dumps(dict(n=len(samples), p50_us=round(statistics.median(samples), 1),
          p95_us=round(sorted(samples)[math.ceil(len(samples) * .95) - 1], 1))), flush=True)


def exercise(target):
    addr = f"127.0.0.1:{target}"
    req = f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\nX-Test: ".encode()
    socks = b"\x05\x01\x00\x05\x01\x00\x01\x7f\x00\x00\x01" + target.to_bytes(2, "big")
    reply = b"\x05\x00\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00"

    def open_stream():
        sock = socket.create_connection((loop, port), timeout=4)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return sock

    for size in (128, 1024, 8192, 0):
        wire = (req.ljust(size - 4, b"x") + b"\r\n\r\n" if size else socks) + b"M" + marker
        expected = (ok if size else reply) + marker
        samples = []
        for _ in range(count * 2 + 12):
            start = time.perf_counter_ns()
            with open_stream() as sock:
                sock.sendall(wire)
                receive(sock, expected)
                samples.append((time.perf_counter_ns() - start) / 1000)
                assert not sock.recv(1)
        report("http-" + str(size) if size else "socks", samples[12:])

    speeds = []
    for _ in range(6):
        with open_stream() as sock:
            sock.sendall(req + b"x\r\n\r\n")
            receive(sock, ok)
            start = time.perf_counter()
            sock.sendall(b"S")
            for _ in range(blocks):
                receive(sock, chunk)
            speeds.append(stream_bytes / (time.perf_counter() - start) / 2**20)
            assert not sock.recv(1)
    print("perf download", json.dumps(dict(mib=stream_bytes // 2**20,
          n=len(speeds)-1, median_mib_s=round(statistics.median(speeds[1:]), 1))), flush=True)


daemon = subprocess.Popen([cli, "-c", str(config)], stdout=subprocess.DEVNULL)
try:
    for _ in range(200):
        assert daemon.poll() is None
        if (state / "control.sock").is_socket():
            break
        time.sleep(.02)
    else:
        raise TimeoutError("mixed listener not ready")
    with socket.socket() as listener:
        listener.bind((loop, 0))
        listener.listen(32)
        threading.Thread(target=server, args=(listener,), daemon=True).start()
        exercise(listener.getsockname()[1])
    assert not (state / "warp-device.json").exists()
    subprocess.run([cli, "stop"], check=True, capture_output=True, timeout=8)
    _, code, usage = os.wait4(daemon.pid, 0)
    daemon.returncode = os.waitstatus_to_exitcode(code)
    assert daemon.returncode == 0 and not (state / "control.sock").exists()
    print("perf process", json.dumps(dict(cpu_ms=round((usage.ru_utime + usage.ru_stime)*1000, 1),
          max_rss_kib=round(usage.ru_maxrss/1024))), flush=True)
finally:
    if daemon.poll() is None:
        daemon.terminate()
        daemon.wait(timeout=6)
