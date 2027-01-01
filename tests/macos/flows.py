"""Isolated IPC peer plus an app-side socket pair. No system-extension API."""
import concurrent.futures
import contextlib
import copy
import hmac
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import threading
import time


def exact(sock, size):
    parts = bytearray()
    while len(parts) < size:
        value = sock.recv(size - len(parts))
        if not value:
            raise EOFError("unexpected EOF")
        parts.extend(value)
    return bytes(parts)


class Session:
    def __init__(self, root, env):
        assert env["ATOMHOP_LOOPBACK_LAB"] == "1" and root == Path.home() == Path.cwd()
        self.path = root / "flow.sock"
        self.server = socket.socket(socket.AF_UNIX)
        self.server.settimeout(9)
        self.server.bind(str(self.path))
        self.server.listen(1)
        env["ATOMHOP_FLOW_FIXTURE"] = str(self.path)
        self.pipe = None
        self.failure = None
        self.worker = None
        self.cleaned = False
        self.pongs = 0

    def accept(self, mode="normal"):
        self.pipe, _ = self.server.accept()
        self.pipe.settimeout(14)
        self.raw = self.pipe.makefile("rb", buffering=0).readline(16385)
        assert len(self.raw) < 16385 and self.raw.endswith(b"\n")
        self.policy = json.loads(self.raw)
        assert set(self.policy) == {"key", "port", "version", "applications", "uid",
                                    "trial_seconds", "session"}
        assert self.policy["uid"] == os.getuid() and self.policy["version"] == 1
        self.address = ("127.0.0.1", self.policy["port"])
        self.pipe.sendall({"deny": b"D", "busy": b"B"}.get(mode, b"R"))
        if mode == "die":
            self.pipe.close()
            return

        def pump():
            try:
                while True:
                    byte = exact(self.pipe, 1)
                    if byte == b"X":
                        if mode == "unconfirmed":
                            self.pipe.shutdown(socket.SHUT_RDWR)
                            return
                        self.pipe.sendall(b"C")
                        self.cleaned = True
                        return
                    assert byte == b"P"
                    if mode != "stall":
                        self.pipe.sendall(b"P")
                        self.pongs += 1
            except Exception as exc:
                self.failure = type(exc).__name__

        self.worker = threading.Thread(target=pump, daemon=True)
        self.worker.start()

    def checked(self):
        if self.worker:
            self.worker.join(4)
            assert not self.worker.is_alive() and self.cleaned and not self.failure
        with socket.socket() as sock:
            sock.settimeout(.5)
            assert sock.connect_ex(self.address) != 0, "capture IPC did not close"

    def close(self):
        if self.pipe:
            self.pipe.close()
        self.server.close()
        self.path.unlink(missing_ok=True)


def denied(session):
    """Independent, fragmented authentication attempts. No new business connection."""
    import base64
    key = base64.b64decode(session.policy["key"], validate=True)
    previous = None
    original = dict(version=1, signing_id="org.example.flow", team_id="ABCDEFGHIJ",
                    uid=os.getuid(), host="192.0.2.76", port=443, udp=False)
    trials = [{"version": 2}, {"signing_id": "org.other.app"}, {"uid": os.getuid()+1},
              {"team_id": "ZYXWVUTSRQ"}, {"host": "127.0.0.1"}, {"port": 22},
              {"host": "::ffff:127.0.0.1"}, {"host": "169.254.169.254"},
              {"host": "255.255.255.255"}, {"unknown": 1}, {"hostname": "deny.invalid"},
              "bad-mac", "replay", "oversize"]
    for attempt in trials:
        with socket.create_connection(session.address, timeout=5) as sock:
            nonce = os.urandom(32)
            sock.sendall(nonce[:13])
            sock.sendall(nonce[13:])
            reply = exact(sock, 64)
            prefix = nonce + reply[:32]
            assert hmac.compare_digest(hmac.digest(key, b"S"+prefix, "sha256"), reply[32:])
            if attempt == "oversize":
                sock.sendall(b"\x08\x01")
            else:
                body = json.dumps({**original, **(attempt if isinstance(attempt, dict) else {})}).encode()
                tag = hmac.digest(key, b"C"+prefix+body, "sha256")
                if attempt == "bad-mac":
                    previous = tag
                    tag = bytes(32)
                elif attempt == "replay":
                    tag = previous
                packet = struct.pack("!H", len(body)) + body + tag
                sock.sendall(packet[:5])
                sock.sendall(packet[5:])
            try:
                assert sock.recv(1) == b"", "unauthorized IPC accepted"
            except ConnectionResetError:
                pass
    return len(trials)


@contextlib.contextmanager
def app(executable, session, udp=False, host="192.0.2.76", hostname="node.test", invalid=False):
    # The test process receives a pre-opened AF_UNIX pair instead of an OS
    # flow. Its NWConnection only connects to the Rust loopback listener.
    sock, peer = socket.socketpair()
    sock.settimeout(9)
    proc = subprocess.Popen([executable, "udp" if udp else "tcp", host, hostname],
                            stdin=peer, stdout=peer, stderr=subprocess.DEVNULL)
    peer.close()
    try:
        sock.sendall(session.raw)
        if invalid:
            assert sock.recv(1) == b""
        else:
            assert exact(sock, 1) == b"\0"
        yield sock
    finally:
        sock.close()
        try:
            assert proc.wait(timeout=5) == 0
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait(timeout=2)
            raise


def verify(executable, session, cert, label, answer, count):
    ssl_context = ssl.create_default_context(cadata=cert)
    addresses = ("192.0.2.76", "2001:db8::76")

    def request(index):
        with app(executable, session, host=addresses[index % 2]) as sock:
            with ssl_context.wrap_socket(sock, server_hostname="node.test") as tls:
                tls.sendall(b"GET /test HTTP/1.1\r\nHost: node.test\r\nConnection: close\r\n\r\n")
                response = b""
                while b"\r\n\r\n" not in response and len(response) < 8192:
                    piece = tls.recv(4096)
                    assert piece
                    response += piece
                assert response.startswith(b"HTTP/1.1 204")
                assert b"\r\nX-Fixture: "+label.encode()+b"\r\n" in response

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, count)) as workers:
        list(workers.map(request, range(max(count, 2))))

    with app(executable, session, udp=True) as stream:
        def frame(name):
            host = name.encode()
            query = os.urandom(2) + struct.pack("!HHHHH", 256, 1, 0, 0, 0)
            query += b"\x04node\x04test\0\0\x01\0\x01"
            return bytes([len(host)]) + host + struct.pack("!HH", 53, len(query)) + query, query[:2]

        expected = {}
        for ip in addresses:
            pkt, token = frame(ip)
            stream.sendall(pkt[:2])
            stream.sendall(pkt[2:])
            expected[ip] = token
        for _ in addresses:
            host = exact(stream, exact(stream, 1)[0]).decode()
            port, size = struct.unpack("!HH", exact(stream, 4))
            data = exact(stream, size)
            assert port == 53 and data[:2] == expected.pop(host)
            assert socket.inet_ntoa(data[-4:]) == answer
        assert not expected
    return max(count, 2)


def rollback(root, env, test, matrix, conf, port):
    for mode, code in [("deny", 4), ("busy", 6), ("die", 5), ("stall", 5), ("unconfirmed", 5), ("timer", 0),
                       ("term", 0), *(("normal", 0) for _ in range(8))]:
        current = copy.deepcopy(conf)
        config = current["atomhop"]["capture"]
        if mode == "timer":
            config.update(include=[{"platform": "macos", "signing-id": "io.atomhop.capture.probe"}])
            config["trial-seconds"] = 10
        matrix.cfg.write_text(json.dumps(current))
        local_env = env.copy()
        if code:
            local_env["ATOMHOP_FLOW_FAILURE"] = str(code)
        session = Session(root, local_env)
        proc = subprocess.Popen([test, "--ignored", "--nocapture", "service::isolated_daemon"],
                                env=local_env, stdout=subprocess.DEVNULL)
        matrix.daemon = proc
        try:
            session.accept(mode)
            started = time.monotonic()
            if mode in {"normal", "term", "timer", "unconfirmed"}:
                status = matrix.wait_for(lambda v: v["node"] is not None, 5)
                assert not status["capture"]["attached"] and not status["capture"]["verified"]
                if mode == "normal":
                    matrix.cli("stop")
                elif mode == "unconfirmed":
                    result = matrix.cli("stop", check=False)
                    assert result.returncode == 5 and "cleanup unconfirmed" in result.stderr
                elif mode == "term":
                    proc.terminate()
            assert proc.wait(timeout=16) == 0, mode
            elapsed = time.monotonic() - started
            if mode == "timer":
                assert session.pongs >= 7 and 9.3 <= elapsed <= 12, (elapsed, session.pongs)
            elif mode == "stall":
                assert 3.5 <= elapsed < 7
            if mode == "unconfirmed":
                assert not session.cleaned
                with socket.socket() as sock:
                    assert sock.connect_ex(session.address) != 0
            else:
                session.checked()
            assert not (root / "s" / "control.sock").exists()
            with socket.socket() as check:
                check.settimeout(.4)
                assert check.connect_ex(("127.0.0.1", port)) != 0
            print("rollback", mode, round(elapsed, 2), "seconds, control and both listeners closed")
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=4)
            session.close()
