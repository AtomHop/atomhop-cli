"""Unprivileged TLS client for the isolated Linux and macOS test fixtures."""
import concurrent.futures
import os
import socket
import ssl
import struct
import sys

CERT = sys.stdin.read()
mode = sys.argv[1]
host = "192.0.2.77" if len(sys.argv) < 4 or sys.argv[3] == "4" else "2001:db8::77"
count = int(sys.argv[2])
port = int(sys.argv[4]) if len(sys.argv) > 4 else 17897
action = sys.argv[5] if len(sys.argv) > 5 else mode
if len(sys.argv) > 5:
    assert mode in ("http", "socks") and action in ("stream", "ws")
context = ssl.create_default_context(cadata=CERT)


def exact(stream, n):
    result = b""
    while len(result) < n:
        b = stream.recv(n - len(result))
        if not b:
            raise ConnectionError("short reply")
        result += b
    return result


def application(tls):
    import base64
    import hashlib
    if action == "stream":
        tls.sendall(b"GET /stream HTTP/1.1\r\nHost: node.test\r\nConnection: close\r\n\r\n")
        expected = b"agent-stream" * 4096 * 32
        status = b"HTTP/1.1 200"
    elif action == "ws":
        nonce = base64.b64encode(os.urandom(16))
        tls.sendall(b"GET /ws HTTP/1.1\r\nHost: node.test\r\nConnection: Upgrade\r\n"
                    b"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " +
                    nonce + b"\r\n\r\n")
        status = b"HTTP/1.1 101"
    answer = b""
    while len(answer) < 8192 and not answer.endswith(b"\r\n\r\n"):
        answer += exact(tls, 1)
    assert answer.startswith(status)
    if action == "stream":
        import time
        time.sleep(.25)
        assert exact(tls, len(expected)) == expected
    else:
        digest = hashlib.sha1(nonce + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()
        assert base64.b64encode(digest) in answer
        msg, mask = os.urandom(32), os.urandom(4)
        tls.sendall(b"\x82\xa0" + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(msg)))
        assert exact(tls, 36) == b"\x82\x20" + msg + b"\x88\x00"
    return next(l.split(b": ", 1)[1].decode() for l in answer.splitlines()
                if l.startswith(b"X-Fixture: "))


def git():
    import tempfile
    import subprocess
    with tempfile.TemporaryDirectory() as d:
        with open(d + "/ca.pem", "w") as trust:
            trust.write(CERT)
        cmd = ["git", "-c", "http.sslCAInfo=" + d + "/ca.pem", "-c", "http.version=HTTP/1.1"]
        if mode == "git-native":
            cmd += ["-c", "http.curloptResolve=node.test:443:" + host]
        else:
            scheme = "http" if mode == "git-http" else "socks5h"
            cmd += ["-c", "http.proxy=" + scheme + "://127.0.0.1:" + str(port)]
        cmd += ["ls-remote", "--tags", "https://node.test/repo.git"]
        data = subprocess.check_output(cmd, env={"PATH": "/usr/bin:/bin", "HOME": d,
                                               "GIT_CONFIG_NOSYSTEM": "1",
                                               "GIT_TERMINAL_PROMPT": "0"},
                                       cwd=d, timeout=7).decode().split()
        assert len(data) == 2 and data[1] == "refs/tags/fixture"
        print(data[0])


def check(_):
    dest = (host, 443) if mode in ("native", "stream", "ws") else ("127.0.0.1", port)
    with socket.create_connection(dest, timeout=5) as stream:
        if mode == "http":
            address = f"[{host}]" if ":" in host else host
            stream.sendall(f"CONNECT {address}:443 HTTP/1.1\r\nHost: {address}\r\n\r\n".encode())
            reply = b""
            while len(reply) < 8192 and not reply.endswith(b"\r\n\r\n"):
                reply += exact(stream, 1)
            assert reply.startswith(b"HTTP/1.1 200")
        if mode == "socks":
            stream.sendall(b"\x05\x01\x00")
            assert exact(stream, 2) == b"\x05\x00"
            stream.sendall(b"\x05\x01\x00\x03\x09node.test\x01\xbb")
            assert exact(stream, 10)[:2] == b"\x05\x00"
        with context.wrap_socket(stream, server_hostname="node.test") as tls:
            if action in ("stream", "ws"):
                return application(tls)
            tls.sendall(b"GET /test HTTP/1.1\r\nHost: node.test\r\nConnection: close\r\n\r\n")
            answer = b""
            while len(answer) < 8192 and not answer.endswith(b"\r\n\r\n"):
                answer += exact(tls, 1)
            assert answer.startswith(b"HTTP/1.1 204")
            return next(l.split(b": ", 1)[1].decode() for l in answer.splitlines()
                        if l.startswith(b"X-Fixture: "))


def dns():
    query = os.urandom(2) + struct.pack("!HHHHH", 256, 1, 0, 0, 0)
    query += b"\x04node\x04test\0\0\x01\0\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagrams, socket.socket() as control:
        datagrams.settimeout(3)
        dest = ("192.0.2.77", 53)
        if mode == "socks-udp":
            control.settimeout(4)
            control.connect(("127.0.0.1", port))
            control.sendall(b"\x05\x01\0")
            assert exact(control, 2) == b"\x05\0"
            control.sendall(b"\x05\x03\0\x01"+b"\0"*6)
            assoc = exact(control, 10)
            assert assoc[:4] == b"\x05\0\0\x01"
            relay = (socket.inet_ntoa(assoc[4:8]), int.from_bytes(assoc[8:], "big"))
            assert relay[0] == "127.0.0.1"
            header = b"\0\0\0\x01" + socket.inet_aton(dest[0]) + struct.pack("!H", dest[1])
            datagrams.sendto(header + query, relay)
            answer, server = datagrams.recvfrom(2048)
            assert server == relay and answer.startswith(header)
            reply, source = answer[10:], dest
        else:
            datagrams.sendto(query, dest)
            reply, source = datagrams.recvfrom(2048)
        assert source == dest and reply[:2] == query[:2] and reply[3] & 15 == 0
        print(socket.inet_ntoa(reply[-4:]))


if mode.startswith("git-"):
    git()
elif mode in ("dns", "socks-udp"):
    dns()
else:
    with concurrent.futures.ThreadPoolExecutor(min(6, count)) as pool:
        names = list(pool.map(check, range(count)))
    assert len(set(names)) == 1, set(names)
    print(names[0])
