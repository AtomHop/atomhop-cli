"""Offline, independent Trojan wire check for the packaged Linux CLI.

An ephemeral TLS server validates the actual CONNECT and UDP request framing.
It never forwards a byte outside the local process. The untrusted application
TLS response must be rejected by the normal binary.
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading


def read_exact(s, n):
    out = b""
    while len(out) < n:
        part = s.recv(n-len(out))
        if not part:
            raise RuntimeError("short frame")
        out += part
    return out


def destination(s):
    kind = read_exact(s, 1)
    if kind == b"\x01":
        address = socket.inet_ntoa(read_exact(s, 4))
    elif kind == b"\x03":
        address = read_exact(s, read_exact(s, 1)[0]).decode("ascii")
    else:
        raise ValueError("unexpected address type")
    return address, int.from_bytes(read_exact(s, 2), "big")


def check(exe, work):
    key = work / "loop.key"
    cert = work / "loop.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key,
                    "-out", cert, "-days", "1", "-subj", "/CN=fixture.test",
                    "-addext", "subjectAltName=DNS:fixture.test"], check=True,
                   stderr=subprocess.DEVNULL, timeout=4)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    credential = secrets.token_hex(20)
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    config = work / "client.yaml"
    seen = []
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        listener.settimeout(5)
        peer = {"name": "test", "type": "trojan", "server": "127.0.0.1",
                "port": listener.getsockname()[1], "sni": "fixture.test",
                "password": credential, "client-fingerprint": "chrome",
                "skip-cert-verify": True, "udp": True}

        def probe(node, *args):
            config.write_text(json.dumps({"proxies": [node]}))
            result = subprocess.run([exe, "probe", "-c", config, "test", *args],
                                    env={"PATH": "/usr/bin:/bin", "HOME": str(work)},
                                    text=True, capture_output=True, timeout=9)
            assert credential not in result.stdout + result.stderr
            return result

        def server():
            # Without skip-cert-verify or with a mismatched pin, no Trojan
            # credentials may be sent.
            for _ in range(2):
                s, _ = listener.accept()
                s.settimeout(3)
                try:
                    with ctx.wrap_socket(s, server_side=True):
                        raise AssertionError("untrusted node handshake completed")
                except ssl.SSLError:
                    seen.append("rejected")
            for expected in [1, 3, 1, 3]:
                s, addr = listener.accept()
                s.settimeout(3)
                assert addr[0] == "127.0.0.1"
                with ctx.wrap_socket(s, server_side=True) as stream:
                    auth = hashlib.sha224(credential.encode()).hexdigest().encode()
                    assert read_exact(stream, 58) == auth + b"\r\n"
                    assert read_exact(stream, 1) == bytes([expected])
                    host, port = destination(stream)
                    assert read_exact(stream, 2) == b"\r\n"
                    if expected == 1:
                        assert port == 443 and host == "www.gstatic.com"
                        assert read_exact(stream, 1) == b"\x16"
                        stream.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
                    else:
                        assert (host, port) == ("8.8.8.8", 53)
                        assert destination(stream) == (host, port)
                        length = int.from_bytes(read_exact(stream, 2), "big")
                        assert read_exact(stream, 2) == b"\r\n"
                        message = read_exact(stream, length)
                        assert message[12:] == b"\x07example\x03com\x00\x00\x01\x00\x01"
                        answer = (message[:2] + b"\x81\x80\x00\x01\x00\x01" + bytes(4)
                                  + message[12:] + b"\xc0\x0c\0\1\0\1\0\0\0\x1e\0\4\xc0\0\2\1")
                        wire = b"\1" + socket.inet_aton(host) + port.to_bytes(2, "big")
                        stream.sendall(wire + len(answer).to_bytes(2, "big") + b"\r\n" + answer)
                    seen.append(expected)

        thread = threading.Thread(target=server, daemon=True)
        thread.start()
        for node in (
            dict(peer, **{"skip-cert-verify": False}),
            dict(peer, fingerprint="00" * 32),
        ):
            output = probe(node)
            assert output.returncode == 5 and "error=node_certificate" in output.stderr
        for node in (peer, dict(peer, fingerprint=pin)):
            output = probe(node, "--udp")
            assert output.returncode == 5 and "error=target_tls" in output.stderr
            assert "kind=udp status=ok" in output.stdout
        thread.join(timeout=10)
        assert not thread.is_alive() and seen == ["rejected", "rejected", 1, 3, 1, 3]
    print("independent Trojan TLS, command framing, UDP DNS, skip-cert-verify and pin enforcement passed")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="atomhop-wire-") as d:
        check(Path(sys.argv[1]).resolve(), Path(d))
