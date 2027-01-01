"""Run the packaged Unix CLI as an unprivileged account against loopback.

An isolated invocation can also test refusal of WARP enrollment. The test
never accepts terms or supplies a real device. It creates no firewall rules.
"""
import json
import os
import pty
import secrets
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def exact(s, n):
    value = bytearray()
    while len(value) < n:
        data = s.recv(n-len(value))
        if not data:
            raise RuntimeError("unexpected EOF")
        value.extend(data)
    return bytes(value)


def echo(listener):
    for _ in range(2):
        s, _address = listener.accept()
        with s:
            s.settimeout(5)
            s.sendall(exact(s, 11))


def refusal(exe, env, identity, auth):
    # This branch is only reached inside a loopback-only namespace.
    assert socket.if_nameindex() == [(1, "lo")]
    proc = subprocess.run([exe, "warp", "init"], input=b"yes\n", capture_output=True,
                          timeout=6, env=env, **auth)
    assert proc.returncode != 0 and b"explicit acceptance" in proc.stderr
    assert not identity.exists()
    master, slave = pty.openpty()
    try:
        proc = subprocess.Popen([exe, "warp", "init"], stdin=slave, stdout=slave,
                                stderr=slave, env=env, **auth)
        try:
            os.write(master, b"no\n")
            assert proc.wait(timeout=5) != 0
            os.set_blocking(master, False)
            data = os.read(master, 4096)
            assert b"Application Terms" in data and b"Type yes" in data
            assert not identity.exists()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    finally:
        os.close(master)
        os.close(slave)


def closed(stream):
    try:
        assert stream.recv(1) == b""
    except ConnectionResetError:
        pass


def framing(relay):
    # The configured catch-all rejects even valid requests to this test IP.
    # This distinguishes a parsed request from an unparseable one.
    prefix = b"CONNECT 192.0.2.1:443 HTTP/1.1\r\nX-Fill: "
    limit = prefix.ljust(16384 - 4, b"x") + b"\r\n\r\n"
    for wire in [limit, f"CONNECT {relay[0]}:{relay[1]} HTTP/1.1\r\n\r\n".encode()]:
        with socket.create_connection(relay, 3) as s:
            s.sendall(wire)
            assert exact(s, 12) == b"HTTP/1.1 403"
    for wire in [limit[:-4]+b"x\r\n\r\n", b"CONNECT 127.0.0.1:0 HTTP/1.0\r\n\r\n",
                 b"CONNECT 192.0.2.1:443 HTTP/2\r\n\r\n", b"CONNECT :443 HTTP/1.1\r\n\r\n",
                 b"CONNECT 2001:db8::1:443 HTTP/1.1\r\n\r\n", b"CONNECT \xff:1 HTTP/1.1\r\n\r\n"]:
        with socket.create_connection(relay, 3) as s:
            s.sendall(wire)
            closed(s)
    # Pipeline greeting and command. The server must reject a nonzero RSV,
    # unsupported ATYP, port zero, bad name and nonlocal UDP association.
    for frame in [b"\5\1\1", b"\5\1\0\xff", b"\5\1\0\1"+bytes(6),
                  b"\5\1\0\3\2..\0\1", b"\5\3\0\1\xc0\0\2\1\0\0"]:
        with socket.create_connection(relay, 3) as s:
            s.sendall(b"\5\1\0" + frame)
            assert exact(s, 2) == b"\5\0"
            closed(s)
    with socket.create_connection(relay, 3) as s:
        s.sendall(b"\5\2\2\0\5\2\0")
        assert exact(s, 12)[:4] == b"\5\0\5\7"
    for n in range(1, 12):
        with socket.create_connection(relay, 3) as s:
            s.sendall(b"\5\1\0\5\1\0\1\x7f\0\0\1\1\1"[:n])
    print("HTTP header boundary, proxy loop, SOCKS framing and cancelled handshakes passed")


def pipelined(relay):
    # The parser may read part of the payload together with the final
    # header. The relay must transfer it exactly once, including on EOF.
    payload = b"\0\xff\r\n\r\n" + bytes(range(256)) * 288
    ok = b"HTTP/1.1 200 Connection Established\r\n\r\n"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(3)
        listener.settimeout(3)
        port = listener.getsockname()[1]
        line = f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nX: ".encode()
        for n in (128, 2047, 2048, 2049, 8191, 16384, 0):
            if n:
                wire = line.ljust(n-4, b"q") + b"\r\n\r\n"
                reply = ok
            else:
                wire = (b"\5\xff" + bytes([255])*254 + b"\0\5\1\0\1\x7f\0\0\1"
                        + port.to_bytes(2, "big"))
                reply = b"\5\0\5\0\0\1\x7f\0\0\1\0\0"
            with socket.create_connection(relay, 4) as client:
                if n in (2047, 8191):
                    client.sendall(wire[:-1])
                    client.settimeout(.025)
                    try:
                        data = client.recv(1)
                    except socket.timeout:
                        pass
                    else:
                        raise AssertionError(("incomplete header accepted", len(data)))
                    client.settimeout(4)
                    wire = wire[-1:]
                client.sendall(wire + payload)
                client.shutdown(socket.SHUT_WR)
                back, _ = listener.accept()
                with back:
                    back.settimeout(4)
                    assert exact(back, len(payload)) == payload
                    assert back.recv(1) == b""
                    back.sendall(payload[::-1])
                assert exact(client, len(reply)) == reply
                assert exact(client, len(payload)) == payload[::-1]
                assert client.recv(1) == b""
    print("pipelining, partial delimiters, binary payload and half-close passed")


def control_frames(path, version):
    def channel():
        stream = socket.socket(socket.AF_UNIX)
        stream.settimeout(3)
        stream.connect(str(path))
        return stream

    for wire in [b"[\n", b"\xff\n", b"{}\n", b"x"*4096]:
        with channel() as s:
            s.sendall(wire)
            closed(s)
    for schema, name in [(0, version), (1, "0.0.0-invalid")]:
        with channel() as s:
            s.sendall(json.dumps(dict(schema=schema, client=name, command={"op": "stop"})).encode()
                      + b"\n")
            with s.makefile("rb") as reply:
                assert json.loads(reply.readline(4096))["code"] == 3
    print("malformed IPC, schema and client version rejection passed")


def udp_association(relay, fixed):
    def udp():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        s.settimeout(3)
        return s

    with udp() as client, udp() as other, udp() as endpoint:
        with socket.create_connection(relay, 3) as session:
            src = client.getsockname()[1] if fixed else 0
            session.sendall(b"\5\1\0\5\3\0\1" + bytes(4) + src.to_bytes(2, "big"))
            reply = exact(session, 12)
            assert reply[:10] == b"\5\0\5\0\0\1\x7f\0\0\1"
            proxy = ("127.0.0.1", int.from_bytes(reply[10:], "big"))
            hdr = b"\0\0\0\1\x7f\0\0\1" + endpoint.getsockname()[1].to_bytes(2, "big")

            def roundtrip():
                data = secrets.token_bytes(64)
                client.sendto(hdr + data, proxy)
                wire, sender = endpoint.recvfrom(512)
                assert wire == data and sender[0] == "127.0.0.1"
                endpoint.sendto(data[::-1], sender)
                assert client.recvfrom(512) == (hdr + data[::-1], proxy)

            if fixed:
                other.sendto(hdr + b"wrong port", proxy)
            for wire in [b"\0", b"\0\0\1" + hdr[3:], b"\1" + hdr[1:], b"\0\0\0\3\4a"]:
                client.sendto(wire + b"z", proxy)
            assert not select.select([endpoint], [], [], .15)[0]
            roundtrip()
            other.sendto(hdr + b"wrong port", proxy)
            assert not select.select([endpoint], [], [], .15)[0]
            roundtrip()
        # Closing TCP must retire the associated UDP endpoint.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
            until = time.monotonic() + 2
            while True:
                try:
                    check.bind(proxy)
                    break
                except OSError:
                    if time.monotonic() >= until:
                        raise
                    time.sleep(.02)
    print("UDP source pinning, malformed and fragmented packets, replies and cleanup passed",
          "fixed" if fixed else "learned")


def test(folder, source, isolated, unused_port):
    uid = 19003 if os.geteuid() == 0 else os.geteuid()
    auth = {"user": uid, "group": uid, "extra_groups": []} if os.geteuid() == 0 else {}
    exe = folder / "atomhop"
    shutil.copyfile(source, exe)
    exe.chmod(0o755)
    folder.chmod(0o711)
    home = folder / "private"
    home.mkdir(mode=0o700)
    if auth:
        os.chown(home, uid, uid)
    # The packaged Linux CLI must work without any helper in PATH.
    search = str(home / "no-helpers") if sys.platform == "linux" else "/usr/bin:/bin"
    env = dict(PATH=search, HOME=str(home), ATOMHOP_STATE_DIR=str(home / "state"))
    identity = home / "state/warp-device.json"
    if isolated:
        refusal(exe, env, identity, auth)

    def call(*args, rc=0):
        result = subprocess.run([exe, *args], timeout=7, env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, **auth)
        assert result.returncode == rc, (args[0], rc, result.returncode)
        assert secret not in result.stdout + result.stderr
        return result.stdout

    secret = secrets.token_hex(20).encode()
    config = folder / "fixture.yaml"
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    conf = {"mixed-port": port, "proxies": [
        {"name": "cold", "server": "127.0.0.1", "type": "trojan",
         "port": unused_port, "password": secret.decode()}],
         "rules": ["IP-CIDR,127.0.0.0/8,DIRECT", "MATCH,REJECT"],
         "atomhop": {"warp": {"mode": "auto" if isolated else "off"}}}
    config.write_text(json.dumps(conf))
    config.chmod(0o644)
    call("check", "-c", config)
    doctor = call("doctor", "-c", config)
    if sys.platform == "linux":
        assert b"capture=explicit backend=linux-cgroup-v2 bpf=embedded preflight=ok" in doctor
        assert b"bridge-profile" not in call("--help")
        options = call("import", "--help")
        assert b"--app" not in options and b"--trial-seconds" not in options
    if isolated:
        transparent = folder / "transparent.yaml"
        cap = {"mode": "transparent", "include": [{"platform": "linux", "uid": 19001}]}
        transparent.write_text(json.dumps({**conf, "atomhop": {"capture": cap}}))
        transparent.chmod(0o644)
        call("doctor", "-c", transparent, rc=4)
        call("-c", transparent, rc=4)
        assert not (home / "state/control.sock").exists()
        forbidden = folder / "required.yaml"
        forbidden.write_text(json.dumps({**conf, "atomhop": {"warp": {"mode": "required"}}}))
        forbidden.chmod(0o644)
        call("-c", forbidden, rc=1)
        assert not identity.exists()
        assert not (home / "state/control.sock").exists()
    fifo = folder / "fixture.fifo"
    os.mkfifo(fifo, 0o644)
    fifo.chmod(0o644)
    call("check", "-c", fifo, rc=2)
    malformed = folder / "bad.yaml"
    malformed.write_bytes(b"proxies: [ " + secret + b"\n")
    malformed.chmod(0o644)
    call("check", "-c", malformed, rc=2)
    invoke = [exe, "-c", config]
    proc = subprocess.Popen(invoke, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env, **auth)
    try:
        for _ in range(100):
            assert proc.poll() is None
            if (home / "state/control.sock").exists():
                if not isolated or json.loads(call("status", "--json"))["warp"]["state"] == "needs_consent":
                    break
            time.sleep(.05)
        else:
            raise RuntimeError("startup timeout")
        if auth:
            other = subprocess.run([exe, "status"], env=env, capture_output=True, user=19002,
                                   group=19002, extra_groups=[], timeout=6)
            assert other.returncode == 4 and secret not in other.stderr + other.stdout
        assert not identity.exists()
        call("-c", config, rc=6)
        call("doctor", "-c", config, rc=6)
        call("use", "missing", rc=2)
        relay = ("127.0.0.1", port)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(2)
            dest = listener.getsockname()[1]
            responder = threading.Thread(target=echo, args=(listener,), daemon=True)
            responder.start()
            with socket.create_connection(relay, 3) as sock:
                sock.sendall(f"CONNECT 127.0.0.1:{dest} HTTP/1.1\r\n\r\n".encode()+b"hello world")
                head = b""
                while not head.endswith(b"\r\n\r\n"):
                    head += exact(sock, 1)
                    assert len(head) < 8192
                assert head.startswith(b"HTTP/1.1 200") and exact(sock, 11) == b"hello world"
            with socket.create_connection(relay, 3) as sock:
                sock.sendall(b"\5\1\0")
                assert exact(sock, 2) == b"\5\0"
                sock.sendall(b"\5\1\0\1\x7f\0\0\1"+dest.to_bytes(2, "big")+b"hello world")
                assert exact(sock, 10)[:2] == b"\5\0" and exact(sock, 11) == b"hello world"
            responder.join(timeout=2)
            assert not responder.is_alive()
        with socket.create_connection(relay, 3) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\n\r\n")
            assert sock.recv(64).startswith(b"HTTP/1.1 405")
        with socket.create_connection(relay, 3) as sock:
            sock.sendall(b"\5\1\2")
            assert exact(sock, 2) == b"\5\xff"
        with socket.create_connection(relay, 3) as sock:
            sock.sendall(b"\5\1\0\5\1\0\1\xc0\0\2\1\1\xbb")
            assert exact(sock, 2) == b"\5\0" and exact(sock, 10)[:2] == b"\5\2"
        status = json.loads(call("status", "--json"))
        assert status["connections"]["direct"] == status["connections"]["explicit"] == 2
        assert status["connections"]["rejected"] == 1
        assert status["traffic"]["uploaded"] == status["traffic"]["downloaded"] == 22
        assert not status["warp"]["in_use"] and not status["capture"]["attached"]
        framing(relay)
        udp_association(relay, False)
        udp_association(relay, True)
        if not auth:
            control_frames(home / "state/control.sock", status["version"])
        active = json.loads(call("status", "--json"))
        assert active["service"] == "running" and active["connections"]["udp"] == 2
        assert active["connections"]["explicit"] == 4
        assert active["connections"]["transparent"] == 0
        assert active["traffic"]["uploaded"] > 22 and active["traffic"]["downloaded"] > 22
        pipelined(relay)
        assert call("stop").strip() == b"stopped"
        assert proc.wait(timeout=8) == 0
        assert not (home / "state/control.sock").exists()
        assert not identity.exists()
    finally:
        if proc.poll() is None:
            proc.kill()
        out, err = proc.communicate(timeout=6)
        assert secret not in out + err
    print("unprivileged CLI, redaction, loopback HTTP, SOCKS, permissions and lifecycle passed",
          "isolated="+str(isolated))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("enable Python assertions")
    with tempfile.TemporaryDirectory(prefix="atomhop-cli-") as scratch, socket.socket() as idle:
        idle.bind(("127.0.0.1", 0))
        test(Path(scratch), Path(sys.argv[1]).resolve(), "--isolated" in sys.argv[2:],
             idle.getsockname()[1])
