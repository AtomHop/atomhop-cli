"""Exercise both halves of the real Swift flow pump with an in-memory peer key."""
import base64
import hashlib
import hmac
import json
import os
import socket
import struct
import subprocess
import uuid

from flows import exact


def open_peer(peer, task):
    listener = socket.socket()
    listener.settimeout(4)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    key = os.urandom(32)
    policy = dict(version=1, uid=os.geteuid(), session=str(uuid.uuid4()), trial_seconds=None,
                  applications=[dict(signing_id="org.example.flow", team_id="ABCDEFGHIJ")],
                  port=listener.getsockname()[1], key=base64.b64encode(key).decode())
    client, app = socket.socketpair()
    client.settimeout(6)
    sender = subprocess.Popen([peer, task, "192.0.2.76", "node.test"], stdin=app,
                              stdout=app, stderr=subprocess.DEVNULL)
    app.close()
    client.sendall(json.dumps(policy).encode() + b"\n")
    core, origin = listener.accept()
    assert origin[0] == "127.0.0.1"
    listener.close()
    core.settimeout(5)
    return sender, client, core, key


def authenticate(core, key):
    rand = exact(core, 32)
    nonce = os.urandom(32)
    transcript = rand + nonce
    tag = hmac.digest(key, b"S"+transcript, "sha256")
    for piece in (nonce[:7], nonce[7:] + tag[:3], tag[3:]):
        core.sendall(piece)
    raw = exact(core, int.from_bytes(exact(core, 2), "big"))
    assert hmac.compare_digest(exact(core, 32), hmac.digest(key, b"C"+transcript+raw, "sha256"))
    assert json.loads(raw)["host"] == "192.0.2.76"
    core.sendall(b"\0")


def until_fin(stream):
    value = hashlib.sha256()
    while True:
        message = stream.recv(32768)
        if not message:
            return value.digest()
        value.update(message)


def frame(host, size):
    return bytes([len(host)]) + host + struct.pack("!HH", 53, size) + os.urandom(size)


def exercise(peer):
    sender, client, core, _ = open_peer(peer, "tcp")
    with client, core:
        exact(core, 32)
        core.sendall(os.urandom(64))
        # No metadata at all to a listener which fails server authentication.
        assert core.recv(1) == b"" and client.recv(1) == b""
        assert sender.wait(timeout=3) == 0

    for app_first in [True, False]:
        sender, client, core, key = open_peer(peer, "tcp")
        with client, core:
            authenticate(core, key)
            assert exact(client, 1) == b"\0"
            first, last = (client, core) if app_first else (core, client)
            for writer, reader in [(first, last), (last, first)]:
                data = os.urandom(1024*1024 + 137)
                # Send concurrently so shrinking either kernel buffer cannot
                # change this full-duplex test into a test harness deadlock.
                from concurrent.futures import ThreadPoolExecutor
                with ThreadPoolExecutor(max_workers=1) as thread:
                    reading = thread.submit(until_fin, reader)
                    writer.sendall(data)
                    writer.shutdown(socket.SHUT_WR)
                    assert reading.result(timeout=8) == hashlib.sha256(data).digest()
            assert sender.wait(timeout=3) == 0

    sender, client, core, key = open_peer(peer, "udp")
    with client, core:
        authenticate(core, key)
        assert exact(client, 1) == b"\0"
        for index, size in enumerate((0, 1, 16385, 65507)):
            packet = frame(b"192.0.2.76" if index % 2 == 0 else b"2001:db8::76", size)
            client.sendall(packet)
            assert exact(core, len(packet)) == packet
            core.sendall(packet[:1])
            core.sendall(packet[1:4])
            core.sendall(packet[4:])
            assert exact(client, len(packet)) == packet
        # Reject a later datagram aimed at the protected loopback.
        client.sendall(frame(b"127.0.0.1", 32))
        assert core.recv(1) == b"" and client.recv(1) == b""
        assert sender.wait(timeout=3) == 0
    print("Swift peer authentication, 1 MiB transfers after both FIN orders and UDP 0..65507 passed")
