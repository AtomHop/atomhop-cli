"""Isolated application endpoints. All request data and repository objects are synthetic."""
import base64
import hashlib
import os
import socket
import subprocess
import threading
from pathlib import Path

entered = threading.Event()
release = threading.Event()
git_backend = None
git_calls = []
payload = b"agent-stream" * 4096


def prepare(work):
    global git_backend
    repo = work / "repo.git"
    env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(work)}

    def git(*args, data=b""):
        return subprocess.run(["git", *args], input=data, stdout=subprocess.PIPE, env=env,
                              cwd=work, check=True).stdout.decode().strip()
    git("init", "-q", "--bare", "--initial-branch=main", str(repo))
    blob = git("--git-dir", str(repo), "hash-object", "-w", "--stdin", data=b"fixture\n")
    git("--git-dir", str(repo), "update-ref", "refs/tags/fixture", blob)
    git_backend = dict(env, GIT_PROJECT_ROOT=str(work), GIT_HTTP_EXPORT_ALL="1",
                       PATH_INFO="/repo.git/info/refs", REQUEST_METHOD="GET",
                       QUERY_STRING="service=git-upload-pack")
    return blob


def response(handler, tag):
    if handler.path == "/stream":
        handler.send_response(200)
        handler.send_header("Content-Length", str(len(payload)*32))
        handler.send_header("X-Fixture", tag)
        handler.end_headers()
        handler.wfile.write(payload)
        handler.wfile.flush()
        entered.set()
        if not release.wait(12):
            raise TimeoutError("test did not release stream")
        for _ in range(31):
            handler.wfile.write(payload)
        return True
    if handler.path == "/ws":
        assert handler.headers.get("Upgrade", "").lower() == "websocket"
        key = handler.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        accept = base64.b64encode(hashlib.sha1(key.encode()).digest()).decode()
        handler.send_response(101)
        handler.send_header("Upgrade", "websocket")
        handler.send_header("Connection", "Upgrade")
        handler.send_header("Sec-WebSocket-Accept", accept)
        handler.send_header("X-Fixture", tag)
        handler.end_headers()
        data = handler.rfile.read(2)
        assert data == bytes([0x82, 128+32])
        mask = handler.rfile.read(4)
        buf = bytes(b ^ mask[i % 4] for i, b in enumerate(handler.rfile.read(32)))
        handler.wfile.write(b"\x82\x20" + buf + b"\x88\x00")
        handler.close_connection = True
        return True
    if handler.path == "/repo.git/info/refs?service=git-upload-pack":
        assert git_backend is not None
        git_calls.append(tag)
        raw = subprocess.check_output(["git", "http-backend"], env=git_backend, timeout=4)
        headers, data = raw.split(b"\r\n\r\n", 1)
        assert b"application/x-git-upload-pack-advertisement" in headers
        handler.send_response(200)
        handler.send_header("Content-Type", "application/x-git-upload-pack-advertisement")
        handler.send_header("Content-Length", str(len(data)))
        handler.send_header("Connection", "close")
        handler.end_headers()
        handler.wfile.write(data)
        return True
    return False


def half_close():
    # A server sends its entire response after EOF on the request side.
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def serve():
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(4)
                with conn.makefile("rb") as f:
                    data = f.read()
                conn.sendall(hashlib.sha256(data).digest())

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        addr = "127.0.0.1:" + str(listener.getsockname()[1])
        with socket.create_connection(("127.0.0.1", 17897), timeout=5) as stream:
            # Deliberately coalesce the CONNECT headers and first application bytes.
            stream.sendall(f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode() + payload * 16)
            stream.shutdown(socket.SHUT_WR)
            with stream.makefile("rb") as f:
                assert f.readline().startswith(b"HTTP/1.1 200")
                while line := f.readline():
                    if line == b"\r\n":
                        break
                assert f.read() == hashlib.sha256(payload * 16).digest()
        thread.join(5)
        assert not thread.is_alive()
