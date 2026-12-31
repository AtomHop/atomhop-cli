"""Real Linux cgroup socket-address tests in an unshared network namespace."""
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

work = Path(os.environ["LAB_WORK"])
scope = os.environ["LAB_SCOPE"]
binary = os.environ["LAB_BIN"]
port = 38771
hosts = ["192.0.2.77", "2001:db8::77"]
conf = work / "config.yaml"
process = None


def server(s, tcp):
    while True:
        try:
            if tcp:
                conn, _ = s.accept()
                with conn:
                    data = conn.recv(512)
                    conn.sendall(data)
            else:
                data, address = s.recvfrom(2048)
                s.sendto(data, address)
        except OSError:
            return


def start_servers():
    for family, address in zip([socket.AF_INET, socket.AF_INET6], hosts):
        for tcp in [True, False]:
            for local_port in [port, port + 1, 53]:
                s = socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
                s.bind((address, local_port))
                if tcp:
                    s.listen(128)
                threading.Thread(target=server, args=(s, tcp), daemon=True).start()


def cli(*args):
    return subprocess.check_output([binary, *args], text=True, stderr=subprocess.PIPE, timeout=10)


def stats():
    return json.loads(cli("status", "--json"))


def start(selectors, reject=False):
    global process
    config = {"mixed-port": 17897, "proxies": [
        {"name": "unused", "type": "trojan", "server": "127.0.0.1",
         "port": 9, "password": "unreachable"}],
        "rules": ["MATCH,REJECT" if reject else "MATCH,DIRECT"],
        "atomhop": {"capture": {"mode": "transparent", "scope": scope, "include": selectors}}}
    conf.write_text(json.dumps(config))
    process = subprocess.Popen([binary, "-c", str(conf)])
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError(f"daemon startup failed with {process.returncode}")
        if (Path(os.environ["ATOMHOP_STATE_DIR"]) / "control.sock").exists():
            try:
                if stats()["capture"]["attached"]:
                    return
            except (subprocess.CalledProcessError, KeyError):
                pass
        time.sleep(.06)
    raise RuntimeError("capture not attached")


def stop(crash=False):
    if crash:
        process.kill()
    else:
        assert cli("stop").strip() == "stopped"
        assert not (Path(os.environ["ATOMHOP_STATE_DIR"]) / "control.sock").exists()
    code = process.wait(timeout=9)
    assert code == (-signal.SIGKILL if crash else 0), code
    time.sleep(.15)


def request(uid, expect=True, count=1, group=None):
    pid = os.fork()
    if pid == 0:
        try:
            if group:
                (group / "cgroup.procs").write_text(str(os.getpid()))
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)
            os.environ.clear()
            for family, host in zip([socket.AF_INET, socket.AF_INET6], hosts):
                for i in range(count):
                    for proto in ["tcp", "udp", "sendto"]:
                        data = f"uid={uid}-{proto}-{i}".encode()
                        answer = b""
                        try:
                            with socket.socket(family, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM) as s:
                                s.settimeout(1 if expect else .15)
                                if proto == "sendto":
                                    for p in (port, port + 1, 53):
                                        s.sendto(data, (host, p))
                                        answer, source = s.recvfrom(1024)
                                        assert source[:2] == (host, p), (proto, source)
                                        assert answer == data
                                else:
                                    s.connect((host, port))
                                    assert s.getpeername()[:2] == (host, port), (proto, s.getpeername())
                                    s.sendall(data)
                                    answer = s.recv(1024)
                        except OSError:
                            if expect:
                                print("request failed", host, proto, i, file=sys.stderr, flush=True)
                                raise
                        assert (answer == data) == expect, (proto, host, answer)
            os._exit(0)
        except BaseException:
            import traceback
            traceback.print_exc()
            os._exit(1)
    assert os.waitpid(pid, 0)[1] == 0


def run():
    start_servers()
    selected = [{"platform": "linux", "uid": 19001}]
    start(selected)
    assert not stats()["capture"]["verified"]
    conflict = subprocess.run([binary, "-c", str(conf)], capture_output=True, timeout=5)
    assert conflict.returncode == 6, conflict
    assert subprocess.run([binary, "doctor", "-c", str(conf)], capture_output=True, timeout=5).returncode == 6
    with socket.socket(socket.AF_UNIX) as ctrl:
        ctrl.settimeout(2)
        ctrl.connect(os.path.join(os.environ["ATOMHOP_STATE_DIR"], "control.sock"))
        ctrl.sendall(b'{"schema":0,"client":"v0","command":{"op":"stop"}}\n')
        assert json.loads(ctrl.recv(1024))["code"] == 3
    count = int(os.getenv("LAB_COUNT", "2"))
    request(19002, count=count)
    assert stats()["connections"]["transparent"] == 0
    assert not stats()["capture"]["verified"]
    request(19001, count=count)
    assert stats()["capture"]["verified"]
    metrics = stats()["connections"]
    print("captured UID, TCP/UDP4+6, DNS destination, control UID", metrics, flush=True)
    assert metrics["transparent"] == 10 * count, metrics
    assert metrics["udp"] == 8 * count
    stop()
    request(19001)
    start(selected, reject=True)
    request(19001, expect=False)
    request(19002)
    assert stats()["connections"]["rejected"] > 0
    stop(crash=True)
    request(19001)
    target = Path(scope) / "selected"
    target.mkdir()
    try:
        start([{"platform": "linux", "cgroup": str(target)}])
        request(19002)
        assert stats()["connections"]["transparent"] == 0
        request(19002, group=target)
        assert stats()["connections"]["transparent"] == 10
        stop()
    finally:
        target.rmdir()
    print("explicit stop, REJECT, SIGKILL detach, stale socket recovery and cgroup selection passed")


if __name__ == "__main__":
    try:
        run()
    finally:
        if process and process.poll() is None:
            process.terminate()
            process.wait(timeout=9)
