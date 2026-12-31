"""Unprivileged CI interop. No capture, real enrollment or namespace changes."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


def verify(work, rust_test, server):
    env = {"HOME": str(work), "PATH": os.environ["PATH"], "GOMAXPROCS": "1"}
    generator = Path(__file__).resolve().parents[1] / "fixtures" / "make_lab.py"
    target = work / "lab"
    subprocess.run([sys.executable, generator, target], env=env, check=True, timeout=10)
    conf = target / "server.json"
    inbounds = json.loads(conf.read_bytes())["inbounds"]
    assert len(inbounds) == 8 and all(r["listen"] == "127.0.0.1" for r in inbounds)
    peer = subprocess.Popen([server, "run", "-c", conf], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env=env, cwd=work)
    try:
        for _ in range(70):
            if peer.poll() is not None:
                raise RuntimeError("reference server failed to start")
            with socket.socket() as s:
                s.settimeout(.2)
                if s.connect_ex(("127.0.0.1", 38170)) == 0:
                    break
            time.sleep(.05)
        else:
            raise RuntimeError("reference server did not listen")
        env["ATOMHOP_TEST_CONFIG"] = str(target / "client.yaml")
        result = subprocess.run([rust_test, "--ignored", "--nocapture",
                                 "--exact", "protocol::interop::independent_servers"],
                                cwd=work, stdout=subprocess.PIPE, check=True, timeout=60,
                                env=env, text=True)
        print(result.stdout, end="")
        assert "1 passed" in result.stdout and result.stdout.count("failed=[]") == 8
    finally:
        if peer.poll() is None:
            peer.terminate()
        peer.wait(timeout=6)


if __name__ == "__main__":
    if os.geteuid() == 0 or not __debug__:
        raise SystemExit("use a non-root CI runner with assertions enabled")
    with tempfile.TemporaryDirectory(prefix="atomhop-ci-") as temp:
        verify(Path(temp), Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
