"""Run only via guard.py. Exercise the real reaper against fake preferences."""
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time
import uuid
import stream_checks

assert __debug__ and os.getpid() == os.getpgrp() and Path.home() == Path.cwd()
assert os.environ.get("ATOMHOP_LOOPBACK_LAB") == "1" and os.geteuid() != 0
peer = Path(sys.argv[1])
links = subprocess.check_output(["/usr/bin/otool", "-L", peer], text=True, timeout=3)
assert "NetworkExtension.framework" not in links and "SystemExtensions.framework" not in links
subprocess.run([peer, "units"], check=True, timeout=6)
subprocess.run([peer.with_name("RulesFixture")], check=True, timeout=6)
stream_checks.exercise(peer)


def byte(proc, expected):
    assert select.select([proc.stdout], [], [], 3)[0]
    assert proc.stdout.read(1) == expected


def send(proc, data):
    proc.stdin.write(data)
    proc.stdin.flush()


def start():
    token = str(uuid.uuid4())
    marker = Path("session-" + token)
    marker.write_text(token)
    start = float(subprocess.check_output([peer, "time"], timeout=4))
    proc = subprocess.Popen([peer, "reaper"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    send(proc, json.dumps(dict(uid=os.geteuid(), uuid=token, start=start, trial=10)).encode() + b"\n")
    byte(proc, b"G")
    return proc, marker, token


healthy = start()
send(healthy[0], b"PC")
byte(healthy[0], b"C")
assert healthy[0].wait(timeout=3) == 0 and healthy[1].read_text() == healthy[2]
orphan, hung, expired, foreign = start(), start(), start(), start()
orphan[0].stdin.close()
foreign[1].write_text("new-owner")
foreign[0].stdin.close()
send(hung[0], b"P")
begin = time.monotonic()
while True:
    elapsed = time.monotonic() - begin
    if elapsed < 5.7:
        assert hung[1].read_text() == hung[2]
    if elapsed > 1.0:
        assert orphan[1].read_text() == "clean"
    if elapsed > 7.5:
        assert hung[1].read_text() == "clean"
    if elapsed < 9.4:
        assert expired[1].read_text() == expired[2]
    assert foreign[1].read_text() == "new-owner"
    if expired[1].read_text() == "clean":
        assert 9.4 <= elapsed < 12
        break
    assert elapsed < 12
    send(expired[0], b"P")
    time.sleep(.25)
for proc, _, _ in (orphan, hung, expired, foreign):
    proc.stdin.close()
    assert proc.wait(timeout=12) == 0
assert healthy[1].read_text() == healthy[2] and foreign[1].read_text() == "new-owner"
print("reaper disarm, EOF, stalled parent, 10 s hard limit and foreign session isolation passed")
