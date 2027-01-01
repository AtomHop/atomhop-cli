"""Run a bounded macOS test group. Only the group we create may be stopped."""
import argparse
import hashlib
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time


def read(args, empty_ok=False):
    proc = subprocess.run(args, capture_output=True, timeout=3)
    if proc.returncode not in ((0, 1) if empty_ok else (0,)):
        raise RuntimeError(f"read-only baseline failed for {Path(args[0]).name}")
    return proc.stdout


def baseline(pids):
    # Compare fingerprints only. Proxy URLs, interface names and process names
    # stay local and never appear in test output.
    proxy = read(["/usr/sbin/scutil", "--proxy"])
    route = read(["/sbin/route", "-n", "get", "default"], empty_ok=True)
    stable = [l.strip() for l in route.splitlines() if l.strip().startswith(
        (b"interface:", b"gateway:", b"destination:"))]
    parts = [proxy, b"\n".join(stable)]
    if pids:
        # Keep all data in memory. A resolver change or provider replacement
        # also aborts this lab, even if the local TCP listener is unchanged.
        dns = read(["/usr/sbin/scutil", "--dns"])
        parts.append(b"\n".join(row.strip() for row in dns.splitlines()
                               if row.strip().startswith((b"nameserver[", b"domain ", b"search domain["))))
        entries = read(["/usr/bin/systemextensionsctl", "list"])
        parts.append(b"\n".join(sorted(line for line in entries.splitlines()
                                      if any(v in line.lower() for v in (b"atomhop", b"dihomo", b"proxybridge")))))
        route6 = read(["/sbin/route", "-n", "get", "-inet6", "default"], empty_ok=True)
        parts.append(b"\n".join(row.strip() for row in route6.splitlines()
                               if row.strip().startswith((b"interface:", b"gateway:", b"destination:"))))
    for pid in pids:
        parts.append(read(["/bin/ps", "-p", str(pid), "-o", "pid=,lstart="]))
        lines = read(["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid),
                      "-iTCP", "-sTCP:LISTEN", "-Fn"], empty_ok=True)
        parts.append(b"\n".join(sorted(lines.splitlines())))
    return hashlib.sha256(b"\0".join(parts)).digest()


def terminate_group(process):
    # start_new_session creates a unique session and group. Never search by
    # program name or follow process IDs supplied by the application.
    if process.pid <= 1 or process.pid == os.getpgrp():
        raise RuntimeError("refusing to touch caller process group")
    try:
        os.killpg(process.pid, signal.SIGTERM)
        deadline = time.monotonic() + .75
        while time.monotonic() < deadline:
            process.poll()
            os.killpg(process.pid, 0)
            time.sleep(.05)
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=4)


# Run outside both the supervisor's and the worker's process groups. EOF
# means the supervisor died. Only an explicit acknowledgement disarms it.
DEADMAN = """
import os, select, signal, sys, time
fd, group, limit, ready = map(int, sys.argv[1:])
assert group > 1 and group != os.getpgrp()
os.write(ready, b'R')
os.close(ready)
if select.select([fd], [], [], limit)[0] and os.read(fd, 1) == b'D':
    sys.exit(0)
try:
    os.killpg(group, signal.SIGTERM)
    time.sleep(.8)
    os.killpg(group, signal.SIGKILL)
except ProcessLookupError:
    pass
sys.exit(124)
"""


def arm(proc, deadline):
    read_end, write_end = os.pipe()
    ready, notify = os.pipe()
    try:
        watcher = subprocess.Popen(
            [sys.executable, "-I", "-c", DEADMAN, str(read_end), str(proc.pid),
             str(int(deadline) + 5), str(notify)],
            start_new_session=True, pass_fds=(read_end, notify), stdin=subprocess.DEVNULL)
        if not select.select([ready], [], [], 4)[0] or os.read(ready, 1) != b'R':
            raise RuntimeError("independent timer did not start")
    except BaseException:
        os.close(write_end)
        terminate_group(proc)
        raise
    finally:
        os.close(read_end)
        os.close(ready)
        os.close(notify)
    return watcher, write_end


def start_guarded(cmd, root, env, deadline):
    # The worker cannot open a listener until the independent timer is ready.
    # If the supervisor exits before that, the pipe closes and exec is skipped.
    read_end, grant = os.pipe()
    gate = ("import os,sys; fd=int(sys.argv[1]); permit=os.read(fd,1); "
            "os.close(fd); os.execv(sys.argv[2],sys.argv[2:]) if permit==b'G' else sys.exit(125)")
    try:
        proc = subprocess.Popen([sys.executable, "-I", "-c", gate, str(read_end), *cmd],
                                cwd=root, env=env, stdin=subprocess.DEVNULL,
                                start_new_session=True, pass_fds=(read_end,))
        watcher, write_end = arm(proc, deadline)
        try:
            os.write(grant, b'G')
        except BaseException:
            os.close(write_end)
            terminate_group(proc)
            raise
    finally:
        os.close(read_end)
        os.close(grant)
    return proc, watcher, write_end


def disarm(watcher, write_end):
    try:
        os.write(write_end, b"D")
    except BrokenPipeError:
        pass
    finally:
        os.close(write_end)
    if watcher.wait(timeout=3):
        raise TimeoutError("independent deadline reached")


def interrupted(_signum, _frame):
    raise InterruptedError("guard interrupted")


def run(args, root):
    if args.mode != "signed":
        for program in [args.cli, args.test, args.reference, args.flow]:
            if program and Path("/Applications") in program.resolve().parents:
                raise ValueError("use local fixtures, never an installed application in offline modes")
    original = baseline(args.watch_pid)
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "TMPDIR": str(root),
           "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1",
           "ATOMHOP_LOOPBACK_LAB": "1", "ATOMHOP_STATE_DIR": str(root / "s"),
           "LANG": "en_US.UTF-8"}
    if args.mode == "watchdog":
        # A TERM-resistant grandchild verifies escalation without using a
        # real client or touching any application outside the new group.
        inner = ("import signal,socket,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);"
                 "s=socket.socket();s.bind(('127.0.0.1',0));s.listen();"
                 "open('port','w').write(str(s.getsockname()[1]));time.sleep(60)")
        cmd = [sys.executable, "-c", "import sys,subprocess;subprocess.run([sys.executable,'-c',"
               + repr(inner) + "])"]
        deadline = 2.5
    elif args.mode == "perf":
        if not args.cli or not args.cli.is_file():
            raise ValueError("provide the explicit CLI executable")
        cmd = [sys.executable, str(Path(__file__).resolve().with_name("performance.py")),
               str(args.cli.resolve()), str(args.count)]
        deadline = args.timeout
    elif args.mode == "units":
        if not args.test or not args.test.is_file():
            raise ValueError("provide the Swift test peer")
        cmd = [sys.executable, str(Path(__file__).resolve().with_name("reaper.py")), str(args.test.resolve())]
        deadline = args.timeout
    elif args.mode == "signed":
        if not args.trial_clients or not args.reference or args.timeout < 105:
            raise ValueError("signed mode needs dedicated probe/control binaries, a reference server and >=105 s")
        clients = args.trial_clients.resolve()
        cmd = [sys.executable, str(Path(__file__).resolve().with_name("live.py")),
               str(clients / "probe"), str(clients / "control"), str(args.reference.resolve())]
        env["ATOMHOP_SIGNED_TRIAL"] = "1"
        deadline = args.timeout
    else:
        for value in (args.cli, args.test):
            if not value or not value.is_file():
                raise ValueError("provide the CLI and test executable")
        if args.mode != "cli" and not args.reference:
            raise ValueError("provide the independent server")
        cmd = [sys.executable, str(Path(__file__).resolve().with_name("verify.py")),
               args.mode, str(args.cli.resolve()), str(args.test.resolve()),
               str(args.reference.resolve()) if args.reference else "-", str(args.count)]
        if args.flow:
            cmd.append(str(args.flow.resolve()))
        deadline = args.timeout
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, interrupted)
    proc, watcher, write_end = start_guarded(cmd, root, env, deadline)
    start = time.monotonic()
    expired = False
    try:
        while proc.poll() is None:
            remaining = deadline - (time.monotonic() - start)
            if remaining <= 0:
                expired = True
                break
            try:
                proc.wait(timeout=min(2, remaining))
            except subprocess.TimeoutExpired:
                if baseline(args.watch_pid) != original:
                    raise RuntimeError("network or watched listener changed, stopping this lab")
    finally:
        for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, signal.SIG_IGN)
        try:
            terminate_group(proc)
        finally:
            disarm(watcher, write_end)
        if baseline(args.watch_pid) != original:
            raise RuntimeError("post-test baseline changed")
    if args.mode == "watchdog":
        if not expired:
            raise RuntimeError("watchdog did not expire")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", int((root / "port").read_text())))
        # Exercise the other failure mode with a second disposable group.
        # EOF on the private pipe is exactly what the timer sees on parent exit.
        marker = root / "port"
        marker.unlink()
        child, timer, pipe = start_guarded(cmd, root, env, deadline)
        closed = False
        try:
            until = time.monotonic() + 3
            while time.monotonic() < until and not (marker.exists() and marker.stat().st_size):
                time.sleep(.05)
            port = int(marker.read_text())
            os.close(pipe)
            closed = True
            if timer.wait(timeout=4) != 124 or child.wait(timeout=2) == 0:
                raise RuntimeError("timer failed to stop the orphaned group")
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", port))
        finally:
            if not closed:
                os.close(pipe)
            terminate_group(child)
            timer.wait(timeout=3)
        if baseline(args.watch_pid) != original:
            raise RuntimeError("orphan timer test changed the baseline")
        print("guard timeout and supervisor loss both released their sockets")
    elif expired:
        raise TimeoutError("test group exceeded deadline")
    elif proc.returncode:
        raise SystemExit(proc.returncode)
    print("guard", args.mode, "done", round(time.monotonic() - start, 2),
          "seconds, unchanged baseline, watched processes", len(args.watch_pid))


if __name__ == "__main__":
    if sys.platform != "darwin" or os.geteuid() == 0 or not __debug__:
        raise SystemExit("requires unprivileged macOS with Python assertions enabled")
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["watchdog", "cli", "ordinary", "h2", "h3", "units", "perf",
                                   "flow", "flow-h2", "flow-h3", "rollback", "signed",
                                   "routing", "routing-base", "bench5", "faultwarp"])
    p.add_argument("--watch-pid", type=int, action="append", default=[])
    p.add_argument("--cli", type=Path)
    p.add_argument("--test", type=Path)
    p.add_argument("--flow", type=Path)
    p.add_argument("--trial-clients", type=Path)
    p.add_argument("--reference", type=Path)
    p.add_argument("--count", type=int, default=100)
    p.add_argument("--timeout", type=int, default=90)
    opts = p.parse_args()
    longest = 330 if opts.mode == "faultwarp" else 180
    if not 1 <= opts.count <= 100 or not 5 <= opts.timeout <= longest or any(i <= 1 for i in opts.watch_pid):
        raise SystemExit("invalid limit or PID")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="ah-", dir="/private/tmp") as d:
        run(opts, Path(d))
