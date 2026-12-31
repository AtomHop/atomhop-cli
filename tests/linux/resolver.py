"""Observe glibc resolver ownership without changing the host's resolver.

Every lookup uses a new process with a tiny private filesystem. A loopback
forwarder issues its own upstream DNS request after dropping privileges.
Only the UID that creates the upstream socket should determine its route.
"""
import os
import socket
import subprocess
import sys


# Load the codecs before chroot. No executables or shared libraries are
# installed in the temporary roots. The lab targets glibc with built-in DNS.
CLIENT = """
import encodings.idna, os, socket, sys
root, uid, name = sys.argv[1:]
os.chroot(root)
os.chdir("/")
os.setgroups([])
os.setgid(int(uid))
os.setuid(int(uid))
reply = socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)
addresses = {i[4][0] for i in reply}
assert len(addresses) == 1
print(addresses.pop())
"""

FORWARDER = """
import os, socket, sys
listener = socket.socket(fileno=int(sys.argv[1]))
listener.settimeout(5)
data, source = listener.recvfrom(4096)
assert source[0] == '127.0.0.1' and os.geteuid() == int(sys.argv[2])
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
    upstream.settimeout(3)
    upstream.connect(("192.0.2.77", 53))
    upstream.send(data)
    answer = upstream.recv(4096)
    assert answer[:2] == data[:2]
    listener.sendto(answer, source)
"""


def verify(work, label, index, state, arrivals):
    assert socket.if_nameindex() == [(1, "lo")] and os.geteuid() == 0
    selected, control = 19001, 19002
    for client, resolver in [(selected, None), (control, None),
                             (selected, control), (control, selected)]:
        root = work / f"lookup-{label}-{client}-{resolver}"
        etc = root / "etc"
        etc.mkdir(parents=True, mode=0o755)
        root.chmod(0o755)
        etc.chmod(0o755)
        nameserver = "192.0.2.77" if resolver is None else "127.0.0.53"
        (etc / "resolv.conf").write_text(f"nameserver {nameserver}\noptions timeout:3 attempts:1\n")
        (etc / "nsswitch.conf").write_text("hosts: dns\n")
        for file in etc.iterdir():
            file.chmod(0o644)
        matched = (resolver or client) == selected
        expected = f"192.0.2.{100+index}" if matched else "192.0.2.1"
        port = 39300 + index if matched else 53
        before = state()["connections"]
        previous = arrivals.get(port, 0)
        worker = None
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
            try:
                if resolver is not None:
                    relay.bind((nameserver, 53))
                    worker = subprocess.Popen(
                        [sys.executable, "-I", "-c", FORWARDER, str(relay.fileno()), str(resolver)],
                        pass_fds=(relay.fileno(),), user=resolver, group=resolver, extra_groups=[],
                        env={}, cwd="/")
                name = f"request-{client}-{resolver}.test."
                answer = subprocess.check_output(
                    [sys.executable, "-I", "-c", CLIENT, str(root), str(client), name],
                    text=True, env={}, cwd="/", timeout=7)
                if worker:
                    assert worker.wait(timeout=5) == 0
                assert answer.strip() == expected, (label, client, resolver, answer.strip())
            finally:
                if worker and worker.poll() is None:
                    worker.terminate()
                    worker.wait(timeout=5)
        assert arrivals.get(port, 0) == previous + 1
        after = state()["connections"]
        for kind in ["transparent", "udp"]:
            assert after[kind] - before[kind] == int(matched), (label, client, resolver, kind)
    print("glibc DNS", label, "direct and separate-resolver UIDs 4/4 matched", flush=True)
