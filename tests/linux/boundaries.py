"""Offline CLI validation. No listeners, enrollment or access to real state."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import uuid


def suite(source, root):
    # On a privileged Linux runner, exercise the same path as a normal user.
    auth = {"user": 19003, "group": 19003, "extra_groups": []} if os.geteuid() == 0 else {}
    exe = root / "atomhop"
    shutil.copyfile(source, exe)
    exe.chmod(0o755)
    root.chmod(0o711)
    work = root / "client"
    work.mkdir(mode=0o700)
    if auth:
        os.chown(work, 19003, 19003)
    state = work / "state"
    config = work / "input.yaml"
    secret = secrets.token_hex(27)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(work),
           "ATOMHOP_STATE_DIR": str(state), "TOKIO_WORKER_THREADS": "2"}
    checks = 0

    def invoke(*args):
        nonlocal checks
        checks += 1
        p = subprocess.run([exe, *args], capture_output=True, stdin=subprocess.DEVNULL,
                           cwd=work, env=env, timeout=8, **auth)
        result = p.stderr + p.stdout
        assert secret.encode() not in result and b"panicked" not in result, checks
        assert p.returncode in range(7), (checks, p.returncode)
        return p.returncode, result

    node = dict(name="A", type="trojan", server="node.test", port="443", password=secret)
    base = {"proxies": [node]}

    def check(data, code=2, expected=None):
        if not isinstance(data, bytes):
            data = json.dumps(data, ensure_ascii=False).encode()
        config.write_bytes(data)
        config.chmod(0o600)
        if auth:
            os.chown(config, 19003, 19003)
        status, out = invoke("check", "-c", config)
        assert status == code, (checks, code, status)
        if expected:
            assert expected in out, checks
        assert not state.exists(), checks

    check(base, 0, b"valid=1 skipped=0")
    check({"proxies": [{**node, "client-fingerprint": "chrome",
                        "skip-cert-verify": True}]}, 0, b"skip-cert-verify enabled")
    prefix = work / "local.yaml"
    for rules, code, message in [
        ("", 0, b"overwrite=0 ignored=0"),
        ("rules:\n  - DOMAIN,docs.example.org,PROXY\n  - MATCH,DIRECT\n", 0, b"overwrite=1 ignored=1"),
        ("rules:\n  - IP-CIDR6,::/0,REJECT\n", 0, b"Ignored fallback at overwrite line 2"),
        ("rules:\n  - DOMAIN," + secret + ".test,UNKNOWN\n", 2, b"Invalid overwrite at line 2"),
        ("rules:\n  - DOMAIN,example.org,PROXY\nproxies: []\n", 2, b"Invalid overwrite at line 3"),
        ("rules:\n  - MATCH,DIREKT\n", 2, b"Invalid overwrite at line 2"),
        ("rules:\n  - IP-CIDR,0.0.0.0/0,PROX\n", 2, b"Invalid overwrite at line 2"),
        ("#" * (128 * 1024 + 1), 2, b"128 KiB"),
    ]:
        prefix.write_text(rules)
        prefix.chmod(0o600)
        if auth:
            os.chown(prefix, 19003, 19003)
        status, out = invoke("check", "-c", config, "--overwrite", prefix)
        assert status == code and message in out and not state.exists(), checks
    for port in [1, 65535, "00080"]:
        check({**base, "mixed-port": port}, 0)
    for port in [0, 65536, -1, True, "true", " 443", "443x", 443.5]:
        check({**base, "mixed-port": port})
        check({"proxies": [{**node, "port": port}]})
    for name in ["", " name", "trailing ", "a,b", "\n", "auto", "REJECT",
                 "https://node.test/" + secret, "A"*181]:
        check({"proxies": [{**node, "name": name}]})
    check({"proxies": [{**node, "name": "Cloud \u2601 A"}]}, 0)
    check({"proxies": [node, dict(node)]})
    check({"proxies": [{**node, "password": "a"*4096}]}, 0)
    check({"proxies": [{**node, "password": "a"*4097}]})
    for key, val in [("allow-lan", True), ("allow-lan", secret), ("dns", {}),
                     ("proxies", []), ("proxies", None), ("proxy-groups", []),
                     ("mode", "global"), (secret, secret)]:
        check({**base, key: val})
    for rule in ["MATCH,none", "DST-PORT,0,DIRECT", "DST-PORT,+80,DIRECT",
                 "DST-PORT,65536,DIRECT", "IP-CIDR6,127.0.0.0/8,DIRECT",
                 "IP-CIDR,::1/128,DIRECT", "BAD," + secret + ",PROXY"]:
        check({**base, "rules": [rule, "MATCH,PROXY"]})
    check({**base, "rules": ["DST-PORT,65535,DIRECT", "MATCH,PROXY"]}, 0)
    check({**base, "rules": ["MATCH,DIRECT", "MATCH,PROXY"]})
    check({**base, "rules": ["DOMAIN,node.test,PROXY"]})
    for members in [["A", "A"], ["A", "UNKNOWN"], ["REJECT"]]:
        check({**base, "proxy-groups": [dict(name="P", type="select", proxies=members)]})
    for extra in [{"tls": False}, {"password": None}, {"network": "grpc"},
                  {"skip-cert-verify": "sometimes"}, {"fingerprint": "00"},
                  {"servername": "a.test", "sni": "b.test"}, {"ws-opts": {"path": "/"}},
                  {"network": "ws", "ws-opts": {"path": "not-absolute"}},
                  {"network": "ws", "ws-opts": {"headers": {"Host": "bad\nvalue"}}},
                  {"type": "vmess", "uuid": str(uuid.uuid4()), "alterId": 7},
                  {"type": "hy2", "ports": "8000-7999"},
                  {"type": "hy2", "ports": "1-4097"},
                  {"type": "hy2", "ports": "443,444", "hop-interval": "4-oops"},
                  {"type": "hy2", "obfs": "salamander"},
                  {"type": "vless", "uuid": str(uuid.uuid4()), "flow": "xtls-rprx-vision"},
                  {"type": "anytls", "network": "ws"}, {secret: "ignored"}]:
        check({"proxies": [{**node, **extra}]})
    for extra in [{"hop-interval": 4}, {"hop-interval":"1-7"}, {"udp-mtu":1197, "up":"20 Mbps", "down":"50 MBps"}]:
        check({"proxies":[{**node, "type":"hy2", "ports":"443,444", **extra}]},0)
    for alias in ["HY2", "hy2", "hysteria2"]:
        check({"proxies": [{**node, "type": alias, "ports": "443,445-446",
                            "hop-interval": 5}]}, 0, b"protocol=hysteria2")
    check({"proxies": [None, {**node, "port": False}, node]}, 0, b"node=3 protocol=trojan")
    for data in [b"", b"{}", b"\xff", b"proxies:\n  - [\n", b"proxies: null\nproxies: []",
                 json.dumps(base).encode()+b"\n---\nnull\n"]:
        check(data)
    for cap in [{"mode": "explicit", "include": []},
                {"mode": "explicit", "scope": "/sys/fs/cgroup/client"},
                {"mode": "explicit", "unknown": True}]:
        check({**base, "atomhop": {"capture": cap}})
    # An unsupported selector must invalidate the whole local capture policy,
    # even if a valid selector for this host appears first.
    local = ({"platform": "linux", "uid": 19001} if sys.platform == "linux"
             else {"platform": "macos", "process": "org.example.agent"})
    other = {"platform": "windows", "process": "example.exe"}
    for targets in [[other], [local, other], [other, local]]:
        cap = dict(mode="transparent", include=targets)
        check({**base, "atomhop": {"capture": cap}}, 2, b"unknown capture platform")
    if sys.platform == "linux":
        scope = "/sys/fs/cgroup/test.service"
        for item in [{"uid": "19001", "cgroup": scope}, {"uid": None, "cgroup": scope},
                     {"uid": 19001, "cgroup": scope}, {"uid": 19001, "cgroup": None},
                     {"uid": 0}, {"uid": True}, {"uid": 2**32-1}, {},
                     {"cgroup": "/sys/fs/cgroup/."}, {"cgroup": "/sys/fs/cgroup/../child"}]:
            cap = dict(mode="transparent", include=[{"platform": "linux", **item}])
            check({**base, "atomhop": {"capture": cap}})
        for dirname in [None, "/sys/fs/cgroup/.", "/sys/fs/cgroup/", scope+"/../", scope+"//child"]:
            cap = dict(mode="transparent", include=[dict(platform="linux", uid=19001)], scope=dirname)
            check({**base, "atomhop": {"capture": cap}})
    nodes = [{**node, "name": f"n{i}"} for i in range(4096)]
    check({"proxies": nodes}, 0, b"valid=4096 skipped=0")
    check({"proxies": [*nodes, node]})
    text = (json.dumps(base).encode() + b"\n#").ljust(4 * 1024 * 1024, b"x")
    check(text, 0)
    check(text+b"x")
    config.unlink()
    os.mkfifo(config, 0o600)
    if auth:
        os.chown(config, 19003, 19003)
    assert invoke("check", "-c", config)[0] == 2
    assert not state.exists()
    state.mkdir(mode=0o700)
    if auth:
        os.chown(state, 19003, 19003)
    receipt = state / "warp-device.json"
    for case in ["corrupt", "unsafe", "symlink", "linked", "oversize", "fifo"]:
        real = work / case
        if case == "fifo":
            os.mkfifo(real, 0o600)
        else:
            real.write_text(secret + ("a"*262144 if case == "oversize" else ""))
            real.chmod(0o644 if case == "unsafe" else 0o600)
        if auth:
            os.chown(real, 19003, 19003)
        if case == "symlink":
            receipt.symlink_to(real)
        elif case == "linked":
            os.link(real, receipt)
        else:
            real.rename(receipt)
        before = receipt.lstat()
        rc, _ = invoke("warp", "info")
        after = receipt.lstat()
        assert rc != 0 and before.st_ino == after.st_ino and before.st_mtime_ns == after.st_mtime_ns
        receipt.unlink()
    print("offline validation passed", checks, "cases")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("enable Python assertions")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="ah-edges-") as temp:
        suite(Path(sys.argv[1]).resolve(), Path(temp))
