"""Generate disposable loopback *server* and client fixtures in a private directory.

The independent sing-box reference is supplied separately by the tester.
This is never imported, launched or installed by AtomHop.
"""
import hashlib
import json
import os
import secrets
import ssl
import subprocess
import sys
import uuid
from pathlib import Path


def write(file, data):
    file.write_text(json.dumps(data), encoding="utf-8")
    file.chmod(0o600)


def generate(out):
    os.umask(0o077)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    cert = out / "cert.pem"
    key = out / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", str(key),
                    "-out", str(cert), "-days", "2", "-subj", "/CN=node.test",
                    "-addext", "subjectAltName=DNS:node.test"], check=True,
                   stderr=subprocess.DEVNULL)
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    services, nodes = [], []
    for i, (proto, ws) in enumerate([("trojan", False), ("anytls", False),
                                     ("vmess", False), ("vless", False),
                                     ("hysteria2", False), ("vmess", True),
                                     ("vless", True), ("trojan", True)]):
        name = proto + ("-ws" if ws else "")
        auth = ({"uuid": str(uuid.uuid4())} if proto in ("vless", "vmess")
                else {"password": secrets.token_urlsafe(32)})
        svc = dict(type=proto, tag=name, listen="127.0.0.1", listen_port=38170 + i,
                   users=[dict(name="lab", **auth)],
                   tls=dict(enabled=True, certificate_path=str(cert), key_path=str(key)))
        node = dict(type=proto, name=name, server="127.0.0.1", port=38170 + i,
                    tls=True, sni="node.test", fingerprint=pin, udp=True, **auth)
        if ws:
            node["network"] = "ws"
            node["ws-opts"] = {"path": "/test"}
            svc["transport"] = {"type": "ws", "path": "/test"}
        if proto == "vmess":
            node.update(cipher="auto", alterId=0)
        if proto == "vless" and ws:
            node.update(cipher="auto", alterId=0, flow=None)
        if proto == "anytls" or (proto == "vless" and ws):
            node["client-fingerprint"] = "chrome"
        if proto == "anytls":
            node["skip-cert-verify"] = True
        if proto == "hysteria2":
            psk = secrets.token_urlsafe(24)
            svc["obfs"] = dict(type="salamander", password=psk)
            node.update(obfs="salamander")
            node["obfs-password"] = psk
        nodes.append(node)
        services.append(svc)
    write(out / "server.json", {
        "log": {"disabled": True},
        "inbounds": services, "outbounds": [{"type": "direct", "tag": "direct"}],
    })
    write(out / "client.yaml", {"mixed-port": 17897, "proxies": nodes,
                                "atomhop": {"warp": {"mode": "off"}}})


if __name__ == "__main__":
    generate(Path(sys.argv[1]).resolve())
