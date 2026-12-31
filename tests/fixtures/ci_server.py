"""Prepare a pinned, test-only reference server in the CI runner's temp dir."""
import hashlib
import os
import platform
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile


ARCHIVES = {
    ("linux", "x86_64"): ("linux-amd64", "4ee312005becc6cdb9315508f42238d2908eac62cde895d2000aa278ec7feeec"),
    ("darwin", "arm64"): ("darwin-arm64", "d0a70b99f597a6c8fdda1e74f3d378f534dea04c2ca43517f25717545b33f01a"),
}


def prepare():
    os.umask(0o077)
    arch, checksum = ARCHIVES[sys.platform, platform.machine()]
    if os.geteuid() == 0 or not os.environ.get("RUNNER_TEMP"):
        raise SystemExit("use a non-root CI runner")
    root = Path(tempfile.mkdtemp(prefix="atomhop-peer-", dir=os.environ["RUNNER_TEMP"]))
    name = "sing-box-1.14.11-" + arch
    url = "https://github.com/SagerNet/sing-box/releases/download/v1.14.11/" + name + ".tar.gz"
    archive = root / "peer.tar.gz"
    result = root / "server"
    subprocess.run(["curl", "-q", "--proto", "=https", "--proto-redir", "=https",
                    "--location", "--fail", "--silent", "--show-error", "--connect-timeout", "12",
                    "--max-time", "90", "--retry", "2", "--output", archive, url], check=True)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != checksum:
        raise SystemExit("reference checksum mismatch")
    with tarfile.open(archive, "r:gz") as source:
        member = source.getmember(name + "/sing-box")
        if not member.isfile() or member.size > 130*1024*1024:
            raise SystemExit("invalid reference archive")
        with result.open("xb") as target:
            shutil.copyfileobj(source.extractfile(member), target)
    result.chmod(0o700)
    print(result)


if __name__ == "__main__":
    prepare()
