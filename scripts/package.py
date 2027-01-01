#!/usr/bin/env python3
"""Package only explicit distribution files. Skip all checkout and test state."""
import gzip
import hashlib
import os
import re
import shutil
import sys
import tarfile
from pathlib import Path


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make(tree, executable, destination, platform="linux-x86_64"):
    if platform not in {"linux-x86_64", "macos-arm64"}:
        raise SystemExit("Unsupported platform")
    mac = platform == "macos-arm64"
    version = re.search(r'^version\s*=\s*"([^"]+)"', Path("Cargo.toml").read_text(), re.M)[1]
    name = f"atomhop-v{version}-{platform}"
    assert (tree / "THIRD-PARTY.md").is_file()
    assert {p.name for p in tree.iterdir()} == {"THIRD-PARTY.md", "licenses"}
    content = executable.read_bytes()
    if mac:
        if content[:8] != b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01":
            raise SystemExit("Expected the arm64 macOS executable")
    elif not content.startswith(b"\x7fELF\x02\x01") or content[18:20] != b"\x3e\x00":
        raise SystemExit("Expected the x86-64 Linux executable")
    local_paths = [str(p.resolve()).encode() for p in (Path.cwd(), Path.home(), executable.parent)]
    if any(token in content for token in local_paths if len(token) > 4):
        raise SystemExit("Unmapped local path in executable")
    shutil.copyfile(executable, tree / "atomhop")
    if not mac:
        shutil.copyfile("packaging/install.sh", tree / "install.sh")
    for file in ["LICENSE", "README.md", "Cargo.lock", "examples/basic.yaml",
                 "examples/linux.yaml", "examples/five-nodes.yaml", "docs/linux.md", "docs/compatibility.md",
                 "docs/testing.md", "docs/validation.md", "docs/macos.md", "docs/windows.md", "docs/quickstart.zh-CN.md",
                 "docs/performance.zh-CN.md", "tests/macos/RESULTS.md",
                 "tests/benchmarks/mixed.csv", "tests/benchmarks/protocols.csv",
                 "tests/benchmarks/summary.py"]:
        (tree / file).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(file, tree / file)
    (tree / "SHA256SUMS").write_text("".join(
        f"{digest(p)}  {p.relative_to(tree).as_posix()}\n"
        for p in sorted(tree.rglob("*")) if p.is_file()), encoding="utf-8")
    destination.mkdir(parents=True, exist_ok=True)
    output = destination / (name + ".tar.gz")
    fixed = int(os.getenv("SOURCE_DATE_EPOCH", "1798675200"))
    with output.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for file in sorted(tree.rglob("*")):
                if not file.is_file():
                    continue
                info = tarfile.TarInfo(name + "/" + file.relative_to(tree).as_posix())
                info.size = file.stat().st_size
                info.mode = 0o755 if file in (tree / "atomhop", tree / "install.sh") else 0o644
                info.mtime = fixed
                with file.open("rb") as data:
                    tar.addfile(info, data)
    check = output.with_suffix(".gz.sha256")
    check.write_text(digest(output) + "  " + output.name + "\n", encoding="ascii")
    print("binary", digest(executable))
    print(check.read_text(), end="")


if __name__ == "__main__":
    make(*(Path(s) for s in sys.argv[1:4]), *sys.argv[4:])
