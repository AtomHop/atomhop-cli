"""Check a packaged installer in a disposable home. No service is touched."""
import fcntl
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(work, source, previous):
    assert source.is_dir() and (source / "SHA256SUMS").is_file()
    work.chmod(0o711)
    uid = 19003 if os.geteuid() == 0 else os.geteuid()
    auth = {"user": uid, "group": uid, "extra_groups": []} if os.geteuid() == 0 else {}
    home = work / "home"
    home.mkdir(mode=0o700)
    if auth:
        os.chown(home, uid, uid)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home)}
    archive = work / "extracted"
    shutil.copytree(source, archive)
    for f in [archive, *archive.rglob("*")]:
        f.chmod(0o755 if f.is_dir() or f.name == "atomhop" else 0o644)
    install = home / "test prefix"
    active = install / "atomhop"

    def invoke(files, operation, want=True, path=install):
        proc = subprocess.run(["bash", str(files / "install.sh"), operation, str(path)],
                              cwd=home, env=env, capture_output=True, text=True, timeout=20, **auth)
        if (proc.returncode == 0) != want:
            raise AssertionError((operation, proc.returncode, proc.stdout, proc.stderr))
        return proc.stdout

    def specimen(name, exe):
        path = work / name
        path.mkdir()
        path.chmod(0o755)
        shutil.copyfile(archive / "install.sh", path / "install.sh")
        shutil.copyfile(exe, path / "atomhop")
        (path / "SHA256SUMS").write_text(sha(exe) + "  atomhop\n")
        for f in path.iterdir():
            f.chmod(0o644)
        return path

    current = sha(archive / "atomhop")
    if previous:
        assert sha(previous) != current
        old = specimen("earlier", previous)
        invoke(old, "install")
        assert active.is_symlink() and sha(active) == sha(previous)
    else:
        invoke(archive, "install")
    invoke(archive, "rollback", want=False)
    initial = sha(active)
    lock = os.open(install, os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        invoke(archive, "install", want=False)
    finally:
        os.close(lock)
    broken = specimen("broken", archive / "atomhop")
    (broken / "atomhop").write_bytes(b"interrupted transfer")
    invoke(broken, "install", want=False)
    assert sha(active) == initial
    partial = install / ".stage.uncommitted"
    partial.mkdir()
    invoke(archive, "install")
    invoke(archive, "install")
    assert partial.is_dir() and sha(active) == current
    assert "current=" + current in invoke(archive, "status")
    subprocess.run([active, "version"], env=env, cwd=home, check=True, timeout=5, **auth)
    if previous:
        invoke(archive, "rollback")
        assert sha(active) == initial
        invoke(archive, "rollback")
        assert sha(active) == current
        print("previous binary rollback and roll-forward passed")
    data = install / "user.yaml"
    data.write_text("preserve")
    saved = home / "retained-state"
    saved.write_text("private")
    strange = install / "builds" / "user-file"
    strange.write_text("keep")
    invoke(archive, "uninstall", want=False)
    assert active.exists() and strange.read_text() == "keep"
    strange.unlink()
    invoke(archive, "uninstall")
    assert not active.is_symlink() and not (install / "previous").is_symlink()
    assert not (install / "builds").exists() and partial.is_dir()
    assert data.read_text() == "preserve" and saved.read_text() == "private"
    invoke(archive, "install", want=False)
    invoke(archive, "uninstall", want=False, path=home)
    assert data.read_text() == "preserve"
    print("private install, lock, incomplete upgrade, checksums and selective uninstall passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="atomhop-install-") as tmp:
        verify(Path(tmp), Path(sys.argv[1]).resolve(),
               Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else None)
