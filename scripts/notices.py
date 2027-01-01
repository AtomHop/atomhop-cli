#!/usr/bin/env python3
"""Collect the target dependency list and supplied notices without local paths."""
import argparse
import json
import re
import shutil
import subprocess
from pathlib import Path

LINUX = "x86_64-unknown-linux-musl"
MAC = "aarch64-apple-darwin"


def collect(destination, target, core):
    system = "Linux" if target == LINUX else "macOS"
    args = ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target]
    if core:
        args.append("--no-default-features")
    metadata = json.loads(subprocess.check_output(args))
    packages = sorted(metadata["packages"], key=lambda p: (p["name"], p["version"], p["source"] or ""))
    if core:
        assert all(p["name"] != "clap" for p in packages)
    destination.mkdir(mode=0o755, parents=True, exist_ok=True)
    lines = [f"# {system} dependency notices", "",
             "This inventory includes the shared engine and build dependencies. Cargo.lock pins sources and checksums.",
             "Crates offering multiple licenses retain their original license expressions. Bundled license",
             "texts are grouped by package in licenses/. The test-only external server is excluded.", "",
             "| Package | Version | Source | License |", "|---|---|---|---|"]
    common = {}
    missing = []
    for package in packages:
        root = Path(package["manifest_path"]).resolve().parent
        name, version = package["name"], package["version"]
        source = package["source"] or ""
        origin = ("git " + source.split("#")[-1] if source.startswith("git+")
                  else "crates.io" if source.startswith("registry+") else "workspace")
        ident = name + "-" + version + ("-git" if origin.startswith("git") else "")
        license_id = package["license"] or "see bundled text"
        lines.append(f"| {name} | {version} | {origin} | {license_id} |")
        output = destination / "licenses" / ident
        if not source:
            continue
        supplied = [f for f in root.iterdir()
                    if f.is_file() and not f.is_symlink()
                    and re.match(r"^(licen[cs]es?|notice|copying|copyright)([-._]|$)", f.name, re.I)]
        if package.get("license_file"):
            file = Path(package["license_file"]).resolve()
            if file.parent == root and file.is_file() and file not in supplied:
                supplied.append(file)
        for f in sorted(supplied):
            output.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(f, output / f.name)
            if f.name == "LICENSE-APACHE" and "Apache-2.0" in license_id:
                common.setdefault("Apache-2.0", f)
        if not supplied:
            missing.append((ident, license_id))
    for ident, license_id in missing:
        if "Apache-2.0" not in license_id or "Apache-2.0" not in common:
            raise SystemExit("Check missing license text for " + ident)
        output = destination / "licenses" / ident
        output.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(common["Apache-2.0"], output / "LICENSE-APACHE")
    if missing:
        lines.extend(["", "The following dual-licensed packages omit license files from their crate archives.",
                      "Their Apache 2.0 license text is supplied separately.", ""])
        lines.extend("- " + ident for ident, _ in missing)
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    library = sysroot / "share/doc/rust/COPYRIGHT-library.html"
    if library.is_file():
        shutil.copyfile(library, destination / "licenses/Rust-library.html")
    if target == LINUX:
        lines.extend(["", "The static build uses Rust's musl target. The musl licensing terms are in",
                      "[licenses/musl-COPYRIGHT](licenses/musl-COPYRIGHT).", ""])
        shutil.copyfile("packaging/musl-COPYRIGHT", destination / "licenses/musl-COPYRIGHT")
    (destination / "THIRD-PARTY.md").write_text("\n".join(lines), encoding="utf-8")
    print(system, "Cargo packages including build dependencies and workspace", len(packages))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--target", choices=[LINUX, MAC], default=LINUX)
    parser.add_argument("--core", action="store_true")
    args = parser.parse_args()
    collect(args.directory, args.target, args.core)
