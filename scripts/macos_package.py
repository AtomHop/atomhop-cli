"""Build and inspect a flat installer. The --check package cannot install."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as XML

HOST = "io.atomhop.capture"
EXT = HOST + ".extension"
APP = "AtomHop Capture.app"
EXT_PATH = Path("Contents/Library/SystemExtensions") / (EXT + ".systemextension")
NETWORK = "com.apple.developer.networking.networkextension"
ACTIVATION = "com.apple.developer.system-extension.install"
FEATURE = "app-proxy-provider-systemextension"
BUNDLE = "0.1.0"
BUILD = "2"


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def invoke(*command, quiet=False):
    result = subprocess.run(command, capture_output=True)
    if result.returncode:
        if not quiet:
            sys.stderr.buffer.write(result.stderr[-1000:])
        raise SystemExit("macOS packaging failed during " + Path(command[0]).name)
    return result.stdout


def resources(identifier):
    host = identifier == HOST
    info = dict(CFBundleIdentifier=identifier, CFBundleName="AtomHop Capture" if host else "AtomHop Extension",
                CFBundleDisplayName="AtomHop Capture", CFBundleDevelopmentRegion="en",
                CFBundleVersion=BUILD, CFBundleShortVersionString=BUNDLE,
                CFBundleExecutable="atomhop" if host else EXT, CFBundleInfoDictionaryVersion="6.0",
                CFBundlePackageType="APPL" if host else "SYSX", LSMinimumSystemVersion="15.0",
                NSSystemExtensionUsageDescription="Route connections from selected applications through AtomHop.",
                NSLocalNetworkUsageDescription="Connect selected applications to the local AtomHop network layer.")
    if host:
        info["LSUIElement"] = True
    else:
        info["NetworkExtension"] = {"NEProviderClasses": {
            "com.apple.networkextension.app-proxy": "AtomHopExtension.TransparentProvider"}}
    return info


def validate(profile, identifier, team, cert, today):
    ent = profile.get("Entitlements", {})
    application = "com.apple.application-identifier"
    require(profile.get("ExpirationDate", datetime.datetime.min) > today,
            "Provisioning profile expired")
    require(profile.get("TeamIdentifier") == [team] and ent.get("com.apple.developer.team-identifier") == team,
            "Provisioning team mismatch")
    require(ent.get(application) == team+"."+identifier, "Expected explicit AtomHop bundle identifier")
    require(profile.get("ProvisionsAllDevices") is True and isinstance(ent.get(NETWORK), list)
            and FEATURE in ent[NETWORK], "Developer ID system extension entitlement missing")
    require(not ent.get("com.apple.security.get-task-allow") and not ent.get("get-task-allow"),
            "Debug profiles are not accepted")
    require(any(hashlib.sha1(der).hexdigest().upper() == cert for der in profile.get("DeveloperCertificates", [])),
            "The Developer ID Application certificate does not match the profile")
    result = {NETWORK: [FEATURE], application: team+"."+identifier, "com.apple.developer.team-identifier": team}
    if identifier == HOST:
        require(ent.get(ACTIVATION) is True, "System extension installation entitlement missing")
        result[ACTIVATION] = True
    else:
        result.update({"com.apple.security.app-sandbox": True, "com.apple.security.network.client": True})
    return result


def signing():
    team = os.getenv("ATOMHOP_TEAM_ID", "")
    require(re.fullmatch("[A-Z0-9]{10}", team), "Set ATOMHOP_TEAM_ID")
    app = os.getenv("ATOMHOP_APPLICATION_SHA1", "").upper()
    installer = os.getenv("ATOMHOP_INSTALLER_SHA1", "").upper()
    require(all(re.fullmatch("[A-F0-9]{40}", label) for label in (app, installer)),
            "Set Developer ID Application and Installer certificate fingerprints")
    identities = invoke("/usr/bin/security", "find-identity", "-v", "-p", "basic", quiet=True).decode()
    for fingerprint, kind in [(app, "Application"), (installer, "Installer")]:
        require(any(fingerprint in row and "Developer ID "+kind+":" in row and "("+team+")" in row
                    for row in identities.splitlines()), "Developer ID "+kind+" identity unavailable")
    profiles = {}
    for name, identifier in [("HOST", HOST), ("EXTENSION", EXT)]:
        key = "ATOMHOP_"+name+"_PROFILE"
        path = Path(os.getenv(key, ""))
        require(path.is_absolute() and path.is_file() and not path.is_symlink(), "Set "+key)
        profile = plistlib.loads(invoke("/usr/bin/security", "cms", "-D", "-i", path, quiet=True))
        profiles[identifier] = path, validate(profile, identifier, team, app, datetime.datetime.utcnow())
    require(os.getenv("ATOMHOP_NOTARY_PROFILE"), "Provide a notarytool keychain profile name")
    return team, app, installer, profiles


def diagnose():
    """Report capability counts. Never print certificate owners, IDs or profile contents."""
    identities = invoke("/usr/bin/security", "find-identity", "-v", "-p", "basic", quiet=True).decode()
    for kind in ("Application", "Installer"):
        count = sum("Developer ID "+kind+":" in row for row in identities.splitlines())
        print("Developer ID", kind, "identities", count)
    roots = [Path.home() / "Library/MobileDevice/Provisioning Profiles",
             Path.home() / "Library/Developer/Xcode/UserData/Provisioning Profiles"]
    found = {HOST: 0, EXT: 0}
    files = {file for path in roots if path.is_dir() for file in path.glob("*.provisionprofile")}
    for key in ("ATOMHOP_HOST_PROFILE", "ATOMHOP_EXTENSION_PROFILE"):
        if os.environ.get(key):
            files.add(Path(os.environ[key]))
    for file in files:
        if not file.is_file() or file.is_symlink():
            continue
        try:
            content = invoke("/usr/bin/security", "cms", "-D", "-i", file, quiet=True)
            profile = plistlib.loads(content)
        except (SystemExit, ValueError, plistlib.InvalidFileException):
            continue
        ent = profile.get("Entitlements", {})
        name = ent.get("com.apple.application-identifier", "").partition(".")[2]
        if name in found and FEATURE in ent.get(NETWORK, []):
            found[name] += 1
    print("AtomHop provisioning profile counts, host", found[HOST], "extension", found[EXT])
    print("notarytool profile name configured", bool(os.getenv("ATOMHOP_NOTARY_PROFILE")))
    print("Run check-signing with the selected identities and profiles before a release build.")


def save(file, data):
    file.write_bytes(plistlib.dumps(data))


def requirement(identifier, team):
    """Check the effective signed entitlements separately for each executable."""
    require(identifier in (HOST, EXT) and re.fullmatch("[A-Z0-9]{10}", team), "Invalid signing scope")
    clauses = [
        f'identifier "{identifier}"', 'anchor apple generic',
        'certificate leaf[field.1.2.840.113635.100.6.1.13] exists',
        f'certificate leaf[subject.OU] = "{team}"',
        f'entitlement["com.apple.application-identifier"] = "{team}.{identifier}"',
        f'entitlement["com.apple.developer.team-identifier"] = "{team}"',
        f'entitlement["{NETWORK}"] = "{FEATURE}"',
        '! (entitlement["com.apple.security.get-task-allow"] exists)',
        '! (entitlement["get-task-allow"] exists)',
    ]
    if identifier == HOST:
        clauses.append(f'entitlement["{ACTIVATION}"] exists')
    else:
        clauses.extend([f'! (entitlement["{ACTIVATION}"] exists)',
                        'entitlement["com.apple.security.app-sandbox"] exists',
                        'entitlement["com.apple.security.network.client"] exists'])
    return "=" + " and ".join(clauses)


def verify_release(bundle, identifier, credentials):
    invoke("/usr/bin/codesign", "--verify", "--strict", "-R",
           requirement(identifier, credentials[0]), bundle, quiet=True)
    profile = bundle / "Contents/embedded.provisionprofile"
    require(profile.is_file() and not profile.is_symlink() and
            profile.read_bytes() == credentials[3][identifier][0].read_bytes(), "Embedded profile mismatch")


def prepare(work, release, credentials):
    app = work / "payload" / APP
    extension = app / EXT_PATH
    for bundle, identifier, source, executable in [(app, HOST, "atomhop", "atomhop"), (extension, EXT, "extension", EXT)]:
        root = bundle / "Contents"
        (root / "MacOS").mkdir(parents=True)
        save(root / "Info.plist", resources(identifier))
        binary = root / "MacOS" / executable
        shutil.copyfile(work / source, binary)
        binary.chmod(0o755)
        require(invoke("/usr/bin/lipo", "-archs", binary).strip() == b"arm64", "Expected arm64")
        body = binary.read_bytes()
        for directory in [Path.cwd(), Path.home(), work, Path(os.environ["CARGO_TARGET_DIR"])]:
            require(str(directory.resolve()).encode() not in body, "Build path leaked into binary")
        require(not any(token in body for token in [b"ATOMHOP_FLOW_FIXTURE", b"ATOMHOP_LOOPBACK_LAB"]),
                "Fixture code in release payload")
        if release:
            profile, entitlements = credentials[3][identifier]
            shutil.copyfile(profile, root / "embedded.provisionprofile")
            save(work / (identifier+".entitlements"), entitlements)

    files = app / "Contents/Resources"
    shutil.copytree(work / "resources", files)
    for name in ["LICENSE", "docs/macos.md"]:
        shutil.copyfile(name, files / Path(name).name)
    for item in [app, *app.rglob("*")]:
        item.chmod(0o755 if item.is_dir() or item.parent.name == "MacOS" else 0o644)

    for bundle, identifier in [(extension, EXT), (app, HOST)]:
        if release:
            invoke("/usr/bin/codesign", "--force", "--options", "runtime", "--sign", credentials[1],
                   "--timestamp", "--generate-entitlement-der", "--entitlements",
                   work / (identifier+".entitlements"), bundle, quiet=True)
            verify_release(bundle, identifier, credentials)
        else:
            invoke("/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", bundle)
        invoke("/usr/bin/codesign", "--verify", "--deep", "--strict", bundle)
    return app


def package(work, out, release=False):
    require(work.is_dir() and work.stat().st_mode & 0o077 == 0, "Expected a private staging folder")
    require(out != Path("/Applications") and Path("/Applications") not in out.parents,
            "Do not stage test builds in Applications")
    require(not out.exists() or (out.is_dir() and not any(out.iterdir())), "Use an empty output directory")
    os.umask(0o022)  # installer payload and nested signature data must be readable after ownership changes
    credentials = signing() if release else None
    app = prepare(work, release, credentials)
    tools = work / "hooks"
    tools.mkdir()
    for role in ["preinstall", "postinstall"]:
        script = tools / role
        if release:
            shutil.copyfile(Path("packaging/macos") / role, script)
        else:
            script.write_text("#!/bin/sh\necho 'AtomHop structure check only. Installation disabled.' >&2\nexit 1\n")
        script.chmod(0o755)
        invoke("/bin/sh", "-n", Path("packaging/macos") / role)
    component = work / "AtomHopCore.pkg"
    settings = work / "bundles.plist"
    invoke("/usr/bin/pkgbuild", "--analyze", "--root", work / "payload", settings)
    bundles = plistlib.loads(settings.read_bytes())
    require(len(bundles) == 1 and bundles[0]["RootRelativeBundlePath"] == APP, "Unexpected application layout")
    bundles[0]["BundleIsRelocatable"] = False
    save(settings, bundles)
    invoke("/usr/bin/pkgbuild", "--root", work / "payload", "--identifier", HOST+".pkg",
           "--version", BUNDLE, "--component-plist", settings, "--scripts", tools,
           "--ownership", "recommended", "--install-location", "/Applications", component)
    product = work / "AtomHop.pkg"
    requirements = work / "requirements.plist"
    save(requirements, {"arch": ["arm64"], "os": ["15.0"]})
    distribution = work / "Distribution"
    invoke("/usr/bin/productbuild", "--synthesize", "--product", requirements, "--package", component, distribution)
    tree = XML.parse(distribution)
    doc = tree.getroot()
    XML.SubElement(doc, "domains", enable_anywhere="false", enable_currentUserHome="false", enable_localSystem="true")
    XML.SubElement(doc, "title").text = "AtomHop" if release else "AtomHop layout check (installation disabled)"
    tree.write(distribution, encoding="utf-8", xml_declaration=True)
    sign = ["--sign", credentials[2], "--timestamp"] if release else []
    invoke("/usr/bin/productbuild", "--distribution", distribution, "--package-path", work, *sign,
           product, quiet=release)
    inspect = work / "inspect"
    invoke("/usr/sbin/pkgutil", "--expand-full", product, inspect)
    extracted, = inspect.glob("*/Payload/AtomHop Capture.app")
    invoke("/usr/bin/codesign", "--verify", "--strict", "--deep", extracted)
    executables = [str(p.relative_to(extracted)) for p in extracted.rglob("*") if p.is_file() and p.stat().st_mode & 0o111]
    require(sorted(executables) == sorted(["Contents/MacOS/atomhop", str(EXT_PATH / "Contents/MacOS" / EXT)]),
            "Unexpected installer executable")
    for path in executables:
        require((extracted / path).read_bytes() == (app / path).read_bytes(), "Installer content mismatch")
    for role in ["preinstall", "postinstall"]:
        file, = inspect.glob("*/Scripts/"+role)
        require(file.read_bytes() == (tools/role).read_bytes(), "Installer script mismatch")
    out.mkdir(exist_ok=True, parents=True)
    if not release:
        # The staged unsigned installer is discarded with the private build
        # directory. Keep the sealed bundle intact when testing its main program.
        require(not (out / APP).exists(), "Use a clean layout check directory")
        shutil.copytree(extracted, out / APP)
        invoke("/usr/bin/codesign", "--verify", "--strict", "--deep", out / APP)
        report = dict(installed=False, activation=False, installer="structure-only", target="macos-arm64",
                      binaries=sorted(executables), container=HOST, extension=EXT, minimum_system="15.0")
        (out / "capture-layout.json").write_text(json.dumps(report, indent=2) + "\n")
        print("Verified blocked installer, CLI/host, extension, manifests, signatures and scripts")
        return
    invoke("/usr/sbin/pkgutil", "--check-signature", product, quiet=True)
    verify_release(extracted / EXT_PATH, EXT, credentials)
    verify_release(extracted, HOST, credentials)
    reply = json.loads(invoke("/usr/bin/xcrun", "notarytool", "submit", product, "--keychain-profile",
                              os.environ["ATOMHOP_NOTARY_PROFILE"], "--wait", "--output-format", "json", quiet=True))
    require(reply["status"] == "Accepted", "Package notarization was not accepted")
    invoke("/usr/bin/xcrun", "stapler", "staple", product)
    invoke("/usr/bin/xcrun", "stapler", "validate", product)
    invoke("/usr/sbin/spctl", "--assess", "--type", "install", product, quiet=True)
    dest = out / "AtomHop.pkg"
    require(not dest.exists(), "Choose an empty package output directory")
    shutil.copyfile(product, dest)
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()
    (out / "AtomHop.pkg.sha256").write_text(digest+"  AtomHop.pkg\n")
    print("Verified Developer ID installer, Gatekeeper and notarization ticket", digest)


if __name__ == "__main__":
    if sys.argv[1:] == ["doctor"]:
        diagnose()
    elif sys.argv[1:] == ["check-signing"]:
        signing()
    else:
        require(len(sys.argv) == 4 and sys.argv[1] in ["--release", "--check"], "Use build-macos-capture.sh")
        package(Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve(), sys.argv[1] == "--release")
