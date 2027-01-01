"""Pure metadata checks. No real certificates, profiles or signing identities."""
import copy
import datetime
import hashlib
import runpy
import subprocess
import sys
from pathlib import Path

repo = Path(__file__).resolve().parents[2]
package = runpy.run_path(str(repo / "scripts/macos_package.py"))
host, ext, network, activation, feature = [package[k] for k in ["HOST", "EXT", "NETWORK", "ACTIVATION", "FEATURE"]]
team, fake, now = "ABCDEFGHIJ", b"synthetic identity", datetime.datetime(2026, 1, 1)
fingerprint = hashlib.sha1(fake).hexdigest().upper()
count = 0
for identifier in [host, ext]:
    req = package["requirement"](identifier, team)
    assert f'"{team}.{identifier}"' in req and feature in req
    assert (f'! (entitlement["{activation}"] exists)' in req) == (identifier == ext)
    assert ('com.apple.security.network.client' in req) == (identifier == ext)
    if sys.platform == "darwin":
        subprocess.run(["/usr/bin/csreq", "-r", req], timeout=5, check=True)
    details = package["resources"](identifier)
    assert details["CFBundleIdentifier"] == identifier and details["LSMinimumSystemVersion"] == "15.0"
    ent = {"com.apple.application-identifier": team+"."+identifier, "com.apple.developer.team-identifier": team,
           network: [feature]}
    if identifier == host:
        ent[activation] = True
    profile = {"Entitlements": ent, "TeamIdentifier": [team], "DeveloperCertificates": [fake],
               "ProvisionsAllDevices": True, "ExpirationDate": now + datetime.timedelta(days=1)}
    result = package["validate"](profile, identifier, team, fingerprint, now)
    assert result[network] == [feature] and (activation in result) == (identifier == host)
    invalid = [("TeamIdentifier", []), ("DeveloperCertificates", [b"different"]),
               ("ProvisionsAllDevices", False), ("ExpirationDate", now),
               ("get-task-allow", True), ("com.apple.security.get-task-allow", True),
               ("com.apple.application-identifier", team+".*"), ("com.apple.developer.team-identifier", "X"),
               (network, ["packet-tunnel-provider-systemextension"]), (network, feature)]
    if identifier == host:
        invalid.append((activation, False))
    for field, value in invalid:
        other = copy.deepcopy(profile)
        if field in profile:
            other[field] = value
        else:
            other["Entitlements"][field] = value
        try:
            package["validate"](other, identifier, team, fingerprint, now)
        except SystemExit:
            count += 1
        else:
            raise AssertionError(field)
print("macOS host and extension profiles validated, malformed metadata rejected", count)
