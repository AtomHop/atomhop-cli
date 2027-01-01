#!/usr/bin/env bash
# Optional independent parser. No provider app, entitlement or capture is run.
set -euo pipefail
cd "$(dirname "$0")/.."
output=$1
mkdir -p "$output"
cleanup=$(mktemp -d)
trap 'python3 -c "import shutil,sys;shutil.rmtree(sys.argv[1])" "$cleanup"' EXIT
base=https://raw.githubusercontent.com/InterceptSuite/ProxyBridge/v4.3.0_Macos/MacOS/ProxyBridge/ProxyBridge
for name in CLIProfile DefaultProxy ProxyChain; do
  curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 30 --retry 2 \
    "$base/$name.swift" -o "$cleanup/$name.swift"
done
(
  cd "$cleanup"
  shasum -a 256 -c - <<'HASHES'
14936aff2c552ef138e60d831022e89bc9d2ceaf384130fe367ed4854cdcae57  CLIProfile.swift
32cbddb7fb96147529e49254c58103e2caadf68764ccf7169fd6f41379b7ef63  DefaultProxy.swift
34e959e2662736377172b97c74eccf6ea651eaa42ea1f227f94a9fcc215ea528  ProxyChain.swift
HASHES
)
xcrun swiftc -parse-as-library -swift-version 5 -module-cache-path "$cleanup/modules" \
  -o "$output/profile-check" "$cleanup"/*.swift tests/macos/profile_check.swift
