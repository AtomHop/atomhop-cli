#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
out="$1"
mkdir -p "$out"
flags=(-swift-version 5 -target arm64-apple-macosx15.0 -parse-as-library -warnings-as-errors -O
       -module-cache-path "$out/swift-cache")
xcrun --sdk macosx swiftc "${flags[@]}" platform/macos/{Policy,Relay,Guard}.swift \
  tests/macos/FlowFixture.swift -o "$out/FlowFixture"
xcrun --sdk macosx swiftc "${flags[@]}" platform/macos/{Policy,Rules}.swift \
  tests/macos/RulesFixture.swift -o "$out/RulesFixture"
