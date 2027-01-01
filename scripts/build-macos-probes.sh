#!/usr/bin/env bash
# Dedicated trial clients. Neither is installed or distributed with AtomHop.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
test "$(uname -sm)" = "Darwin arm64"
case "$1" in
  --check) signed=0 ;;
  --signed) signed=1; python3 scripts/macos_package.py check-signing ;;
  *) exit 2 ;;
esac
out="$2"
mkdir -p "$out"
rustc --edition 2024 -Dwarnings -O -Cstrip=symbols --remap-path-prefix "$PWD=/src/atomhop" \
  tests/macos/probe.rs -o "$out/probe"
cp "$out/probe" "$out/control"
for name in probe control; do
  if [ "$signed" -eq 1 ]; then
    codesign --force --options runtime --timestamp -s "$ATOMHOP_APPLICATION_SHA1" \
      --identifier "io.atomhop.capture.$name" "$out/$name"
  else
    codesign --force --timestamp=none --sign - --identifier "io.atomhop.capture.$name" "$out/$name"
  fi
  codesign --verify --strict "$out/$name"
done
