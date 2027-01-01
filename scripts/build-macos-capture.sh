#!/usr/bin/env bash
# No installation, activation or modification of a running client.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
mode="${1:-}"
case "$mode" in
  --check|--release) ;;
  *) echo "Usage: bash scripts/build-macos-capture.sh --check|--release [destination]" >&2; exit 2 ;;
esac
target=aarch64-apple-darwin
test "$(uname -sm)" = "Darwin arm64"
export MACOSX_DEPLOYMENT_TARGET=15.0 ZERO_AR_DATE=1
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
export RUSTFLAGS="--remap-path-prefix=$PWD=/src/atomhop --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$CARGO_TARGET_DIR=/target --remap-path-prefix=$(rustc --print sysroot)=/rust"
dest="${2:-dist/capture}"
if [ "$mode" = --release ]; then
  dest="${2:-dist/signed}"
  python3 scripts/macos_package.py check-signing
fi
work=$(mktemp -d)
trap 'python3 -c "import shutil,sys;shutil.rmtree(sys.argv[1])" "$work"' EXIT
cargo rustc --locked --target "$target" --bin atomhop --features macos-capture --release -- \
  -C link-arg=-Wl,-reproducible,-S,-x
install -m 0755 "$CARGO_TARGET_DIR/$target/release/atomhop" "$work/atomhop"
xcrun --sdk macosx swiftc -swift-version 5 -parse-as-library -warnings-as-errors -O \
  -whole-module-optimization -module-cache-path "$work/swift" -target arm64-apple-macosx15.0 \
  -module-name AtomHopExtension -import-objc-header platform/macos/Audit.h -lbsm \
  -file-prefix-map "$PWD=/src/atomhop" -Xlinker -reproducible -Xlinker -S -Xlinker -x \
  platform/macos/{Policy,Identity,Relay,Rules,Provider}.swift -o "$work/extension"
python3 scripts/notices.py "$work/resources" --target "$target"
python3 scripts/macos_package.py "$mode" "$work" "$dest"
