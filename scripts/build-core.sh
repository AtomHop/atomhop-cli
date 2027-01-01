#!/usr/bin/env bash
# Build the private macOS link input. No CLI or helper is built or installed.
set -euo pipefail
cd "$(dirname "$0")/.."
test "$(uname -s)-$(uname -m)" = Darwin-arm64
target=aarch64-apple-darwin
out=${1:?Supply a new output directory}
test ! -e "$out"
mkdir -p "$out"
out=$(cd "$out" && pwd)
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
export MACOSX_DEPLOYMENT_TARGET=14.0 ZERO_AR_DATE=1 SOURCE_DATE_EPOCH=1798675200
export CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP=none
export CARGO_ENCODED_RUSTFLAGS
CARGO_ENCODED_RUSTFLAGS=$(printf '%s\037%s\037%s\037%s' \
  "--remap-path-prefix=$PWD=/src/atomhop" "--remap-path-prefix=$CARGO_HOME=/cargo" \
  "--remap-path-prefix=$CARGO_TARGET_DIR=/target" "--remap-path-prefix=$(rustc --print sysroot)=/rust")
cargo rustc --locked --release --lib --target "$target" --crate-type staticlib --no-default-features
python3 scripts/notices.py "$out" --core --target "$target"
install -m 644 "$CARGO_TARGET_DIR/$target/release/libatomhop_core.a" include/AtomHop.h LICENSE "$out/"
sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml > "$out/VERSION"
(cd "$out" && shasum -a 256 libatomhop_core.a AtomHop.h VERSION > SHA256SUMS)
