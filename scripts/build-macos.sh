#!/usr/bin/env bash
# A local, ad-hoc signed preview. No installer, service or network extension.
set -euo pipefail
cd "$(dirname "$0")/.."
target=aarch64-apple-darwin
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
export RUSTFLAGS="--remap-path-prefix=$PWD=/src/atomhop --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$CARGO_TARGET_DIR=/target --remap-path-prefix=$(rustc --print sysroot)=/rust"
export MACOSX_DEPLOYMENT_TARGET=13.0 SOURCE_DATE_EPOCH=1798675200
# Strip local and debug symbols before Apple ld computes LC_UUID. Cargo's
# post-link strip alone can leave a path-dependent UUID and code signature.
export ZERO_AR_DATE=1 CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP=none
cargo rustc --locked --bin atomhop --target "$target" --release -- \
  -C link-arg=-Wl,-reproducible,-S,-x
temp=$(mktemp -d)
trap 'python3 -c "import shutil,sys;shutil.rmtree(sys.argv[1])" "$temp"' EXIT
install -m 0700 "$CARGO_TARGET_DIR/$target/release/atomhop" "$temp/atomhop"
codesign --force --sign - --identifier io.atomhop.cli --timestamp=none "$temp/atomhop"
codesign --verify --strict "$temp/atomhop"
python3 scripts/notices.py "$temp/files" --target "$target"
python3 scripts/package.py "$temp/files" "$temp/atomhop" "${1:-dist}" macos-arm64
