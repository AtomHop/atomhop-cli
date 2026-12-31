#!/usr/bin/env bash
# Set CC_x86_64_unknown_linux_musl and AR_x86_64_unknown_linux_musl
# when using a cross compiler. This target never needs a host TUN device.
set -euo pipefail
cd "$(dirname "$0")/.."
target=x86_64-unknown-linux-musl
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
export RUSTFLAGS="--remap-path-prefix=$PWD=/src/atomhop --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$CARGO_TARGET_DIR=/target --remap-path-prefix=$(rustc --print sysroot)=/rust"
export SOURCE_DATE_EPOCH=1798675200
cargo build --locked --target "$target" --release
temp=$(mktemp -d)
trap 'python3 -c "import shutil,sys;shutil.rmtree(sys.argv[1])" "$temp"' EXIT
python3 scripts/notices.py "$temp"
python3 scripts/package.py "$temp" "$CARGO_TARGET_DIR/$target/release/atomhop" "${1:-dist}"
