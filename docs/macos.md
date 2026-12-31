# macOS Apple Silicon preview

This build is a foreground CLI for HTTP CONNECT, SOCKS5 CONNECT and SOCKS5 UDP. It exposes a loopback port. It includes no Network Extension, package installer, privileged helper, TUN device or system proxy switch. A request for transparent capture fails with code 3. Changing the proxy of an application can change that application's connectivity.

## Run alongside an existing client

1. Keep the existing network client running. Leave system proxies, the default route and existing extensions unchanged.
2. Start with a separate private state directory and a dedicated loopback port. The example below uses 28761. Check for an existing listener with `doctor` and select a different port if needed. Never share a device receipt or a configuration directory between clients.
3. Copy the [one-node example](../examples/basic.yaml) into your private directory. Enter your own node details. Set `mixed-port: 28761`, `atomhop.capture.mode: explicit` and `atomhop.warp.mode: off` for the initial check. Leave WARP off until explicitly authorized for this machine.

```sh
mkdir -p -m 700 "$HOME/.atomhop-preview"
install -m 600 examples/basic.yaml "$HOME/.atomhop-preview/config.yaml"
# Edit the copy as described above.
export ATOMHOP_STATE_DIR="$HOME/.atomhop-preview/state"
./atomhop check -c "$HOME/.atomhop-preview/config.yaml"
./atomhop doctor -c "$HOME/.atomhop-preview/config.yaml"
./atomhop -c "$HOME/.atomhop-preview/config.yaml"
```

In a second terminal, test a single request with a deadline. Use the same private state directory and the port you selected.

```sh
export ATOMHOP_STATE_DIR="$HOME/.atomhop-preview/state"
./atomhop status --json
curl --max-time 8 --proxy socks5h://127.0.0.1:28761 https://example.com/
./atomhop stop
```

An existing client can still apply its own routing rules to outbound traffic. Use a local fixture to test without external connections. Do not change the browser or operating system proxy during a test. The listener has no authentication for local proxy traffic. The control socket requires the owning UID.

## Build and signature

Build with Rust 1.90.0, the `aarch64-apple-darwin` target, Apple command line tools and Python 3. Run `bash scripts/build-macos.sh` on Apple Silicon. Verify the archive against its expected SHA-256, then run `shasum -a 256 -c SHA256SUMS` and `codesign --verify --strict atomhop` inside the extracted directory.

The executable is ad-hoc signed for local testing. It has no Developer ID signature or notarization. Do not disable Gatekeeper or remove quarantine protections. Use a local build if your machine does not accept the downloaded preview.

## Test guard

Use `tests/macos/guard.py` from the source checkout with a normal, non-root account. The guard creates a short-lived private home, strips proxy variables and isolates the test process group. The worker waits for a separate timer to confirm readiness before it can start the CLI. The timer terminates the test group if the supervisor disappears. The watchdog self-test exercises both a timeout and a closed supervisor pipe, then checks that the disposable listening ports are available again. During and after the test the guard compares the system proxy and default route. Add one `--watch-pid PID` per existing client to compare its start time and listening sockets. The guard never signals those PIDs.

```sh
python3 tests/macos/guard.py watchdog
python3 tests/macos/guard.py cli --cli "$cli" --test "$test_bin"
for mode in ordinary h2 h3; do
  python3 tests/macos/guard.py "$mode" --cli "$cli" --test "$test_bin" \
    --reference "$reference" --count 100 --timeout 150
done
```

Set `cli` to the extracted executable and `test_bin` to the test executable built with `cargo test --release --no-run`. The tests use OpenSSL 3 for ephemeral certificates. The independent reference server must be supplied by the tester. The [reference release](https://github.com/SagerNet/sing-box/releases/tag/v1.14.11) used here is sing-box 1.14.11 for darwin-arm64. Its archive SHA-256 is `d0a70b99f597a6c8fdda1e74f3d378f534dea04c2ca43517f25717545b33f01a`. Keep server executables outside the repository and distribution.

The local protocol matrices use ephemeral certificates, distinct per-listener markers and loopback-bound servers. The CLI port is dynamically allocated. Reserved fixture ports are in the ranges 38170–38181, 39200–39209, 39300–39309 and port 39600. A conflict aborts the fixture. The ordinary, HTTP/2 and HTTP/3 runs are separate. HTTP/2 and HTTP/3 use a synthetic identity and a test-only CONNECT-IP peer. No real WARP enrollment is performed. The local matrix cannot establish public WARP compatibility for macOS.
