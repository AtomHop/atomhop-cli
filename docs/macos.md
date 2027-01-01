# AtomHop on Apple Silicon

The standalone CLI requires macOS 13 or later. Explicit HTTP CONNECT and SOCKS5 clients need no extra software. The [desktop app](https://github.com/AtomHop/AtomHop) links the shared Rust library and keeps a separate profile.

The Homebrew command `atomhop` opens the Mac app. If you use both, keep the CLI in its extracted directory and run `./atomhop` there or use its absolute path.

## Routing selected applications

Use a machine without another active network manager. [Download and verify the CLI](quickstart.md#download-and-verify) first. From the extracted directory, run the following commands.

```sh
brew install --cask proxybridge
./atomhop import --app org.example.agent --trial-seconds 30 < ./nodes.yaml
./atomhop run
```

Replace the example ID with the exact bundle identifier or executable name. The [official macOS CLI](https://proxybridge.interceptsuite.com/docs/macos-cli/) must be installed in `/Applications/ProxyBridge.app`. Preflight verifies the official signature. It accepts an existing 4.1.3 installation or a 4.x release from 4.3 onward. Close the provider GUI before using AtomHop. Apple may ask you to approve ProxyBridge's system extension and network configuration. AtomHop cannot grant that approval. A previous installation outside Homebrew can conflict with a cask install. Never use a forced replacement to fix that conflict.

In another terminal run `atomhop status --json`. For an indefinite session, stop the trial, re-import with the same application and omit `--trial-seconds`. To return to explicit mode stop the session and run `./atomhop import --reuse` without application selectors. Each import replaces the previous local settings. Preserve any desired port, WARP mode and application list explicitly.

For full configurations, add these fields to an existing [node configuration](../examples/basic.yaml).

```yaml
mixed-port: 17897
atomhop:
  warp: { mode: off }
  capture:
    mode: transparent
    trial-seconds: 30
    include:
      - { platform: macos, process: org.example.agent }
```

- `atomhop bridge-profile -c ./config.yaml` renders the provider JSON offline. `check` validates only the file. `doctor` checks runtime prerequisites without starting capture.
- Supply 1–32 exact identifiers. Wildcards, lists inside a selector, duplicate and protected entries are rejected. Legacy `signing-id` and `team-id` are rejected because the [provider matches names, paths and bundle IDs](https://proxybridge.interceptsuite.com/docs/macos-rules/). A name cannot authenticate an app or constrain the logged-in UID. Helper processes need their own selectors.
- The temporary [profile](https://proxybridge.interceptsuite.com/docs/macos-profiles/) is passed on stdin with DNS proxy and logging off. Only the SOCKS port and selectors are exported. Local networks, link-local addresses and TCP port 22 are direct. Other processes receive no proxy rule. For public TCP port 443 on provider listeners, AtomHop can recover a visible TLS server name when the local resolver supplied only an IP. It passes the original TLS bytes through unchanged. The CLI preserves explicit IP bypasses, fixed routes and rejections. The OS resolver may send DNS independently.
- The service waits for a verified route before launching the external provider. A successfully reported rule count sets `capture.attached`. The external SOCKS connection carries no authenticated process identity. `capture.verified` therefore stays false. It is still necessary to verify a new connection from the selected application. An unrelated SOCKS request cannot validate this.
- `atomhop stop`, Ctrl+C, owner pipe closure, trial expiry or a lost heartbeat requests normal provider shutdown. Only the owned child receives SIGTERM. A missing cleanup receipt returns an error. Avoid force-quitting the provider. If the provider crashes, the Mac loses power or both supervised processes are killed, inspect ProxyBridge and the system's VPN and filter settings before resuming. The app does not edit the saved ProxyBridge profiles. A CLI session can switch off ProxyBridge's own DNS entry.
- Preflight rejects active system proxies and several common network managers. It cannot identify every conflicting service. Never run a live trial on the only network path you need to manage the computer. Use explicit mode, a unique port, WARP off and a separate state directory in that situation.

## Build and signature

`bash scripts/build-macos.sh` makes an ad-hoc signed, standalone CLI for local testing. The official ProxyBridge client and its extension keep the provider's signatures. They are not redistributed. The AtomHop build is not Developer ID signed or notarized. The [Homebrew tap](https://github.com/AtomHop/homebrew-tap) distributes AtomHop for Mac.

## Test guard

Use `tests/macos/guard.py` from the source checkout with a normal, non-root account. The guard creates a short-lived private home, strips proxy variables and isolates the test process group. The worker waits for a separate timer to confirm readiness before it can start the CLI. The timer terminates the test group if the supervisor disappears. The watchdog self-test exercises both a timeout and a closed supervisor pipe, then checks that the disposable listening ports are available again. During and after the test the guard compares the system proxy and default route. Add one `--watch-pid PID` per existing client to compare its start time and listening sockets. The guard never signals those PIDs.

```sh
python3 tests/macos/guard.py watchdog
python3 tests/macos/guard.py cli --cli "$cli" --test "$test_bin"
for mode in ordinary h2 h3 bridge; do
  python3 tests/macos/guard.py "$mode" --cli "$cli" --test "$test_bin" \
    --reference "$reference" --count 100 --timeout 150
done
```

Set `cli` to the extracted executable and `test_bin` to the test executable built with `cargo test --release --no-run`. The tests use OpenSSL 3 for ephemeral certificates. The independent reference server must be supplied by the tester. The [reference release](https://github.com/SagerNet/sing-box/releases/tag/v1.14.11) used here is sing-box 1.14.11 for darwin-arm64. Its archive SHA-256 is `d0a70b99f597a6c8fdda1e74f3d378f534dea04c2ca43517f25717545b33f01a`. Keep server executables outside the repository and distribution.

The local protocol matrices use ephemeral certificates, distinct per-listener markers and loopback-bound servers. The CLI port is dynamically allocated. Reserved fixture ports are in the ranges 38170–38181, 39200–39209, 39300–39309 and port 39600. A conflict aborts the fixture. The ordinary, HTTP/2 and HTTP/3 runs are separate. HTTP/2 and HTTP/3 use a synthetic identity and a test-only CONNECT-IP peer. No real WARP enrollment is performed. The local matrix cannot establish public WARP compatibility for macOS.

## Measure the mixed listener and routing policy

Run one worker at a time. Add the same watched process IDs as above. Every mode here is restricted to synthetic loopback traffic.

```sh
python3 tests/macos/guard.py perf --cli "$cli" --count 100
python3 tests/macos/guard.py bench5 --cli "$cli" --test "$test_bin" --reference "$reference" --count 100
python3 tests/macos/guard.py routing --cli "$cli" --test "$test_bin" --reference "$reference" --timeout 150
python3 tests/macos/guard.py faultwarp --cli "$cli" --test "$test_bin" --reference "$reference" --timeout 310
```

`perf` measures stock CLI loopback forwarding and verifies every byte. `bench5` measures fresh TLS connections over five independent server configurations. `routing` covers a primary outage, a slow peer, competing manual changes, rejection and recovery. `routing-base` records the first three measurements for an older binary without requiring the new timing or pairing behavior. Always use a matching binary and test harness. `faultwarp` uses the normal 15 s and 60 s clocks, a local HTTP/3 peer and distinct server markers for both ingresses. Only this unprivileged loopback test can use a 330 s guard.

## Independent profile validation

Run `bash scripts/build-profile-check.sh dist/parser` and add `--parser dist/parser/profile-check` to the guarded `cli` command. The script checks the SHA-256 of three Swift source files from [upstream 4.3.0](https://github.com/InterceptSuite/ProxyBridge/tree/v4.3.0_Macos/MacOS/ProxyBridge/ProxyBridge) and compiles just the profile parser and its helpers. The `bridge` scenario exercises an inert CLI double in the Rust test binary. The production binary has no path override. Neither test starts an installed network client.

On a dedicated Mac, validate Apple approval, a selected application's new TCP and UDP connections, a separate process going direct, cancellation during setup, trial expiry and the resulting system settings before making a live-capture claim.

## Native host

Build the Apple Silicon static library with Rust 1.90.0 and `bash scripts/build-core.sh /path/to/new/output`. The output contains a C header, the archive, its version and dependency notices. The command disables the CLI feature. It builds no command-line executable.

The Mac host keeps one session handle and reads snapshots on a worker. Stopping a handle affects only that session. Read through the final cleanup result before releasing the handle. The native host never opens the CLI control socket, reads terminal input or takes over CLI signal handling. For selected apps only, its executable handles `--bridge-supervisor` before starting AppKit. This independent watchdog owns the official provider and can request cleanup if the app exits unexpectedly.
