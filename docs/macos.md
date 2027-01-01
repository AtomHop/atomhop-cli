# AtomHop on Apple Silicon

| Build | Requirements | Status |
|---|---|---|
| Standalone `atomhop` | macOS 13+, explicit HTTP CONNECT or SOCKS5 | Local preview, ad-hoc signed |
| `AtomHop.pkg` | macOS 15+, Developer ID, two provisioning profiles and local approval | Build and offline checks available. Installation, activation and OS flow delivery await signed hardware validation |

The package contains two Mach-O executables. `/usr/local/bin/atomhop` links to `/Applications/AtomHop Capture.app/Contents/MacOS/atomhop`. This binary contains the Rust CLI and a Swift host. macOS runs the second executable from the bundled `io.atomhop.capture.extension.systemextension`. During capture, the CLI also runs its own host and independent cleanup roles in separate processes. They share the installed executable. There is no GUI, TUN or third-party proxy runtime.

The design follows the [macOS transparent proxy model used by ProxyBridge](https://proxybridge.interceptsuite.com/docs/macos-how-it-works/). AtomHop implements its own provider and leaves the system resolver and global proxy settings in place.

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

## Signed capture package

Use a clean test Mac. Never interrupt an existing proxy to try this preview. The host checks for known competing clients and refuses to install or start capture while dihomo or ProxyBridge is active. This check does not enumerate every possible VPN. Keep a separate management connection. Installation adds the app and CLI link without activating anything. The installer refuses to overwrite an existing app or command. Only install an independently verified, notarized package.

1. Verify the published SHA-256, `pkgutil --check-signature AtomHop.pkg` and `spctl --assess --type install AtomHop.pkg`. Install through the normal macOS Installer.
2. As the logged-in user, run `atomhop macos install`. Approve the AtomHop system extension when macOS asks. A network configuration approval may also be required during the first start. `atomhop macos inspect` checks for a ready extension and idle manager. A refusal or incomplete approval must leave capture inactive.
3. Copy [basic.yaml](../examples/basic.yaml) into a private file. Set the upstream, a free mixed port, WARP off and the following capture block under `atomhop`. Substitute the application's code signing identifier and team. Read them with `codesign -dv --verbose=4 /path/to/application.app`. A subprocess may have its own signing identifier.

```yaml
atomhop:
  warp: {mode: off}
  selection: {group: PROXY, mode: auto}
  capture:
    mode: transparent
    include:
      - {platform: macos, signing-id: org.example.agent, team-id: ABCDEFGHIJ}
```

Use exact identifiers. Omitting `team-id` accepts any Apple-anchored, team-signed application with this signing identifier. Pin the team whenever possible. The provider checks the audit token's effective UID, signing identifier and live code signature. Unsigned applications, wildcard targets, executable paths and matching by process name are unsupported. The supported selector count is 1–32. AtomHop, Apple, management, protected network clients and loopback, link-local, multicast or SSH destinations are excluded. An unverifiable origin goes back to macOS. Once a flow is accepted, a REJECT rule or upstream failure closes it. DIRECT routes open a direct socket from the Rust core.

4. Run `atomhop check -c "$HOME/atomhop.yaml"`, then `atomhop doctor -c "$HOME/atomhop.yaml"`. Check validates the file offline. Doctor performs read-only checks and tests availability of the loopback port. An ordinary standalone binary returns exit 3 for transparent doctor/start, even when another copy of the host is installed. Signing and approval failures use 4, unhealthy sessions use 5, and a detected conflict uses 6.
5. Start `atomhop -c "$HOME/atomhop.yaml"`. Check `atomhop status --json` in another terminal. An initial authenticated provider heartbeat is required for `capture.attached`. The current route must observe both directions of real captured traffic for `capture.verified`. Test a fresh, unproxied request from the selected application, verify its destination-side marker and compare another application under the same UID. Restart to change capture selectors. Reload cannot expand a live capture.
6. Run `atomhop stop` and then `atomhop macos inspect`. Stop waits for a cleanup receipt. Check for `manager=idle` even after a timeout. If a disconnected AtomHop preference remains, `atomhop macos recover` cleans only a recognized preference owned by this UID. For removal, run `atomhop macos uninstall` while idle, complete the macOS removal prompt and remove only the AtomHop app and its matching symlink. Keep private state and identity files unless you deliberately intend to remove them.

### Traffic and recovery guarantees to test

- Selection uses `NETransparentProxyProvider` and the original IP endpoint. A valid macOS host hint can satisfy ordered domain rules without changing the dial address. With only an IP, domain rules cannot infer the name. App-owned UDP datagrams keep their endpoint and packet boundaries. DNS sent on a system resolver's sockets stays with macOS. There is no global DNS proxy or DNS cache shared across apps.
- The signed host passes a small ephemeral session to the extension through tunnel start options. The saved preference contains the random session UUID, schema and owning UID. No proxy credentials, WARP identity or flow key are written there. A fresh two-way HMAC challenge precedes flow metadata on each private loopback connection. Only the core reads the user's YAML. The public mixed listener cannot set capture status.
- A separate process must acknowledge the cleanup timer before the host can create its manager. Heartbeats are authenticated, monotonic and expire after six seconds. On expiration the extension immediately refuses new captures, closes its own relays and asks macOS to remove its settings. The reaper independently reloads and removes the exact session. Shutdown returns an error when cleanup cannot be confirmed. A disconnected stale manager is recoverable without deleting another client's preferences.
- A trial requires `trial-seconds` from 10 to 120, the dedicated `io.atomhop.capture.probe` signed by the provider's team, local upstream nodes, WARP off, a separate port and no DIRECT rule. Only TCP 443 and UDP 53535 to `192.0.2.76` or `2001:db8::76` can enter a trial. The deadline is measured with continuous time and cannot be extended by heartbeats. Ordinary capture has no fixed duration and requires fresh heartbeats throughout.

## Build the system extension

Use the pinned Rust toolchain, Apple Silicon, the macOS 15 SDK or later and Swift 6 with Swift 5 language mode. The [Apple deployment matrix](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment) and [Network Extension entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension) describe the OS requirements.

```sh
python3 tests/macos/package_checks.py
bash scripts/build-macos-capture.sh --check dist/capture
bash scripts/build-macos-fixtures.sh dist/fixtures
bash scripts/build-macos-probes.sh --check dist/clients
```

Use a fresh destination. Check builds an ad-hoc signed app without restricted entitlements, creates a temporary flat installer with blocking install scripts, unpacks and verifies it, discards the installer and leaves the sealed test app and layout report. Never install this build. GitHub Actions exports only the explicit preview and the layout report.

A release builder must use its own Apple Developer team. Configure the following **outside Git**. Do not share Apple private keys or commit profiles. The scripts use the local keychain.

| Variable | Required value |
|---|---|
| `ATOMHOP_TEAM_ID` | Ten-character Apple Team ID |
| `ATOMHOP_APPLICATION_SHA1`, `ATOMHOP_INSTALLER_SHA1` | Keychain identity fingerprints for Developer ID Application and Developer ID Installer |
| `ATOMHOP_HOST_PROFILE` | Absolute path of the Developer ID profile for `io.atomhop.capture`, allowing system-extension installation and `app-proxy-provider-systemextension` |
| `ATOMHOP_EXTENSION_PROFILE` | Absolute path of the Developer ID profile for `io.atomhop.capture.extension`, allowing `app-proxy-provider-systemextension` |
| `ATOMHOP_NOTARY_PROFILE` | Keychain profile previously prepared for `xcrun notarytool` |

`python3 scripts/macos_package.py check-signing` checks local prerequisites. On an authorized release builder only, `bash scripts/build-macos-capture.sh --release dist/signed` signs the extension, host and installer, submits the package to [Apple's notarization service](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution), staples the accepted ticket and checks Gatekeeper. Use a clean output directory. Keep the application installed in its signed bundle. Copying the embedded program alone separates it from its signed Info.plist.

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

## Measure the mixed listener and routing policy

Run one worker at a time. Add the same watched process IDs as above. Every mode here is restricted to synthetic loopback traffic.

```sh
python3 tests/macos/guard.py perf --cli "$cli" --count 100
python3 tests/macos/guard.py bench5 --cli "$cli" --test "$test_bin" --reference "$reference" --count 100
python3 tests/macos/guard.py routing --cli "$cli" --test "$test_bin" --reference "$reference" --timeout 150
python3 tests/macos/guard.py faultwarp --cli "$cli" --test "$test_bin" --reference "$reference" --timeout 310
```

`perf` measures stock CLI loopback forwarding and verifies every byte. `bench5` measures fresh TLS connections over five independent server configurations. `routing` covers a primary outage, a slow peer, competing manual changes, rejection and recovery. `routing-base` records the first three measurements for an older binary without requiring the new timing or pairing behavior. Always use a matching binary and test harness. `faultwarp` uses the normal 15 s and 60 s clocks, a local HTTP/3 peer and distinct server markers for both ingresses. Only this unprivileged loopback test can use a 330 s guard. The signed trial keeps its separate limit.

## Reproduce the bridge and rollback checks

After the build steps above, point `test_bin` and `reference` to the test executable and local independent server as described above. On a machine with other clients, include their PIDs in the guard arguments. The guard compares watched listeners and process start times, the proxy, DNS, default routes and existing proxy extensions. It never signals those PIDs.

```sh
packed="dist/capture/AtomHop Capture.app/Contents/MacOS/atomhop"
python3 tests/macos/guard.py units --test dist/fixtures/FlowFixture
python3 tests/macos/guard.py cli --cli "$packed" --test "$test_bin"
for mode in rollback flow flow-h2 flow-h3; do
  python3 tests/macos/guard.py "$mode" --cli "$packed" --test "$test_bin" \
    --flow dist/fixtures/FlowFixture --reference "$reference" --count 5 --timeout 155
done
```

These tests deliver a socket pair to the production Swift relay. The Rust test binary obtains its private bootstrap over a same-UID test socket, labels the backend `macos-flow-fixture` and keeps both system status flags false. Neither the test socket nor the test trust anchor exists in distribution code. A separate target constructs the real framework's network rules in memory. It has no manager and never writes preferences.

### Acceptance on a dedicated signed Mac

Use a disposable Mac with the actual notarized package already installed and manually approved. Verify the test addresses are isolated from live workloads. The signed test needs HTTPS health checks to `cp.cloudflare.com` and `www.gstatic.com` through a temporary local Trojan server. It refuses a conflicting network client or a foreign signing team. Build the two test senders separately under the same Developer ID and run the signed trial from the source checkout. Neither sender ships with the product.

```sh
bash scripts/build-macos-probes.sh --signed dist/signed-clients
python3 tests/macos/guard.py signed --trial-clients dist/signed-clients \
  --reference "$reference" --timeout 120
```

The control sender attempts only a TCP connection without application data. The selected sender has no proxy environment. It must reach the verified HTTPS marker and UDP response on both address families. The test requires actual OS capture counters, the automatic 50-second stop, closure of the control socket and a final idle manager. An unavailable IPv6 route makes the dual-stack test incomplete. Also test a user denial, host crash and device restart on the dedicated Mac before distribution. Keep the signed acceptance record separate from the local relay counts.
