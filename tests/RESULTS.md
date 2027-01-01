# AtomHop CLI v0.1.0-alpha.1 test results

Read the [alpha.3 routing and performance report](../docs/performance.zh-CN.md) for the current preview.

See [macOS alpha.2 results](macos/RESULTS.md) for the newer bridge, rollback and package checks. The results on this page cover alpha.1 only.

This is a development preview. The measurements below refer to local builds. GitHub Actions produces separate test artifacts. A successful build does not authorize a release.

## Scope

| Build | Tested surface | SHA-256 |
|---|---|---|
| Linux x86-64 | Static musl executable, explicit proxy and cgroup v2 socket hooks | `eb7c0b24146cca4863a89e854c4bb6416cdcca9a045848fbfcf021f68a59a048` |
| Linux test harness | Independent server and local MASQUE interoperability | `504d2b5bc6b1cae4dd91bae2b01594119ea8760c89bcd4c3f883c99a0c13de0e` |
| macOS arm64 | Ad-hoc signed explicit proxy | `b94083266877a8c4f5c3066ab176c23d1a2635fe8a1636e748eb5458bc3e4c2d` |

Both archives were rebuilt in a new target directory from an exported source snapshot using Rust 1.90.0. The rebuilt binaries and archives matched byte for byte on the same host and SDK. The Linux archive contained 447 verified entries and the macOS archive contained 441. The reference server and both test harnesses were excluded from the archives.

## Linux

The 24 ordinary Rust tests and both external-fixture test entry points passed. A further 110 offline CLI cases checked the configuration and state boundaries. Each test used disposable files. The CLI rejected malformed and combined UID selectors, an explicit mode with a capture scope, a root alias, invalid rule ports and credentials, and non-regular private state. The parser accepted 4,096 nodes and a 4 MiB document and refused the next node or byte.

### Protocol coverage

| Protocol | Successful local combinations | Public coverage |
|---|---|---|
| AnyTLS | TLS, parallel streams, pool reuse and replacement, UDP-over-TCP | Not tested |
| Trojan | TLS over TCP, WebSocket, UDP | Not tested |
| VMess | AEAD, alterId 0, TCP, WebSocket and UDP | Not tested |
| VLESS | TLS over TCP, WebSocket, REALITY with and without Vision, UDP and XUDP | See public trials below |
| Hysteria 2 | HTTP/3, QUIC stream, UDP, fragmentation, Salamander and port hopping | See public trials below |

The reference peer was a separately supplied sing-box 1.14.11 server. Each of 10 combinations was tested through ordinary and local MASQUE ingress with HTTP CONNECT, SOCKS5 and transparent socket capture. Each cell used 100 independent HTTPS connections. This was repeated once per MASQUE transport, HTTP/2 capsules and HTTP/3 datagrams. All **12,000** responses had the expected marker. The request count includes the ordinary runs repeated with each transport.

The distribution binary separately reached all 10 independent servers, obtained the expected DNS replies and rejected the untrusted HTTPS destinations. Positive local HTTPS checks used the dedicated harness with a private test trust anchor. No root certificate was installed. The MASQUE fixture uses a synthetic identity. Actual Cloudflare traffic is reported separately.

### Isolation, lifecycle and adverse conditions

- The 16 KiB HTTP header boundary, early client disconnects, a proxy loop, invalid SOCKS5 requests, UDP source binding, fragment rejection, association teardown, malformed IPC and control version mismatches passed. The CLI and shared application checks ran again after these tests were added.
- Capture recorded 1,000 selected operations including 800 UDP operations. The 1,000 control operations recorded zero capture hits. TCP, connected UDP, unconnected UDP, IPv4, IPv6 and original destination recovery were included. All eight resolver checks followed the UID that actually opened the upstream socket.
- Twenty invalid authentication or identity changes preserved the last verified route. All 20 reference listener restarts recovered, with a median of 0.535 s and maximum of 7.14 s.
- AnyTLS released idle sessions on both paths. An active QUIC session remained usable at 615 s. After 127.09 s idle its socket was released and a fresh session succeeded.
- A 1.5 MiB stream survived loss of two large datagrams. WebSocket, Git over HTTPS, pipelined CONNECT, TCP half-close, clock skew, stale results, invalid reload, interruption, crash cleanup, rollback and selective uninstall were exercised.
- The selector rejected a 2,000 ms probe and accepted a 1,999 ms probe. Differences of 29 ms never qualified. A 30 ms gain required three independent, same-target rounds. Simulated jitter for 30 minutes caused no speed switch.

### Controlled outages

The isolation suite started with two independent paths to A and another node B. The return test intentionally made the relayed path slower. The timings below apply to this loopback experiment.

| Event | Observed seconds |
|---|---:|
| Block ordinary A and verify A through MASQUE | 46.00 |
| Restore ordinary A, observe three comparisons and a fresh confirmation | 135.84 |
| Disable both paths to A and confirm B | 45.96 |
| Separate two-target outage after business traffic stopped, select B | 49.31 |
| No route left, reject group traffic while keeping configured direct rules | 45.30 |
| Restore A and verify a new connection | 15.00 |

## Two-hour observations

Each run used one fresh application request per minute. The public run alternated SOCKS5h, transparent IPv4, transparent IPv6 and HTTP CONNECT. Public success required HTTP 200 and a matching egress. The isolated runs verified route markers. Latencies cover successful application checks in milliseconds. The selector has a separate deadline. Fault injections were outside these time windows.

| Preview run | Success | Rate | Under 2 s | Median | P95 | Route generation delta | Peak RSS KiB | Peak FDs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Isolated ordinary | 120/120 | 100.00% | 120 | 66 | 117 | 0 | 9888 | 43 |
| Isolated HTTP/3 MASQUE | 120/120 | 100.00% | 120 | 66 | 76 | 0 | 13396 | 46 |
| Public automatic selection | 120/120 | 100.00% | 119 | 781 | 1095 | 0 | 11740 | 50 |

The two isolated runs used bounded jitter. The public runner observed route state at approximately four-second intervals in addition to the per-request checks. Public traffic used ordinary ingress for 120 successful requests and WARP for 0. All 120 public checks used Hysteria 2. Each of the four application entry points passed 30/30. All 60 transparent samples reported verified two-way traffic. No loss of route verification was observed in periodic sampling. The slowest successful request took 2,245 ms. The WARP data channel was retrying at minute two and ready by minute three. No selected route changed during the run.

A previous development build recorded 119 successful requests out of 120 during a separate public two-hour run. Both candidates were unavailable during the failed request. The next minute succeeded. That build exposed a scheduling delay during slow confirmations. Candidate probes now keep independent clocks, with at most six tasks, while commits remain serialized.

## Public tests

The test account enrolled one independent Linux WARP device using an earlier native build and reused it for these tests. Its receipt remained owner-only. The CLI created no host TUN. The two existing reference endpoints provided VLESS REALITY with Vision and Hysteria 2. The other three protocols were exercised on isolated independent servers only.

The first forced HTTP/3 attempt stopped receiving return traffic after the initial CONNECT-IP exchange. When both targets failed the service rejected the affected traffic. A later automatic attempt successfully changed ingress on the same Hysteria 2 IPv4 endpoint.

| Check | Result on the local Linux archive |
|---|---|
| Isolated interruption of the ordinary path | 54 ordinary datagrams withheld, no firewall change |
| Change from ordinary to WARP | 52 s, candidate 1,575 ms, fresh confirmation 1,570 ms |
| First comparison after recovery | Ordinary 1,821 ms, WARP 1,563 ms, no return |
| Three qualifying comparisons | Ordinary 904 / 1,057 / 1,080 ms, WARP 1,576 / 1,560 / 1,573 ms |
| Return to ordinary | 190 s after restoration, fresh confirmation 1,179 ms |
| Application traffic | 12/12 new requests matched the expected egress and returned HTTP 200 in under two seconds |

Each phase included HTTP CONNECT, SOCKS5h, transparent IPv4 and transparent IPv6. Only the ordinary path to this one test node was interrupted. No latency was added to the public return test. Timings are measurements from one successful cycle.

Both IPv4 nodes passed on ordinary ingress. Hysteria 2 passed over WARP with IPv4 and IPv6 node addresses. VLESS REALITY with Vision passed over WARP with an IPv6 node address. Each accepted combination was confirmed with four fresh HTTP 200 responses matching the expected egress. The IPv4 VLESS path through WARP succeeded with the extended diagnostic limit but missed the strict selector deadline. The host lacked native public IPv6 connectivity.

Cold setup varied. Separate verification attempts saw a timeout on HTTP/3 and a mutual TLS error on HTTP/2. A later success does not turn these attempts into passes. The longer 5,200 ms timeout was used only for diagnostics. The selector kept its strict per-target deadline of less than 2,000 ms.

After the public observation, two additional starts with only the IPv4 VLESS endpoint each returned 4/4 matching responses over ordinary ingress. The WARP channel remained in retry in both runs, including the longer 221 s observation. The intervening standalone checks timed out at TCP setup for HTTP/2 and tunnel setup for HTTP/3. The receipt was unchanged. These attempts are separate from the earlier 2,979 ms diagnostic through WARP. A warm tunnel can work even when new tunnel setup is unreliable.

## macOS Apple Silicon

The packaged executable and the dedicated Rust fixture ran as a normal user in a private temporary home. The test supervisor compared the existing system proxy, default route, process start times and listening ports during and after each phase. It opened no system extension and changed no proxy or route. A separate timer was armed before the worker started. Both the timeout and supervisor-loss tests released the disposable sockets, including a grandchild that ignored the normal termination signal.

| Guarded phase | Elapsed seconds | Network baseline |
|---|---:|---|
| watchdog | 4.57 | Unchanged |
| cli | 3.27 | Unchanged |
| ordinary | 6.31 | Unchanged |
| h2 | 6.24 | Unchanged |
| h3 | 6.51 | Unchanged |

- The package passed 95 offline CLI cases. The fixture passed 24 normal Rust tests. A transparent configuration was rejected before startup. No WARP device was registered on this machine.
- Ten server combinations ran with ordinary ingress and with two synthetic CONNECT-IP transports. Each combination used 100 new HTTP CONNECT and 100 new SOCKS5h connections per ingress. All 6,000 HTTPS responses matched the expected server marker.
- Additional checks covered an IPv6 application destination, SOCKS5 UDP, credential changes and rollback for every combination. A 1.5 MiB stream and a WebSocket exchange also passed in each mode. These extra checks are excluded from the count above.
- The stock executable reached each of the ten reference listeners, received the expected UDP DNS response and rejected the untrusted target certificate. Successful fixture HTTPS checks used a separate test trust anchor. All local MASQUE traffic used synthetic identities. Public WARP and transparent application capture were outside this Mac test.

Two earlier HTTP/2 runs stopped at the SOCKS5 CONNECT response during REALITY and Vision batches. The Python TLS listener's default queue had five slots while the client can start six connections alongside a health probe. We raised the fixture backlog to 128, left the executable, deadlines and concurrency unchanged and repeated all three modes three times. Each subsequent matrix passed 6,000/6,000 requests. The table shows the last complete run. The initial failures remain recorded separately. The reruns are consistent with queue pressure but do not establish a unique cause.

## Release gates

The local Linux instance created a single new WARP identity in an earlier development build. Later verification reused the same owner-only receipt. A fresh enrollment on every final release artifact is still outstanding. The Apple Silicon preview has no transparent Network Extension, Developer ID signature or notarization. Windows was outside the test run. Cross-platform signed packages, driver and extension installation, clean-device enrollment and real WARP acceptance on the desktop platforms remain open. No release tag or production rollout accompanies this record.

[Linux test guide](../docs/testing.md) · [Mac test guard](../docs/macos.md) · [Compatibility](../docs/compatibility.md)
