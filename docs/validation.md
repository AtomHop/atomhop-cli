# Linux validation record

See the [alpha.3 performance and route validation](performance.zh-CN.md) for the current preview.

See [Apple Silicon validation](../tests/macos/RESULTS.md) for the separate v0.1.0-alpha.2 macOS tests and the remaining signed acceptance steps.

The unsigned v0.1.0-alpha.1 preview targets Linux x86-64. Keep this evidence separate from the cross-platform release decision. This document omits all server addresses, device identifiers, real configurations and host-specific operational logs.

## Artifacts

| Role | SHA-256 |
|---|---|
| Optimized Linux CLI | `eb7c0b24146cca4863a89e854c4bb6416cdcca9a045848fbfcf021f68a59a048` |
| Optimized Rust test harness | `504d2b5bc6b1cae4dd91bae2b01594119ea8760c89bcd4c3f883c99a0c13de0e` |
| Earlier optimized CLI for the public dual-ingress smoke test | `ce90a78ce8c26bfd3372a92542f602203e87f465471a26ce9fd5a2004db62f51` |
| Earlier optimized CLI used for the public fault cycle | `f3b9e6fc0865d027a01d1186b50fad6d3ac405540c73bef52437a5ec0d7b8576` |

These hashes identify the local test builds. A CI build may use a different C compiler or SDK. The CLI was built with Rust 1.90.0 for `x86_64-unknown-linux-musl`. Only the first artifact is distributed as an executable. The test harness includes local TLS and MASQUE endpoints that are excluded from the CLI.

## Independent server results

| Protocol | Tested forms | Ordinary | Local HTTP/2 and HTTP/3 MASQUE | Public endpoints |
|---|---|---|---|---|
| AnyTLS | TLS, multiplexing, UDP-over-TCP | Pass | Pass | Untested |
| Trojan | TCP, TLS, WebSocket, UDP | Pass | Pass | Untested |
| VMess | AEAD, alterId 0, TCP, TLS, WebSocket, UDP | Pass | Pass | Untested |
| VLESS | TCP, TLS, WebSocket, REALITY, Vision, UDP and XUDP | Pass | Pass | REALITY with Vision |
| Hysteria 2 | HTTP/3, Salamander, stream and UDP forwarding | Pass | Pass | IPv4 ordinary and both address families over WARP |

Each transport matrix ran ten node combinations over ordinary and local MASQUE ingress. Each used 100 new requests over HTTP CONNECT, 100 over SOCKS5 and 100 over transparent capture. That gives 6,000 fresh, marker-verified HTTPS requests per matrix and 12,000 across the two matrices. Both used independent reference listeners. Test endpoints, per-path markers and the pinned test certificate were local. The local MASQUE channel exercised the actual userspace transport with a synthetic identity. It does not constitute a Cloudflare registration or public WARP test.

The distribution executable separately reached all ten local TCP endpoints and returned a verified DNS reply through each protocol. It rejected the untrusted TLS certificate presented by each isolated application site. The positive local HTTPS matrices used the test harness with an explicit fixture trust anchor.

## Additional checks

- The Rust harness passed 24 ordinary tests. A separate 110-case CLI run checked configuration and private state boundaries. Two fixture-only entry points ran separately. The mixed YAML fixture preserved five supported nodes in order and diagnosed the six invalid entries.
- Linux socket capture counted 1,000 target operations including 800 UDP operations. The 1,000 excluded operations produced zero capture hits. The suite exercised TCP, connected UDP, sendto, IPv4, IPv6, destination restoration, UID and cgroup selection, normal shutdown, process termination and restart.
- Eight glibc resolver checks covered a selected and an excluded UID, plus loopback delegation in both directions, on ordinary and local MASQUE paths. Replies and capture counters followed the process that opened the upstream socket.
- Permission failure, refusal of interactive enrollment, missing consent in a pipe, a denied control peer, version mismatch and port conflicts were checked independently. Simulated registration covered concurrency, an interrupted request, throttling and reuse.
- Authentication and peer-identity errors preserved the verified configuration for all ten combinations on ordinary and local MASQUE ingress. Twenty reference listener restarts recovered without restarting the client. Both AnyTLS pools recycled idle connections. The reloaded gateway also released a superseded pool. An invalid active credential did not silently select the healthy alternative.
- A Hysteria 2 test rotated across two ports. An application received the full 1.5 MiB stream after two large downstream datagrams were dropped. VMess TCP and WebSocket connections failed with a test clock 600 seconds ahead or behind and passed with the correct time.
- A Git HTTPS client, WebSocket, 1.5 MiB stream, connection half-close, configuration changes, slow candidates and offline recovery ran in the isolated suite. A healthy existing stream completed across a route change.
- Fault tests held the selected route when a secondary probe worked or attributable application traffic remained. Complete failure rejected proxy traffic, preserved direct rules and later recovered. A separate startup test delayed one confirmation past the deadline while another node replied. The other node passed first-round verification. The selection tests include 29 and 30 ms, 1,999 and 2,000 ms, independent comparison rounds and protection periods.

## Public path evidence and limits

One authorized new Linux identity was created using native registration, stored with owner-only access and reused across restarts. HTTP/2 and HTTP/3 CONNECT-IP, DNS and HTTPS were observed in separate trials. Later builds reused the device. There was no additional fresh enrollment on the final archive.

The earlier optimized CLI automatically changed from ordinary Hysteria 2 to real WARP ingress on the same server after a test-only outage. The observed switch took about 49 seconds. After ordinary ingress was restored, missed and incomparable measurements delayed return. The three qualifying same-site samples were 987, 983 and 998 ms. A fresh 992 ms request confirmed the return about 370 seconds after restoration. All 12 separate application checks returned HTTP 200 with the expected final egress. Three initial application checks exceeded two seconds. The selector applied its strict deadline to each probe and confirmation.

An additional real trial with the earlier dual-ingress build exercised both ordinary and WARP ingress to the same Hysteria 2 server. Four new requests per ingress returned HTTP 200 and matched the expected public egress. The second protocol, VLESS, passed on earlier public trials and missed the deadline in this particular run. WARP setup and endpoint latency varied. Successful extended diagnostics do not override a failed selector probe. The host lacked ordinary public IPv6 connectivity.

These are engineering results from multiple builds. The unsigned Linux preview is for evaluation. The three-platform release is blocked. Public WARP validation of AnyTLS, Trojan and VMess, additional clean-device runs on release artifacts, signed desktop components and on-device desktop capture validation are outstanding. The source checkout includes the latest per-platform results in `tests/RESULTS.md`. No desktop or production deployment is implied. See the [test guide](testing.md) and [compatibility limits](compatibility.md).
