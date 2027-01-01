# AtomHop CLI 0.1.0-alpha.3 routing and performance

The biggest changes were in long CONNECT headers, sustained downloads and failover delay. On Apple Silicon loopback, median round-trip time fell 93.3% for 8 KiB headers and download throughput reached 2.45 times the previous rate. Short HTTPS requests through an independent proxy server gave less conclusive results.

## Routing policy replay

We compiled the Swift reference and Rust policy separately, then supplied both with the same integer-millisecond measurements, timestamps and health events. The 825 sequences contained 30,968 events and 23,100 ranking rounds. In 8,323 rounds a candidate qualified for a speed upgrade. The implementations agreed on comparable targets, per-round order, upgrade decisions and repeated-failure detection in every replay. The harness controlled time and measurements to isolate policy from network scheduling.

| Stage | Behavior |
|---|---|
| Targets and deadlines | Try Cloudflare first and Google when needed. Each must return complete HTTPS 204 headers in strictly less than two seconds. Direct and reject rules cannot establish node health. |
| Scheduling | Check the active route every 15 seconds and rank every 60 seconds. Up to six probes run concurrently, including at most five background probes. Concurrent requests for the same route and target share a probe. Closely spaced timers use the later deadline to prevent early votes. |
| Comparison and return | Compare samples from the same site taken within 30 seconds of one another. If the primary succeeds on only one side, probe the backup. For late batches, refresh the active route as a reference. When WARP is active, prioritize regular ingress on the same node. |
| Upgrade | The same candidate must win by at least 30 ms on the same target in three consecutive rounds at least 60 seconds apart. Ties resolve by primary target, median latency over three rounds, regular ingress and configuration order. A switch starts a 60-second protection interval. |
| Failure | Two checks at least 15 seconds apart that fail on both sites can override protection. Failure clears previous speed votes. Try the alternate ingress on the same node and known healthy alternatives first, then expand to WARP routes in batches. If all routes fail, reject proxied requests and preserve explicit direct rules. |
| Commit | Probe the candidate directly, then verify the route with an independent HTTPS connection through the local SOCKS5 listener. Publish only after success. Keep the previous selection during verification and let existing TCP connections continue on the old route. A new control command cancels unfinished verification. |
| Network change | Compare local IPv4 and IPv6 source addresses. A change or a large divergence between wall and monotonic clocks invalidates outstanding measurements and tunnels. Keep the device identity. Suspend failure counting while offline. |

### Remaining differences

- The Swift reference delegates measurements, selector writes and readback to an external engine. AtomHop verifies the route through its Rust protocol clients and local listener before publishing. A new application connection can still reuse an underlying AnyTLS or Hysteria 2 session.
- The reference ranks a complete batch. AtomHop prioritizes the first verifiable route at startup. During recovery a primary success can start verification while slower peers run. A backup-only success waits for the batch's primary results. Completion order can affect which healthy node wins.
- The reference considers active traffic after exhausting candidates. AtomHop defers failover when new two-way traffic on the current route arrives between two failures. Prior selections, probe traffic and the last successful request before a failure are insufficient by themselves.
- Rust uses elapsed time for the 30 ms and two-second thresholds and accepts a complete sub-millisecond response. Swift compares integer milliseconds and treats zero as missing. The replay separated missing and valid samples. It did not assess agreement under sub-millisecond jitter.
- Kernel route lookups detect source address changes. A gateway or network change that preserves the local address still relies on health checks for failure detection.

## Local listener and forwarding

Each version ran six rounds in alternating order. Each request type had 12 warmups and 200 timed requests per round. The client sent the header and binary marker together. Timing covered local acceptance, handshake, direct loopback forwarding and the returned marker. Each round included six 8 MiB downloads. We discarded the first and used the median of the other five. The table reports the median of each per-round statistic.

| Metric | alpha.2 | alpha.3 |
|---|---:|---:|
| CONNECT 128 B, p50 / p95 (ms) | 0.268 / 0.450 | 0.219 / 0.341 |
| CONNECT 1 KiB, p50 / p95 (ms) | 0.600 / 0.724 | 0.221 / 0.315 |
| CONNECT 8 KiB, p50 / p95 (ms) | 3.227 / 3.899 | 0.217 / 0.350 |
| SOCKS5, p50 / p95 (ms) | 0.233 / 0.390 | 0.220 / 0.352 |
| Download (MiB/s) | 900.1 | 2209.3 |
| Proxy CPU time per round (ms) | 941.65 | 119.60 |
| Peak proxy resident memory (KiB) | 5800 | 6056 |

The CONNECT parser now reads in chunks, maintains the 16 KiB limit and preserves payload bytes read with the header. IP literals skip the resolver. Established UDP sessions look up their own entry and clean up expired associations on a miss. TLS shares only read-only public roots and verifies each node independently.

CPU time includes startup, warmup, measurements and shutdown. The high proportion of long headers makes these results unsuitable for estimating typical system CPU use. Forwarding buffers changed from 8 KiB per direction to 16 KiB upstream and 32 KiB downstream. This adds 32 KiB of capacity per connection, up to about 16 MiB at 512 explicit TCP connections. The observed difference in peak resident memory was 256 KiB.

## Short HTTPS requests across five protocols

Tests used an independent local sing-box 1.14.11 server, six concurrent clients and temporary TLS certificates. Each version ran 24 rounds with the order alternating between pairs. For each protocol and round, 12 warmup requests preceded 100 timed requests. All 24,000 fresh connections returned the expected HTTPS 204 and exit marker. Timing covered HTTP CONNECT, proxy transport, application TLS and receipt of complete response headers. Process startup and node selection were excluded.

| Protocol | alpha.2 p50 (ms) | alpha.3 p50 (ms) | alpha.2 p95 (ms) | alpha.3 p95 (ms) |
|---|---:|---:|---:|---:|
| Trojan | 6.201 | 6.065 | 9.426 | 9.838 |
| AnyTLS | 2.984 | 2.982 | 4.550 | 5.153 |
| VMess | 6.007 | 6.295 | 8.865 | 8.670 |
| VLESS | 5.544 | 5.420 | 7.644 | 7.618 |
| Hysteria 2 | 3.386 | 3.334 | 5.144 | 4.884 |

Each column reports the median of the per-round p50 or p95 values. Ratios of column medians show a 13.3% increase in AnyTLS p95 and a 4.8% increase in VMess p50. We also took median relative changes over the 24 paired rounds and resampled whole rounds with replacement 10,000 times. The 95% bootstrap intervals for p50, p95 and throughput changes included zero for all five protocols. These runs cannot establish a consistent improvement or regression for short requests. AnyTLS tail latency deserves further measurement.

The [listener data](../tests/benchmarks/mixed.csv) and [protocol data](../tests/benchmarks/protocols.csv) preserve run order and summaries. Run `python3 tests/benchmarks/summary.py` to recompute the tables. The script reports both the ratio of column medians and the median paired change. They can differ.

The Apple Silicon binaries used Rust 1.90.0 release builds. Listener tests ran the standalone CLI. Protocol tests used a daemon built from the same source with support for temporary local health-check certificates. Distribution builds include additional path remapping and local signing.

| Binary | SHA-256 |
|---|---|
| alpha.2 CLI | `47ff7791dfaf93f92d3f6232943a753d305f9b179c09cd636dd0302526f1b6ea` |
| alpha.3 CLI | `dada80b84c09a730461b171a926064638d539d37cee7605671234ac310ad4d19` |
| alpha.2 test daemon | `8471ceeec22e9816dd0356ab6f70edfa47fe0e332ff9738a3893596033718ecc` |
| alpha.3 test daemon | `3865fa30749f0e8983d3cb6ac9bb422befdd6b628199fe3743d093890e8bc468` |

## Failover and recovery

Independent local servers returned distinct ingress markers. Times include status polling error. Fresh HTTPS requests independently verified the markers. Each fault timing represents a single observation.

| Scenario | alpha.2 | alpha.3 |
|---|---:|---:|
| Extra backup probes on B when only A's primary fails and B's primary is healthy | 0 | 1 |
| Time from the second backup request at the test site to B taking over. B was healthy while a third node incurred two consecutive timeouts. | 4110 ms | 91 ms |
| Response time for a new selection command while a prior manual probe was delayed 1.1 seconds | 1018 ms | 12 ms |

The two failed checks were about 15 seconds apart. The 91 ms result measures only the switch after confirmation. The route generation advanced once after the new command. When every candidate failed, the local listener rejected CONNECT. Restoring one candidate triggered fresh verification through the business listener.

### Regular and WARP ingress on the same node

This test used an independent local HTTP/3 CONNECT-IP server and a synthetic identity. Regular A and A via MASQUE used the same node configuration. The test tunnel peer forwarded to listeners with distinct markers to identify the path of each new connection. The test used real 15- and 60-second timers.

| Action | Observed result | Time since action |
|---|---|---:|
| Disable only regular A | After two failures on both targets, new HTTP and SOCKS connections used WARP A. | 19.6 s |
| Restore regular A with access only to the backup site | WARP A's primary remained healthy. After three rounds of same-site samples, AtomHop returned to regular A. | 162.2 s |
| Disable both ingress paths on A | New requests returned the marker for regular B. | 31.2 s |

Initial ranking and the merged health check start about one second after startup or a manual change. The 19.6 s observation includes that offset. The Mac was building an app package concurrently. Timing includes scheduling and polling. In steady state, time to failure detection depends on where the failure falls between checks. A return requires three qualifying samples, usually about two minutes after the first qualifying sample.

## Acceptance results

| Environment | Coverage | Result |
|---|---|---|
| Linux x86-64 | 31 Rust tests, 110 offline boundary checks, native sockets, HTTP CONNECT and SOCKS5 | Two runs across five protocols, ten node configurations and both regular and local MASQUE ingress. All 12,000 fresh HTTPS connections returned the expected marker. |
| Apple Silicon | 34 Rust tests, 95 offline boundary checks, HTTP CONNECT and SOCKS5 | All 6,000 new HTTPS connections across regular, local HTTP/2 and local HTTP/3 ingress returned the expected marker. |
| Swift test flows and Rust | Three ingress modes, ten node configurations, IPv4 and IPv6 destinations, UDP requests and reject rules | All 3,000 fresh HTTPS connections returned matching markers. Simulated flows did not count as system interception. |
| Mac rollback | Process exit, unresponsive process, unconfirmed interception and hard timeout | All test listeners and control sockets closed. Four existing network processes, their listeners and the system network fingerprint were unchanged. |

The full Linux regression included 20 independent server restarts. On a network change, the test confirmed that the old HTTP/2 tunnel's TCP connection closed. Recovery checks examined fresh connections and the original device file. In a separate scenario with 60 slow nodes awaiting tests, the active exit recovered and passed verification in about 16 seconds. A 30-minute small-jitter replay with a controlled policy clock produced zero speed upgrades.

The Linux test used a dedicated UID and network namespace. Host services and the default route remained unchanged. The historical Mac app bundle carried an ad hoc signature for structural checks only, with installation disabled.

## Scope and reproduction

These tests covered Linux x86-64 and Apple Silicon. Linux used an isolated network namespace, test cgroups and temporary identities. On macOS, an independent timeout process guarded the test group and checked existing proxies, DNS, default routes, extensions, process start times and listening ports. All new servers ran in isolation.

- See the [Linux test guide](testing.md). The `full` suite covers identity reuse, regular and local MASQUE paths, transparent routing, network changes, slow nodes and recovery.
- See the [Mac test guide](macos.md#measure-the-mixed-listener-and-routing-policy). Use `perf` for loopback forwarding, `bench5` for short requests, `routing` for slow nodes and concurrent commands, and `faultwarp` for timed local ingress changes.

These measurements do not predict speeds on public WARP, carrier networks or individual nodes. The Swift tests used simulated local application flows. No Network Extension was installed, authorized or activated on the daily-use Mac. Windows was outside this test run.
