# macOS workspace validation

This is a local Apple Silicon fixture run for the 0.1.0-alpha.7 engine.
Run the pinned parser, CLI and workspace jobs from the [macOS workflow](../../.github/workflows/macos.yml)
to repeat it. No system network extension was activated.

## Route changes

A real-time peer failure took 29,824 ms until a new HTTPS request returned
the backup marker. In a separate series of 30 controlled-clock faults, the
95th percentile of simulated detection time plus real switching work was
29,527 ms, with zero incorrect or failed markers. This is a check of the
two-round timer and actual local connections. The controlled-clock series
does not measure Internet recovery time.

## Shared scheduler

The test used two independent loopback peers under different server IDs.
The catalog grew from 10 to 1,000 paths. These figures describe this
fixture and its eligible groups, without an Internet latency budget.
The concurrency limit was six throughout.

| Logical paths | Unique checks per minute in the fixture | CPU time (us) | Peak process memory (bytes) | Switch work (ms) |
| ---: | ---: | ---: | ---: | ---: |
| 10 | 12 | 53,664 | 17,629,184 | 25 |
| 100 | 12 | 54,974 | 18,104,320 | 26 |
| 1,000 | 12 | 75,791 | 21,889,024 | 28 |

The switch work column excludes the simulated waits between health rounds.
The number of active routes and distinct paths can change the check count.

## Boundaries

- The pinned upstream macOS parser accepted the first-launch direct profile
  and the multi-listener profile. A test provider exercised startup and cleanup.
- HTTP CONNECT, SOCKS, UDP and logical IPv6 destinations ran against an
  independent reference server for AnyTLS, Trojan, Hysteria 2, VMess, VLESS
  and supported transport variants. The WARP tests used local HTTP/2 and
  HTTP/3 MASQUE peers.
- The guard checked the network baseline and three pre-existing processes.
  A real installer, live Apple approval or refusal, application ownership,
  system DNS forwarding and Cloudflare enrollment still require a clean Mac.

## Live macOS follow-up for 0.1.0-alpha.8

The live trial used an existing signed ProxyBridge 4.1.3 installation and
an already approved extension. A temporary local watchdog was independent
of the client. Each trial stopped its own provider session and restored
the prior client. No device registration or installer ran.

### Name recovery

With one fixed upstream and its route generation unchanged, passing hostnames
to SOCKS succeeded for all four public HTTPS requests. Local IP resolution
succeeded for two. The missing two involved a timeout or a certificate
validation error during the first transparent trial. Certificate validation
remained enabled throughout.

After recovering visible TLS server names, a fresh process without proxy
environment variables reached all four endpoints through each of two
ordinary routes. A separate control process caused no change to the CLI
proxy byte counters. Each selected run increased both counters.

| Target | Hysteria 2 | VLESS |
| --- | --- | --- |
| ChatGPT public robots file | 200 in 554 ms | 200 in 704 ms |
| Cloudflare trace | 200 in 744 ms | 200 in 836 ms |
| Google connectivity check | 204 in 563 ms | 204 in 674 ms |
| OpenAI API without credentials | 401 in 615 ms | 401 in 858 ms |

An expected 401 confirms a completed HTTPS exchange. It does not establish
that a signed-in session or model request succeeded. These are individual
connections and do not estimate steady-state latency.

### Desktop routing engine

A temporary harness exercised the desktop scheduler and actual provider
without the graphical shell. WARP was off. The system policy was Balanced
with VLESS exits. A dedicated test executable used Hysteria 2 exits.
The harness used fresh connections and independent group counters.

- Both routes were verified after 4.07 seconds. Two system probes succeeded
  and left the agent counters unchanged. Four agent probes succeeded.
- Clearing the dedicated pool blocked three new public requests. The system
  request still returned 200. After repopulation, both agent probes again
  completed with the expected responses.
- The provider acknowledged cleanup. The original client reopened. The
  default gateway, system proxy settings, DNS servers and search domains
  matched the baseline. All four HTTPS checks recovered. The previous
  client reported running before it could complete new requests.

The process selectors here identified dedicated test binaries. Separate
acceptance is needed for the actual owner processes of shared editors,
fresh Apple prompts, WARP enrollment, and public UDP and IPv6 traffic.
