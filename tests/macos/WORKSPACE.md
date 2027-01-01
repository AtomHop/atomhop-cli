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
