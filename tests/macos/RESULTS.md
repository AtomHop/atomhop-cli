# Apple Silicon validation for v0.1.0-alpha.2

The macOS bridge passed local tests on Apple Silicon. **macOS has not delivered a live flow to the system extension in this test.** The installer was inspected offline and discarded. No extension was installed or activated. Keep this build in preview.

## Scope

The test used Rust 1.90.0, a native Swift build, ephemeral TLS certificates, synthetic device material and an independent sing-box 1.14.11 server restricted to loopback. A test-only Rust daemon supplied the local trust anchor. The packaged CLI controlled the daemon and checked status. The Swift relay received socket pairs in place of OS-delivered flows. Neither the test daemon nor the reference server ships in the preview. The test backend reported both `attached` and `verified` as false.

| HTTPS requests with a verified exit marker | Ordinary | Local CONNECT-IP over HTTP/2 | Local CONNECT-IP over HTTP/3 |
|---|---:|---:|---:|
| Explicit HTTP CONNECT | 1,000 / 1,000 | 1,000 / 1,000 | 1,000 / 1,000 |
| Explicit SOCKS5 | 1,000 / 1,000 | 1,000 / 1,000 | 1,000 / 1,000 |
| Swift relay to Rust | 1,000 / 1,000 | 1,000 / 1,000 | 1,000 / 1,000 |

Each cell covers 100 new HTTPS requests for each of ten configurations. The five protocols are Trojan, AnyTLS, VMess, VLESS and Hysteria 2. Additional cases cover WebSocket variants of Trojan, VMess and VLESS, plus REALITY and Vision. Each relay batch alternated IPv4 and IPv6 destinations. The relay also returned 60 matching UDP responses across two destinations per configuration and transport. These are application datagrams. No system DNS settings were changed. Public WARP connectivity and device registration on macOS remain untested.

## Safety and failure cases

- An independent timer supervised each process group. The watchdog tests covered a timeout, loss of the supervisor and a child ignoring termination. Checks compared the system proxy, resolver, default routes, proxy extensions and the start times and listening sockets of four running network processes. The original clients and settings were unchanged.
- The Rust suite passed 27 tests. Two additional fixture entry points were reserved for integration tests. The CLI checks included 95 offline cases, malformed wire data, UDP ownership, IPC validation and rejection of an unapproved transparent start.
- The Swift checks covered identity and session ownership, protected processes, stale or replayed heartbeats, rules created in memory, peer authentication, TCP half-closes in both orders with transfers larger than 1 MiB, and UDP sizes from 0 to 65,507 bytes. The bridge rejected 15 invalid or prohibited attempts in each of three modes.
- The cleanup tests exercised denial, a busy manager, parent loss, a stalled peer, an absent cleanup receipt, a ten-second trial, termination and eight normal stops. Each released both listeners and the control socket. One local run observed 1.03 s on peer exit, 4.04 s on stall and 10.03 s on trial expiry. A missing receipt returned exit code 5 after 12.03 s. These measurements cover the fixture. Real preference removal requires signed acceptance.
- The packaging test rejected 21 invalid combinations of synthetic profile metadata. A blocked installer was expanded and checked for exactly two executable files, matching payloads, signatures and installation scripts. The local signatures were ad hoc. No distribution keys were used.

## Reproduction and release gates

Follow the [macOS guide](../../docs/macos.md) from a source checkout. Use `--count 100` for each matrix. Run `python3 scripts/macos_package.py doctor` to count local signing identities and matching profiles without printing their contents. Use `check-signing` to validate the configured team, certificate fingerprints and both profiles before requesting a release build.

Distribution still needs a Developer ID Application identity, a Developer ID Installer identity, explicit profiles for both bundle IDs, a notarytool keychain profile and an accepted Apple notarization. Verify user approval, real selection and exclusion of signed clients, TCP and UDP over both address families, timed withdrawal, denial, crash cleanup and restart on a dedicated Mac. Retain the results separately from these fixture counts.
