# Compatibility in the CLI preview

The input is an extended Clash-style YAML file. Use a local file with inline `proxies`. For node-only import from a local document or HTTPS URL, see [import](../README.md). Remote providers and subscription formats without inline YAML nodes are unsupported.

## Routing

One select group manages automatic routing. The group defaults to `PROXY` with all valid nodes. Declare an ordered `proxy-groups` sequence with one select group to limit membership. A `REJECT` entry is the failure state. A manual node selection must be a group member. The parser preserves the source index of every rejected node and validates references against the successful entries.

Rules use first-match order. Supported matches include `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `IP-CIDR6`, `DST-PORT` and a final `MATCH`. IP matching only sees literal IP destinations. `no-resolve` is accepted on IP rules. Domains are case insensitive. Choose `DIRECT`, `REJECT` or the managed group. A literal node action is restricted to the currently verified selection. If a different node is active, that rule rejects the connection. There are no independent selectors per rule.

Use a unique node name and quote credentials, UUIDs, server keys and identifiers. Numeric-string ports and common boolean spellings are accepted for their respective fields. A boolean is invalid as a port. Unknown root options, invalid group or rule references and duplicate valid names fail validation. Unsupported nodes are skipped with ordinal and field diagnostics. An empty usable set is an error. Listener, capture or WARP policy changes require restart. Reload must verify the current node and ingress under the new configuration. If the node disappears or verification fails, the old configuration stays active even when another candidate is healthy. Established streams can finish on their original connections.

## Server defaults and import diagnostics

- Set `udp: true` on AnyTLS, Trojan, VLESS and VMess servers that carry datagrams. Hysteria 2 defaults to enabled. An explicit `udp: false` disables proxied datagrams on all five protocols. Hysteria 2 still uses QUIC to reach the server.
- VLESS uses XUDP when datagrams are enabled. The explicit `packet-encoding: xudp` spelling is accepted. Unsupported encodings cause that server to be skipped.
- For TLS WebSocket, a missing ALPN list defaults to `http/1.1`. VLESS and VMess use the explicit TLS name, then the WebSocket Host without its port, then the server. Their default Host is the server without its port. Trojan defaults the TLS name to the server and the Host to the TLS name. Explicit Host and TLS values are independent. Plain WebSocket behavior is unchanged.
- The strings `description`, `remark`, `icon` and `custom-label` are display metadata. Import discards these values without requesting any URLs. Unknown node keys still cause that entry to be skipped. The import result includes `skip_reasons` with the original one-based `index` and a safe `field` code. An unrecognized key is reported as `unknown-option` without echoing private input. With no eligible servers the previous profile remains in place.
- Desktop workspace v2 validates v1 identities, recalculates them using the new defaults and preserves group membership. If two definitions become identical, their groups reference the first server. A dedicated empty group stays empty. Deleted entries are checked against their previous identities on reimport. The next save writes v2. Before trying a pre-release build on an existing library, keep a private copy of the v1 workspace for rollback.

The compatibility reference for these defaults is [mihomo v1.19.33](https://github.com/MetaCubeX/mihomo/tree/v1.19.33/adapter/outbound). Hysteria 2 honors explicit UDP disablement in AtomHop even when a reference client advertises UDP unconditionally.

## Connection settings

- `ip-version` supports `dual`, `ipv4`, `ipv6`, `ipv4-prefer` and `ipv6-prefer`. A forced family excludes the other. A preferred family starts first with a 300 ms head start. Additional addresses start 150 ms apart or immediately after a failed attempt. The dialer bounds concurrency to four per connection and cancels losers before authentication.
- Trojan TCP offers `h2` and `http/1.1` in that order unless `alpn` is set. An explicit empty list remains empty.
- Hysteria 2 accepts `ports` without `port`. A nonzero hop interval has a five-second floor. The default is 30 seconds. `up` and `down` accept integer Mbit/s or units such as `50 Mbps` and `5 MBps`. A positive fixed upload rate is capped by a nonzero server limit. Server `auto` or zero local upload selects BBR. Fixed-rate mode uses a five-second delivery estimate, approximating lost packet counts from Quinn's lost-byte batches. `udp-mtu` defaults to 1197, capped by the negotiated datagram size.
- AnyTLS takes the newest eligible idle connection per node and ingress. `idle-session-check-interval` and `idle-session-timeout` use seconds and default to 30 for values at or below five. `min-idle-session` retains existing idle sessions, up to 128. `disable-reuse` forces fresh sessions. Cold probes always open a fresh connection.

## Protocols

| Type | Included combinations | Boundaries |
|---|---|---|
| VLESS | TCP, TLS, WebSocket, REALITY with empty flow or Vision, UDP and XUDP | REALITY binds the configured public key and short ID. The chrome hint does not promise byte-for-byte browser emulation |
| Hysteria 2 | QUIC, HTTP/3 authentication, stream proxying, UDP fragments, Salamander, port lists and ranges, fixed or ranged hop intervals, bandwidth negotiation and UDP MTU | `hy2`, `HY2` and `hysteria2` are accepted. The peer must offer the same service on every configured port |
| AnyTLS | TLS, server padding updates, bounded idle session pool, UDP-over-TCP v2 | Reuse is scoped to one gateway, node and ingress. Idle sessions can be recycled |
| Trojan | TLS over TCP, TLS WebSocket, CONNECT and UDP ASSOCIATE | gRPC transport is unsupported |
| VMess | AEAD, alterId 0, auto or AES-128-GCM, TCP and WebSocket with optional TLS, UDP | Legacy encryption is unsupported. Keep host clocks synchronized |

Import and connectivity are separate checks. URL imports exclude literal loopback and unspecified addresses, including provider notices disguised as servers. Local files can still define loopback peers. VLESS accepts the redundant exporter defaults `cipher: auto` and `alterId: 0`. Other VMess cipher values and nonzero IDs remain invalid on VLESS.

By default, TLS and QUIC nodes authenticate their peers against public CAs for their configured server name. A configured SHA-256 leaf `fingerprint` replaces public CA trust for that peer and retains the handshake signature check. Obtain it from a trusted source. On ordinary TLS and QUIC nodes without a `fingerprint` or REALITY configuration, `skip-cert-verify: true` disables server certificate verification for the upstream proxy handshake while retaining TLS handshake signature checks; `check` warns and `skip_cert_verify` counts these nodes. REALITY always uses its own pinned public-key handshake, and `fingerprint` takes precedence over `skip-cert-verify`. Application destination HTTPS probes, WARP, and DoH always keep certificate verification enabled.

On TCP-based TLS nodes, `client-fingerprint: chrome` is a client handshake hint. AtomHop uses native TLS and does not emulate a browser. This hint provides no server identity. A probe can report `node_dns`, `tcp_unavailable`, `node_certificate`, `node_tls` or `quic_transport` before it reaches the destination. The destination's HTTPS certificate is checked independently (`target_tls`). Only a successful HTTPS 204 probe qualifies the route.

Only HTTP CONNECT, SOCKS5 CONNECT and SOCKS5 UDP ASSOCIATE are supported on the local mixed port. A plain forward HTTP request receives a 405 response. Fragmented SOCKS5 datagrams are ignored. The service does not decrypt application HTTPS, terminate user TLS, install certificates or inspect HTTP payloads for routing.

## Automatic server DNS

Server imports use only the inline server list. An imported document cannot install resolvers, rewrite application DNS or change the system resolver. The advanced file can contain just the DNS block, just routing rules or both.

~~~yaml
dns:
  proxy-server-nameserver:
    - https://cloudflare-dns.com/dns-query
    - https://dns.google/dns-query
~~~

The example shows the two built-in services. An explicit list replaces them for every route. Remove the block to restore automatic mode. Supply one to eight distinct HTTPS URLs with a path and HTTP/2 support, without credentials, query strings or fragments. Use the CLI option `--overwrite` with `check`, `probe`, `run` or normal startup. Reload a running service after local edits. The desktop validates before saving and updates live routes.

1. Resolve only public proxy hostnames. IP literals bypass DNS. Short names, reserved suffixes, explicit DIRECT or REJECT domain exceptions and detected Cisco split DNS domains stay with the OS. Configure internal suffixes as DIRECT when the OS cannot identify them. Application destinations and the source URL never enter the node resolver.
2. Prefer an unexpired positive answer for this route and address family, then ask the system. If that lookup fails or stalls for 600 ms, start bounded [DNS over HTTPS](https://www.rfc-editor.org/rfc/rfc8484.html). Two consecutive connection failures on public addresses can also trigger a refresh. Certificate and authentication errors do not trigger it. A resolver receives the hostname and query type. Staggered requests can disclose the name to more than one configured resolver.
3. Try direct HTTPS unless WARP is required. Built-in resolver names have bootstrap IPs. Custom resolver names initially use the OS. A verified different server in the same group can carry the encrypted query when direct DNS is unavailable. The carrier cannot recursively request its own fallback. A ready identity also permits WARP when enabled. Off mode never uses WARP, even for DNS. No working route means a failed lookup. Dedicated agents never borrow a system server.
4. Check TLS, the DNS question and the owner or CNAME chain. Ignore private, special-use and unrelated addresses. Each gateway limits concurrent fallbacks, coalesces lookups and uses a bounded cache. Answers expire at the shortest relevant TTL or five minutes, whichever comes first. Failure retries back off from 3 to 48 seconds. A newly verified eligible peer or a new live WARP tunnel lets the next lookup retry immediately. It does not extend a cached answer's lifetime. Network and policy changes recreate the gateway. A successful query never qualifies a business route.

Once fallback begins, the first eligible peer starts after 80 ms. A prepared WARP path starts immediately. Cold WARP uses a longer stagger to give available carriers time to answer. Each additional resolver starts 120 ms after the previous one on the same carrier. Each lookup stops at its first validated answer or its deadline.

Diagnostics identify a successful fallback as `direct_dns`, `peer_dns` or `warp_dns` without printing the name. DNS transport is independent of the chosen ingress. The original TLS name, WebSocket Host and certificate policy remain in force.

## WARP transports

The client implements the Cloudflare consumer CONNECT-IP dialect over HTTP/3 datagrams or HTTP/2 capsules. The local tests use ephemeral endpoints and synthetic identities. Their IP stack and proxy traffic run in a loopback-only network namespace. The separate cloud test exercises real registration, mutual TLS, the assigned tunnel addresses and actual exits. These results are reported independently. The local fixture does not establish conformance to every generic MASQUE profile.

Linux supports explicit listeners and eBPF capture on cgroup v2, selected by UID or cgroup. The Apple Silicon CLI can also ask the separately installed official ProxyBridge CLI to route applications through AtomHop. An exact application selector is a provider match, not a code signature check. See the [macOS guide](macos.md) for limitations. Local capture configurations accept `linux` and `macos` selectors. An unknown platform invalidates the entire policy.
