# Compatibility in the CLI preview

The input is an extended Clash-style YAML file. Use a local file with inline `proxies`. For node-only import from a local document or HTTPS URL, see [import](../README.md). Remote providers and subscription formats without inline YAML nodes are unsupported.

## Routing

One select group manages automatic routing. The group defaults to `PROXY` with all valid nodes. Declare an ordered `proxy-groups` sequence with one select group to limit membership. A `REJECT` entry is the failure state. A manual node selection must be a group member. The parser preserves the source index of every rejected node and validates references against the successful entries.

Rules use first-match order. Supported matches include `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `IP-CIDR6`, `DST-PORT` and a final `MATCH`. IP matching only sees literal IP destinations. `no-resolve` is accepted on IP rules. Domains are case insensitive. Choose `DIRECT`, `REJECT` or the managed group. A literal node action is restricted to the currently verified selection. If a different node is active, that rule rejects the connection. There are no independent selectors per rule.

Use a unique node name and quote credentials, UUIDs, server keys and identifiers. Numeric-string ports and common boolean spellings are accepted for their respective fields. A boolean is invalid as a port. Unknown root options, invalid group or rule references and duplicate valid names fail validation. Unsupported nodes are skipped with ordinal and field diagnostics. An empty usable set is an error. Listener, capture or WARP policy changes require restart. Reload must verify the current node and ingress under the new configuration. If the node disappears or verification fails, the old configuration stays active even when another candidate is healthy. Established streams can finish on their original connections.

## Protocols

| Type | Included combinations | Boundaries |
|---|---|---|
| VLESS | TCP, TLS, WebSocket, REALITY with empty flow or Vision, UDP and XUDP | REALITY binds the configured public key and short ID. The chrome hint does not promise byte-for-byte browser emulation |
| Hysteria 2 | QUIC, HTTP/3 authentication, stream proxying, UDP fragments, Salamander, port list or range and fixed hop interval | `hy2`, `HY2` and `hysteria2` are accepted. The peer must offer the same service on every configured port |
| AnyTLS | TLS, server padding updates, bounded multiplexed streams, UDP-over-TCP v2 | Reuse is scoped to one gateway, node and ingress. Idle sessions can be recycled |
| Trojan | TLS over TCP, TLS WebSocket, CONNECT and UDP ASSOCIATE | gRPC transport is unsupported |
| VMess | AEAD, alterId 0, auto or AES-128-GCM, TCP and WebSocket with optional TLS, UDP | Legacy encryption is unsupported. Keep host clocks synchronized |

Certificate verification is the default. A configured SHA-256 leaf fingerprint replaces public CA trust for that peer while retaining the handshake signature check. `skip-cert-verify: true` is refused without a fingerprint. REALITY uses a separate pinned rustls implementation solely for its connection-local handshake hooks.

Only HTTP CONNECT, SOCKS5 CONNECT and SOCKS5 UDP ASSOCIATE are supported on the local mixed port. A plain forward HTTP request receives a 405 response. Fragmented SOCKS5 datagrams are ignored. The service does not decrypt application HTTPS, terminate user TLS, install certificates or inspect HTTP payloads for routing.

## WARP transports

The client implements the Cloudflare consumer CONNECT-IP dialect over HTTP/3 datagrams or HTTP/2 capsules. The local tests use ephemeral endpoints and synthetic identities. Their IP stack and proxy traffic run in a loopback-only network namespace. The separate cloud test exercises real registration, mutual TLS, the assigned tunnel addresses and actual exits. These results are reported independently. The local fixture does not establish conformance to every generic MASQUE profile.

Linux supports explicit listeners and eBPF capture on cgroup v2, selected by UID or cgroup. The Apple Silicon CLI can also ask the separately installed official ProxyBridge CLI to route applications through AtomHop. An exact application selector is a provider match, not a code signature check. See the [macOS guide](macos.md) for limitations. Local capture configurations accept `linux` and `macos` selectors. An unknown platform invalidates the entire policy.
