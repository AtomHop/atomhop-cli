# AtomHop CLI

A native, TUN-free network layer for AI agents.

[Shared engine](https://github.com/AtomHop/atomhop-cli/blob/main/docs/workspace.md) · [Quick start](docs/quickstart.md) · [Linux operations](docs/linux.md) · [macOS preview](docs/macos.md) · [Compatibility](docs/compatibility.md) · [Linux results](docs/validation.md) · [Mac results](tests/macos/RESULTS.md)

AtomHop routes network connections from a local HTTP CONNECT or SOCKS5 client. On Linux, it can also route TCP and UDP from selected UIDs or cgroups, including applications that ignore proxy environment variables. The CLI runs in the foreground. The same executable controls the running instance.

**Published preview v0.1.0-alpha.10 for Linux x86-64 and Apple Silicon.** Get the [standalone CLI and checksums](https://github.com/AtomHop/atomhop-cli/releases/tag/v0.1.0-alpha.10) and follow the [download instructions](docs/quickstart.md#download-and-verify). For a graphical interface, install [AtomHop for Mac](https://github.com/AtomHop/AtomHop). Both use the same Rust engine.

| Use | Runtime |
|---|---|
| Loopback HTTP CONNECT and SOCKS5 | AtomHop only |
| Linux UID or cgroup interception | AtomHop with embedded eBPF programs on cgroup v2 socket hooks |
| Selected Mac applications | AtomHop and the official [ProxyBridge CLI](https://proxybridge.interceptsuite.com/docs/macos-cli/) |

The five protocol clients, WARP, selection logic and Linux hooks run in Rust. Linux runs without ProxyBridge. On macOS the official provider is needed only for selected app routing. The last [routing and performance measurements](docs/performance.md) are from alpha.3.

From the extracted archive, point the first command at your private node list.

```sh
./atomhop import < ./nodes.yaml
./atomhop run
```

`import` reads inline `proxies` from stdin and builds an independent local profile on port 17897. It ignores source rules, proxy groups, WARP settings and application selectors. Use `atomhop import --url-stdin < "$HOME/.private-subscription-url"` for a private file holding one HTTPS URL. Redirects and input over 4 MiB are refused. Keep the URL file private. Failed imports leave the saved profile in place. `atomhop profile` lists names without credentials. `atomhop run` uses the saved profile. The following example uses a complete local configuration instead.

## Start on Linux or macOS

Read the [macOS safety notes](docs/macos.md) if another network client is already active. Start with [one node](examples/basic.yaml) or consult the [five-protocol example](examples/five-nodes.yaml) for field names and placeholder values. Supply a server you control. Keep credentials outside the checkout.

```sh
install -m 600 examples/basic.yaml "$HOME/atomhop.yaml"
# Edit $HOME/atomhop.yaml before starting.
./atomhop check -c "$HOME/atomhop.yaml"
./atomhop doctor -c "$HOME/atomhop.yaml"
./atomhop -c "$HOME/atomhop.yaml"
```

You can run the extracted executable in place. The optional Linux [per-user installer](docs/linux.md#installing-and-reverting) also supports rollback without touching the system proxy or your private state.

In a second terminal under the same account, run the following commands.

```sh
./atomhop status --json
curl --proxy socks5h://127.0.0.1:7897 https://example.com/
curl --proxy http://127.0.0.1:7897 https://example.com/
./atomhop use A
./atomhop use auto
./atomhop reload
./atomhop stop
```

The proxy port is loopback-only. Other local users can use the unauthenticated proxy port. The private control socket checks the peer's UID and protocol version. Use a dedicated account and an isolated host for untrusted workloads.

## Local routing exceptions

Keep private rules separate from the server list. Save a small YAML file such as `exceptions.yaml` with one rule per line.

```yaml
rules:
  - DOMAIN-SUFFIX,office.example.org,DIRECT
  - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve
  - DOMAIN,docs.example.net,PROXY
```

```sh
./atomhop check -c ./config.yaml --overwrite ./exceptions.yaml
./atomhop -c ./config.yaml --overwrite ./exceptions.yaml
```

With an imported profile, use `./atomhop run --overwrite ./exceptions.yaml`. Edit the same file and call `./atomhop reload` in another terminal. The reload must also verify a route. A failed reload leaves the previous configuration active. Empty the file and reload to remove the exceptions.

DNS for proxy servers works automatically, including when WARP is off. Imports ignore all DNS settings. A failed or slow system lookup may send the server name to Cloudflare or Google over HTTPS. Use `dns.proxy-server-nameserver` in the local `--overwrite` file to replace this list for all routes. Remove the block to restore the defaults. You can save DNS on its own or alongside `rules`.

~~~yaml
dns:
  proxy-server-nameserver:
    - https://dns.google/dns-query
~~~

See [server DNS](docs/compatibility.md#automatic-server-dns) for privacy, limits and transport selection.

The first matching rule wins. Use `DOMAIN`, `DOMAIN-SUFFIX`, `IP-CIDR` or `IP-CIDR6` with `DIRECT`, `PROXY` or `REJECT`. IP rules use an available destination address without a DNS lookup. `MATCH` and zero-length network prefixes are ignored with line numbers. Unmatched requests keep the original policy. See [Overwrite and VPN routing](https://github.com/AtomHop/atomhop-cli/blob/main/docs/workspace.md#overwrite-and-vpn-routing) for limits and macOS behavior.

## WARP

A WARP path goes from AtomHop through Cloudflare to the same configured proxy node. That node is still the final egress. Set `atomhop.warp.mode` to `off`, `auto`, or `required`. The default is `off`. Auto keeps healthy ordinary routes available during registration or connectivity problems.

Read [Cloudflare's Application Terms](https://www.cloudflare.com/application/terms/) before deciding to register. On a terminal, type `yes` at the confirmation prompt to accept and enroll. Unattended first enrollment needs `--accept-warp-terms`. A piped answer is ignored. Registration uses a consumer interface that may change. Run registration once under the account that will own the CLI.

```sh
./atomhop warp init --accept-warp-terms
./atomhop warp info
./atomhop warp verify
./atomhop probe -c "$HOME/atomhop.yaml" A --warp --udp
./atomhop use A --warp
```

The acceptance flag also works on the foreground command. In auto mode a running instance waiting for consent notices an identity created by `warp init` in its state directory. A confirmed local identity is reused on restart. If a registration result is uncertain, AtomHop stops before creating a duplicate. Preserve the private state and check the account before attempting recovery.

## What is included

- VLESS with TLS or REALITY and optional Vision, Hysteria 2, AnyTLS, Trojan and VMess AEAD. See the [compatibility table](docs/compatibility.md) for combination limits.
- One managed select group, ordered rules and a last verified route. Read the [Linux guide](docs/linux.md) for timing, status fields, DNS behavior and operational boundaries.
- Linux cgroup v2 socket hooks with process-owned links. The service creates no TUN, routing table or global proxy setting.
- A supervised external provider session for selected applications. See [Apple Silicon](docs/macos.md) for platform requirements, safety limits and receipt semantics.
- A test-only independent reference server supplied by the tester, isolated TLS sites and HTTP/2 and HTTP/3 MASQUE fixtures. See [testing](docs/testing.md) and the [validation record](docs/validation.md) in the source tree.

## Build

Use Rust 1.90.0, Python 3 and Git. Cargo.lock pins the dependencies. Branch workflows build test artifacts. Release tags publish the corresponding successful main builds. Linux needs a musl C compiler. On Apple Silicon use Xcode command line tools and `bash scripts/build-macos.sh`. Run the following on a Linux build host.

```sh
rustup target add x86_64-unknown-linux-musl
bash scripts/build-linux.sh
```

The archive under `dist/` includes the executable, sample configurations, documentation, dependency notices and checksums. The corresponding source is licensed under [MIT](LICENSE).

## Shared engine

The CLI is a client of the `atomhop_core` Rust library in [src/lib.rs](https://github.com/AtomHop/atomhop-cli/blob/v0.1.0-alpha.10/src/lib.rs). The native Mac app links that library at build time, with the CLI feature disabled. It owns an in-process session and receives snapshots without a control socket. Only macOS app routing starts a watchdog and the separate official provider. See the [native host interface](https://github.com/AtomHop/atomhop-cli/blob/v0.1.0-alpha.10/include/AtomHop.h) and [build instructions](docs/macos.md#native-host).
