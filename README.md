# AtomHop CLI

A native, TUN-free network layer for AI agents.

[中文快速上手](docs/quickstart.zh-CN.md) · [Linux operations](docs/linux.md) · [macOS preview](docs/macos.md) · [Compatibility](docs/compatibility.md) · [Linux results](docs/validation.md) · [Mac results](tests/macos/RESULTS.md)

AtomHop routes network connections from a local HTTP CONNECT or SOCKS5 client. On Linux, it can also route TCP and UDP from selected UIDs or cgroups, including applications that ignore proxy environment variables. The CLI runs in the foreground. The same executable controls the running instance.

**v0.1.0-alpha.3 development preview for Linux x86-64 and macOS arm64.** The protocol stack, selection logic, Linux socket hooks and WARP client run in Rust. The standalone Mac archive supports explicit loopback clients. An optional [macOS capture package](docs/macos.md) builds a Swift host into the Rust executable and includes a separate Apple Network Extension. Live activation and capture still need a signed test on a clean Mac. No signed installer or Windows release is available.

This preview buffers CONNECT headers, compares routes against matching HTTPS targets and cancels stale selection requests. See the [routing and performance results in Chinese](docs/performance.zh-CN.md) for the measurements and their limits.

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
- A macOS 15+ system extension for selected signed applications. It checks the source UID and code identity, passes TCP and UDP to the Rust core and withdraws on lease expiry. Its install and trial commands are documented in the [macOS guide](docs/macos.md).
- A test-only independent reference server supplied by the tester, isolated TLS sites and HTTP/2 and HTTP/3 MASQUE fixtures. See [testing](docs/testing.md) and the [validation record](docs/validation.md) in the source tree.

## Build

Use Rust 1.90.0, Python 3 and Git. Cargo.lock pins the dependencies. Workflows produce test artifacts only. Linux needs a musl C compiler. On Apple Silicon use Xcode command line tools and `bash scripts/build-macos.sh`. Run the following on a Linux build host.

```sh
rustup target add x86_64-unknown-linux-musl
bash scripts/build-linux.sh
```

The archive under `dist/` includes the executable, sample configurations, documentation, dependency notices and checksums. The corresponding source is licensed under [MIT](LICENSE).
