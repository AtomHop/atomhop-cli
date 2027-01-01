# AtomHop CLI quick start

The CLI runs on Linux x86-64 and Apple Silicon. Linux uses embedded eBPF on cgroup v2, with UID or cgroup selectors. It has no ProxyBridge dependency. Routing selected Mac apps requires the official ProxyBridge CLI. For a graphical interface, install [AtomHop Desktop](https://github.com/AtomHop/atomhop-desktop). Read the [Mac safety notes](macos.md) before using AtomHop alongside an existing network client.

## Download and verify

Download the archive matching your machine and its `.sha256` file from [CLI Releases](https://github.com/AtomHop/atomhop-cli/releases/tag/v0.1.0-alpha.6). In the directory containing both files, run the block for your platform. Stop if verification fails.

**Linux x86-64**

```sh
archive=atomhop-v0.1.0-alpha.6-linux-x86_64.tar.gz
sha256sum -c "$archive.sha256" && tar -xzf "$archive" && cd "${archive%.tar.gz}"
```

**Apple Silicon, macOS 13 or later**

```sh
archive=atomhop-v0.1.0-alpha.6-macos-arm64.tar.gz
shasum -a 256 -c "$archive.sha256" && tar -xzf "$archive" && cd "${archive%.tar.gz}"
```

The Mac preview is ad hoc signed and lacks Apple notarization. macOS may block it. Keep system protections enabled. The [Mac guide](macos.md) includes local build instructions.

## Import a subscription or a node list

Run the executable in place. Replace `./nodes.yaml` with the path to your own file.

```sh
./atomhop import < ./nodes.yaml
./atomhop profile
./atomhop run
```

To import a subscription, put one HTTPS URL in a private file with mode `0600`, then run `./atomhop import --url-stdin < "$HOME/.private-subscription-url"`. AtomHop keeps valid nodes and ignores routing rules, app selectors and WARP settings from the subscription. It listens on `127.0.0.1:17897` by default. Choose another port with `--mixed-port` at import time. Downloads are limited to 4 MiB and redirects are refused. If import fails, your previous profile remains in place. Stop the instance before updating it.

On Mac, `./atomhop import --reuse --app org.example.agent --trial-seconds 30` reuses your nodes and selects a single app for a time-limited trial. Check for conflicting proxy software first. If you depend on an existing connection, use the explicit proxy. To remove app routing, stop AtomHop and run `./atomhop import --reuse`.

## Try one node with a local configuration

If you already use a proxy, choose a separate `mixed-port` and `--state-dir`. Start with `warp.mode` set to `off`. When running multiple instances, pass the same instance directory to each command that controls a given instance.

Copy the [single-node example](../examples/basic.yaml) to a private location. Replace the server, port, password and certificate hostname with the details of a node you are authorized to use. The [five-protocol example](../examples/five-nodes.yaml) shows the fields for each protocol. The examples use reserved domains and placeholder UUIDs and keys.

```sh
install -m 600 examples/basic.yaml "$HOME/atomhop.yaml"
# Edit the file before running these commands.
./atomhop check -c "$HOME/atomhop.yaml"
./atomhop doctor -c "$HOME/atomhop.yaml"
./atomhop -c "$HOME/atomhop.yaml"
```

`check` reads your configuration without changing it. Inspect skipped entries by their original index and field. Invalid group references, duplicate names or an empty set of usable nodes prevent startup. Starting with `-c` requires a complete configuration. Quote numeric-looking passwords, UUIDs and short IDs.

`doctor` checks ports and permissions. The example uses `127.0.0.1:7897`. Pick a different port if it is in use. The explicit proxy runs without administrator privileges. Other local accounts on the same machine can reach an open loopback port.

## Verify a client

Leave the first terminal running. In a second terminal under the same account, check the status and wait for `proxy_state` to become `verified` before sending a request.

```sh
./atomhop status --json
curl --proxy http://127.0.0.1:7897 https://example.com/
curl --proxy socks5h://127.0.0.1:7897 https://example.com/
HTTPS_PROXY=http://127.0.0.1:7897 git ls-remote https://github.com/AtomHop/atomhop-cli.git
```

The explicit proxy supports HTTP CONNECT, SOCKS5 CONNECT and SOCKS5 UDP ASSOCIATE. The environment variable above applies only to that Git command. Transparent routing can take care of applications that ignore proxy settings.

## Automatic routing

Run `atomhop use auto` to resume automatic routing. AtomHop checks the active route every 15 seconds and ranks regular routes and eligible WARP routes every 60 seconds. If the primary site fails, it tries the backup. Each site has its own two-second deadline for a complete HTTPS 204 response header.

A candidate must be at least 30 ms faster on the same target for three consecutive rounds. Two independent checks that fail on both sites can trigger failover during the protection period. Fresh two-way traffic on the active route between failures postpones failover. Before committing a change, AtomHop opens a fresh connection through its local SOCKS5 listener. Run `atomhop status --json` to see the verified route and reason. See [routing and performance measurements](performance.md).

## WARP and the exit node

Set `atomhop.warp.mode` to `off` (default), `auto` or `required`. In automatic mode, regular routes remain available if WARP fails. Required mode needs a usable WARP identity and tunnel.

Read the [Cloudflare Application Terms](https://www.cloudflare.com/application/terms/) before registering. Enter `yes` only if you agree. If you have already accepted, you can pass `--accept-warp-terms`. A noninteractive session without prior consent will skip registration. AtomHop reuses the identity after restart. Keep the registration record private and intact, especially after an interrupted request or an uncertain result.

```sh
./atomhop warp init
./atomhop warp info
./atomhop warp verify
./atomhop use A
./atomhop use A --warp
./atomhop use auto
```

`use A` pins exit A and permits either regular or WARP ingress. `use A --warp` also pins WARP ingress. The destination should see an address belonging to A in both cases. Automatic mode may select another exit. A failed manual change preserves the current selection. On restart, AtomHop rechecks the last working route and clears manual locks.

| Status field | Meaning |
|---|---|
| `warp.state` | `needs_consent` awaits approval, `identity_ready` indicates a saved identity and `tunnel_ready` indicates a usable tunnel. A retry state means setup is still in progress. |
| `warp.healthy_candidates` | WARP candidates that passed the most recent round. |
| `warp.in_use` | The active WARP route passed verification with a fresh connection. |
| `capture.attached` | The routing hook is attached. |
| `capture.verified` | A selected application exchanged traffic in both directions on the current route generation. |
| `switch_reason` | `failure` indicates failover. `return` indicates a return to regular ingress on the same node. |

## Route a specific Linux service

The [Linux example](../examples/linux.yaml) uses a test UID. Verify the service account or specify the exact path of a dedicated cgroup. Each Linux rule accepts one unquoted numeric UID or one cgroup path. A UID matches every process under that account. Use `capture.scope` to narrow the scope to a service's cgroup subtree. Exclude management processes and the account running AtomHop.

The process needs cgroup v2, compatible kernel features, `CAP_BPF` and `CAP_NET_ADMIN`. Have your service manager grant only the required capabilities to a dedicated account. If you request transparent routing without sufficient permissions, AtomHop exits. It leaves TUN devices, the default route and global proxy settings untouched.

Clear proxy variables in both the target application and a control application. Open fresh connections and compare the exit and match counters. A system resolver may send DNS requests under a different UID. A UDP query sent directly to a DNS server only verifies that particular path.

## Reload, stop and update

```sh
./atomhop reload
./atomhop stop
```

Reload reads the original configuration file and applies a new route only after validation. Changes to the listening port, routing scope or WARP mode require a restart. On stop, AtomHop releases this instance's hooks and allows existing TCP connections up to five seconds to drain.

State defaults to `$XDG_STATE_HOME/atomhop` or `$HOME/.local/state/atomhop`. Give each instance its own private directory and port. Keep configuration and registration data out of version control. See [Linux installation and rollback](linux.md#installing-and-reverting) and the [validation report](validation.md) for coverage and known gaps.
