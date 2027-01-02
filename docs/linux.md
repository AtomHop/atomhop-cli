# Linux operations

The supported build target in this preview is `x86_64-unknown-linux-musl`. The Linux executable includes its eBPF programs and runs without ProxyBridge. Start with the explicit proxy on a loopback port. Agent programs may use the proxy independently, with no system settings changed.

## Commands

| Command | Effect |
|---|---|
| `atomhop version` | Print the version of the local executable |
| `atomhop check -c FILE` | Parse the YAML without network access. Report ordinal positions and skipped fields |
| `atomhop doctor -c FILE` | Check loopback port availability, cgroup v2 paths and effective Linux capabilities. No BPF links or WARP registrations are created |
| `atomhop -c FILE` | Hold the instance lock, open loopback listeners and serve until stopped |
| `atomhop status --json` | Read the running instance. Omit the flag for a summary |
| `atomhop use A` | Restrict proxy traffic to A, trying its ordinary connection before WARP |
| `atomhop use A --warp` | Require a verified WARP connection to A. Keep the old choice if verification fails |
| `atomhop use auto` | Unlock the exit and revalidate the previous selection |
| `atomhop reload` | Validate the original file and publish the new configuration only after a verified connection |
| `atomhop stop` | Detach capture, allow up to five seconds for established TCP traffic to finish, then release the lock |
| `atomhop probe -c FILE A,B --parallel --udp` | Diagnose named nodes with at most six concurrent tasks. A standalone diagnostic does not change the selector |
| `atomhop warp init`, `info`, `verify` | Enroll or reuse an identity, show a shortened local tag, or test a fresh tunnel and actual DNS and HTTPS |

Choose one state directory for all commands with `--state-dir` or `ATOMHOP_STATE_DIR`. The default is `$XDG_STATE_HOME/atomhop` or `$HOME/.local/state/atomhop`. Do not share the directory between users. The directory must be private (0700). Device receipts, the last verified choice, locks and the Unix control socket are owner-only. Use a protected YAML file. Configure each instance with its own port, state directory and disjoint capture scope.

The proxy commands never need system-wide proxy environment variables. A program that honors those variables may be pointed at the loopback port on a per-process basis.

```sh
HTTPS_PROXY=http://127.0.0.1:7897 git ls-remote https://github.com/AtomHop/atomhop-cli.git
```

## Transparent capture

Read [the transparent example](../examples/linux.yaml) and verify each UID or cgroup against your own host. The example UID is a disposable test identity. Do not use it blindly. Give each Linux entry exactly one selector, either an integer `uid` or a `cgroup` path. A quoted UID, a combined selector or a path with `.` or `..` components is invalid. The eBPF socket hooks compare the UID returned by `bpf_get_current_uid_gid` within the capture scope. Processes sharing a UID can match the same rule. Use a separate cgroup to distinguish agents that share an account. Matching by cgroup uses the exact cgroup ID at startup. Restart after recreating a selected cgroup. `capture.scope` optionally limits all selectors to a subtree under `/sys/fs/cgroup/`.

The Linux process needs cgroup v2, socket-address hooks, BPF links and `CAP_BPF` plus `CAP_NET_ADMIN` for transparent mode. Use a dedicated service account distinct from the target UID. Do not give those capabilities to an executable writable by other users. Confirm the OS authorization with `doctor`, then confirm actual attachment with `status --json`. Kernel policy can still reject attachment after a successful preflight. Falling back to explicit mode takes a deliberate YAML change.

The hooks intercept IPv4 and IPv6 connect and UDP send operations, save the destination in kernel maps and forward to loopback listeners. They restore the peer seen by getpeername and recvmsg. They pass the CLI itself, loopback, link-local, multicast, unspecified destinations and destination port 22. IP rules can bypass other ranges. An application using an IP directly receives only IP and port matching. The proxy cannot recover a trustworthy hostname by guessing from a shared IP.

Application-issued DNS to an external address is ordinary UDP or TCP. A system resolver contacted over a Unix socket or loopback may make a request under a different UID. That DNS traffic follows the resolver's policy. There is no system DNS replacement, certificate installation or machine-wide TUN. A UDP descriptor may send to up to eight distinct captured peers concurrently. New destinations beyond that limit are denied. Traffic beyond the bounded relay queues can be dropped.

On shutdown BPF links are closed before draining established TCP streams. Unpinned kernel links also close on abnormal exit. A process crash therefore restores native routes and does not enforce an always-on kill switch. A running instance rejects group traffic if all usable candidates fail. Explicit DIRECT rules remain in effect. This behavior does not provide process isolation or a sandbox.

Hysteria 2 reuses a live session within its configured route. After two minutes idle with no open streams, the service releases cached sessions on a periodic sweep. Successful configuration changes retire the previous gateway as existing streams finish.

## Selection

The first successful ordinary candidate is checked through the mixed listener before becoming active. On restart the last verified node and ingress are preferred if the current configuration allows them. Manual locks are in-memory. Startup returns to automatic mode.

- First try a saved route if it is still eligible. In larger pools the first ordinary wave includes one member of each supported protocol, in the order those protocols first appear. If necessary, reserve one spare slot for an eligible IP literal so DNS cannot block the entire wave. Fill other slots in configuration order. The same order applies if the selector reaches the WARP pool. This changes dispatch order only. A blocked confirmation keeps one slot while other probes can finish within their own deadlines.
- With no active route, a candidate gets up to six seconds to prepare its ingress and resolve the server. WARP candidates share one tunnel attempt per batch, limited to five seconds within that budget. Setup, measurement and confirmation all use the same concurrency limit. Each timed HTTPS request still includes the node connection and handshake. Confirmation starts a separate connection with its own two-second deadline.
- The two sites can share the prepared address list for one candidate. Normal DNS policy and cache expiry apply to subsequent checks and application requests. Verbose output separates `stage=prepare`, `stage=https` and failed `stage=verify` events. Successful preparation alone never qualifies a route.
- In auto mode, a late WARP lookup can supply a previously missing server address even if that ingress fails. The CLI can immediately probe the same eligible ordinary server once using the newly cached answer. A WARP lock still excludes ordinary paths.
- Probe the current path every 15 seconds and run a full comparison every 60 seconds. At most six measurements run in parallel. The current path retains one slot during comparisons.
- Request an HTTPS 204 from Cloudflare, then Google when needed. Each target gets a separate deadline strictly below 2,000 ms. A site routed to DIRECT or REJECT cannot validate a proxy.
- Compare observations on the same site within 30 seconds of one another. Obtain an additional secondary reading if a peer needs one. Late batches get a fresh reference. Require three consecutive comparison rounds on the same site at least 60 seconds apart with an improvement of at least 30 ms. Prefer primary-site results, then median time, ordinary ingress and YAML node order. A successful change starts a 60-second hold.
- Two independent double failures can bypass the hold. Require new two-way activity on the active generation between checks to suppress a false outage. A response before the outage cannot extend the hold. The ordinary form of a WARP path continues competing for automatic return.
- Recover in cohorts of six. Start validating a working primary without waiting for a silent peer. Retry the current route between cohorts when its health interval elapses. On loss of IPv4 or IPv6 source connectivity or a large clock discontinuity, invalidate pending work and rebuild the tunnel using the existing identity. A kernel route lookup alone cannot detect all upstream outages.
- Check the exact proposed path through a new connection to the local SOCKS5 listener before publishing it. A failed change leaves the previous snapshot intact. A configuration change or route-source change invalidates stale measurements. Established TCP streams retain their old gateway.

## WARP operation

For a private HTTPS source and an existing WARP identity, use `atomhop import --url-stdin --warp-mode auto < "$HOME/.private-subscription-url"`, then `atomhop run`. The default import mode is `off`. With WARP enabled, a failed system lookup for a TLS proxy hostname can be retried with [encrypted DNS inside WARP](compatibility.md#warp-transports). This may help an ordinary route without sending application traffic through WARP. Cold starts can still fail if both the resolver and the tunnel are unavailable. Neither import counts nor tunnel readiness are a connectivity test. Check for `proxy_state: verified` and make a new HTTPS request.

`warp.mode: auto` requires explicit consent to create the first device. A terminal prompt accepts the complete word `yes`. Without a terminal, an initial enrollment requires `--accept-warp-terms`. A service waiting in `needs_consent` checks its private directory for a ready identity every three seconds. It sends no registration request while it waits. `warp.mode: required` refuses to start without a usable tunnel. The optional `--warp-transport auto|h3|h2` selects automatic negotiation, HTTP/3 datagrams or HTTP/2 capsules. The native userspace IP stack uses a 1,280-byte transmit MTU. The diagnostic timeout override `--timeout-ms` only changes the standalone probe. A successful diagnostic at a longer timeout does not qualify a route for the selector.

Automatic transport selection starts HTTP/3 first. The second [MASQUE UDP port](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/deployment/firewall/) and HTTP/2 normally start after 450 ms. An early failure of the entire HTTP/3 attempt releases HTTP/2 immediately. On a silent network, subsequent UDP ports start 330 ms apart. The last starts after 2.1 seconds.

When QUIC authenticates, pending attempts allow another 800 ms for CONNECT-IP. The first accepted session can also get up to two estimated round trips, capped at 450 ms, to prove its IP path. Later sessions cannot extend that deadline. The first port or transport to pass the IP check wins. An accepted control stream alone cannot cancel the other attempts. If all attempts fail after an IP check failed, the service reports a data-path failure even if another port timed out later.

Reconnections within the same running instance and network try the last working HTTP/3 port first. A network change, completed negotiation failure or HTTP/2 win clears that preference. The port hint is never written to disk. It cannot change the selected proxy server.

Negotiation and IP checks share one ten-second limit. Shorter caller deadlines still apply. A failed negotiation has a two-second cooldown shared by waiting lookups on the same network. Background retries start at two seconds and double up to five minutes. Device registration has its own backoff.

Run `atomhop --verbose warp verify` to separate handshake progress from tunnel checks. Once attached, UDP DNS and HTTPS egress checks run concurrently. UDP can repeat a lost request twice within four seconds. HTTPS must return HTTP 200 and confirm WARP for IPv4 and for IPv6 if assigned. Verification exits successfully only when all applicable checks pass. It does not use a proxy node.

A durable registration intent precedes device creation. The account receipt and pending device key are saved before enrollment continues. A restart resumes the second step if needed. Server throttling defers the next attempt. Loss of the first response leaves an uncertain result, which needs account-side confirmation. Do not erase a receipt to force another registration. Use `warp info` to compare the shortened public-key tag before and after restart.

## Status and exit codes

Schema 1 reports the version, platform, loopback port, config and route generations, mode, verified node and ingress, last switch reason and Unix verification time. `healthy` is a count from the latest completed comparison or initial verification. `warp.state` describes the device or data channel. `warp.healthy_candidates` counts qualifying paths from the comparison. `warp.in_use` requires a selected WARP route that passed the fresh business probe. A connected tunnel by itself is insufficient.

`capture.attached` describes kernel installation. `capture.verified` requires two-way application traffic in the current route generation. `connections.transparent` and `connections.explicit` count opened TCP relays and UDP associations. `connections.udp` is a subset. Selector probes do not contribute to user traffic.

| Exit | Meaning |
|---|---|
| 0 | Success |
| 1 | Other operational error or registration problem |
| 2 | Invalid command, configuration or selection |
| 3 | Unsupported platform capability or protocol version |
| 4 | Missing permissions |
| 5 | No qualifying route, failed probe or unavailable network |
| 6 | Instance, state directory or listener conflict |

## Installing and reverting

A single executable is sufficient at runtime. A verified Linux archive includes an optional Bash installer for per-user updates. The installer requires GNU coreutils, findutils, awk and flock. It creates no service, does not request capabilities and leaves your shell and system settings alone. Use a new private installation directory. Keep the YAML and the state directory separate from it.

```sh
# In the extracted directory after verifying the archive
sha256sum --check SHA256SUMS
prefix="$HOME/.local/opt/atomhop"
bash install.sh install "$prefix"
bash install.sh status "$prefix"
"$prefix/atomhop" version
```

To upgrade, stop the running instance with its own CLI and run the new archive's installer against the same prefix. A new executable is verified and started with `version` before the active symlink changes. A second install of the same build leaves the previous link intact. Leave the previous archive and a private state backup available until verification is complete.

```sh
# Run these separately when needed, with the service stopped
bash install.sh rollback "$prefix"
bash install.sh uninstall "$prefix"
```

Rollback restores the prior executable only. Uninstall removes verified builds and the installer's own links. The installer preserves configuration and device state. Restore any necessary state from a protected backup. Do not delete enrollment receipts as part of an upgrade.

### Verify a replacement

Keep a private backup of the configuration and state, and the previous executable. Confirm the checksum of the new executable before changing a service. Stop the old instance with its own version of the CLI. Run `check` and `doctor` with the candidate, start it with the same user and state directory and verify both a target and an excluded application. If a check fails, stop the candidate, restore the previous executable and configuration, and run the same checks again. An incompatible control client must use the matching version to stop the service.
