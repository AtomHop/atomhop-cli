# Linux test guide

Run the CLI on a disposable x86-64 Linux machine. The release executable serves actual applications. The second executable is the Rust test harness compiled from the same source. It can use ephemeral TLS sites and private MASQUE peers in a loopback network namespace. Keep the test harness and the independent reference server out of distribution packages.

Run `python3 tests/linux/boundaries.py /path/to/atomhop` for an offline check of credentials, incompatible options, receipt permissions, group and rule references, scope validation, and the 4 MiB and 4,096-node limits. It uses a temporary home. The test invokes only `check` and `warp info`.

## Build the two executables

Use the locked Rust 1.90.0 toolchain and the musl target. `cargo test --no-run` prints build metadata without executing the test program on a build host.

```bash
set -euo pipefail
export CARGO_BUILD_TARGET=x86_64-unknown-linux-musl
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
bash scripts/build-linux.sh
export RUSTFLAGS="--remap-path-prefix=$PWD=/src/atomhop --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$CARGO_TARGET_DIR=/target --remap-path-prefix=$(rustc --print sysroot)=/rust"
test_bin=$(cargo test --locked --release --no-run --message-format=json |
  python3 -c 'import json,sys
items = (json.loads(line) for line in sys.stdin)
print(next(t["executable"] for t in items if t.get("executable") and t["target"]["name"] == "atomhop_core" and t["profile"]["test"]))')
cli="$CARGO_TARGET_DIR/$CARGO_BUILD_TARGET/release/atomhop"
sha256sum "$cli" "$test_bin"
```

If cross-compiling, copy the two executables and the `tests/` tree to the Linux machine and set `cli` and `test_bin` to their new paths. Never transfer a node configuration, a device receipt or a capture from a production installation.

## Run without privileges

```bash
"$test_bin" --test-threads=2
python3 tests/linux/cli.py "$cli"
python3 tests/linux/trojan_wire.py "$cli"
```

The CLI smoke test sends HTTP CONNECT and SOCKS5 requests to an echo listener on the same machine. It checks refusal of plain HTTP, an unsupported authentication method and a rejected route. It also checks a second start, a busy port, a malformed file, a FIFO, status reporting and clean shutdown. An independent Python TLS peer checks the Trojan TCP and UDP framing on loopback. The two ignored Rust entry points need a fixture and are run by the isolated suite.

## Run the independent server suite

Use a lab machine with cgroup v2, IPv6, BPF socket hooks, glibc with built-in DNS resolution, Python 3.11, Bash, OpenSSL, Git, iproute2 and util-linux. Run with root access to **that machine**. The harness creates a fresh network namespace and a temporary cgroup per scenario. It requires a writable cgroup subtree and permission to load BPF programs. Choose a private directory on an executable filesystem for temporary binaries.

The tester supplies a trusted standalone sing-box server binary. The reference used in the validation was version 1.14.11. Its SHA-256 was `3e061edbe5b44c1d6fcaa56858ed68bd3dec500151c2d183f7788dbc130b04a5`. Inspect the source and verify the reference binary before running the suite with elevated privileges. The Python driver starts it solely as a server. AtomHop does not include it.

```bash
reference=/path/to/trusted/reference-server
sha256sum "$reference"
sudo bash tests/linux/suite.sh "$cli" "$test_bin" "$reference" quick
sudo bash tests/linux/suite.sh "$cli" "$test_bin" "$reference" full
sudo bash tests/linux/suite.sh "$cli" "$test_bin" "$reference" lifetime
sudo bash tests/linux/suite.sh "$cli" "$test_bin" "$reference" stability
```

| Suite | Checks |
|---|---|
| `quick` | Unit tests, CLI under an unprivileged UID, independent protocol interop, capture and cleanup, small HTTP/2 and HTTP/3 matrices, bad authentication, bad reloads, port rotation, application traffic, independent probe deadlines, resolver attribution and tunnel replacement after a network change |
| `full` | All quick checks with 100 fresh connections in every matrix cell, independent listener restarts, AnyTLS idle recycling, recovery during a search across 60 slow peers, ordinary and WARP fault scenarios at real timer intervals |
| `lifetime` | Checks that the socket backing an actively used Hysteria 2 session stays open for 615 seconds. It then checks idle retirement and a clean reconnection |
| `stability` | Two simultaneous two-hour runs, each with its own cgroup, isolated addresses, fixture servers and process. One begins on ordinary ingress and the other on a local HTTP/3 MASQUE peer |

The isolated suite accepts no real subscriptions or device tokens. It generates keys, server configurations, local HTTPS sites and distinct per-path response markers at run time. Tests direct their own traffic to addresses assigned only inside a namespace. They use a test cgroup and disposable numeric UIDs. The independent listener suite also rejects VMess requests with a simulated clock offset of ten minutes in either direction and confirms a fresh request at the correct time. The Hysteria 2 port-rotation fixture drops two downstream datagrams during a large response and checks the received bytes. These tests use only synthetic traffic. The glibc test runs fresh lookup processes in disposable filesystem roots and checks both direct queries and requests delegated to a loopback stub. It verifies server replies and capture counters for each upstream UID on ordinary and local HTTP/3 MASQUE paths. It never changes the host resolver configuration. Separately observe how actual applications use the system resolver before enabling a host policy.

The startup timing test delays one candidate's confirmation longer than its deadline. A second candidate replies during that delay and can only reach the primary site. It must win on the first attempt without a recovery cycle. The reload test breaks the active node's credentials while another node is healthy. The old route and generation must survive. A separate check monitors the release of the old connection pool after a successful reload.

The stock executable also runs a separate test against all ten reference configurations. Each node must deliver a TCP connection to the correct local destination, reject the untrusted application certificate and return a valid UDP DNS response. A nonzero diagnostic exit is required in this negative TLS test.

Each full matrix covers ten transport combinations, two node ingresses and three ways for an application to connect. The matrix counts a fresh HTTPS connection only when the expected response marker arrives. A successful command exit or a positive latency by itself is insufficient. The same suite checks an unselected UID, IPv6, raw UDP DNS and SOCKS5 UDP. Negative cases check that the verified route and generation survive rejected changes. Do not add repeated transports or protocols together to inflate the five-protocol release gate.

## Check a packaged upgrade

Extract a verified archive and pass its directory to the lifecycle test. Optionally supply a trusted earlier Linux executable as the second argument. The test uses a fresh temporary home, rejects an interrupted transfer, checks the install lock and tests rollback in both directions if a previous executable was supplied. It verifies that uninstall preserves unrelated files.

```bash
python3 tests/linux/install.py /path/to/extracted-package /path/to/previous/atomhop
```

## Verify a real path separately

Use only an authorized device and endpoints. Preserve previous receipts and credentials. Keep any fault injector outside the CLI and restrict it to the disposable test process. Check the independent management connection and the excluded applications before and after the test. The public path is optional for development and required for release evidence.

1. Confirm the CLI version, permissions, service state, port ownership, existing routes and DNS behavior. Start with a disposable scope and an unused loopback port.
2. On a new authorized device, approve the terms explicitly. Verify that the saved identity is owner-only and that a restart reuses it. Never re-register to reproduce a test.
3. Compare ordinary and WARP probes to the **same** node. Verify a fresh application connection through each ingress and compare the final egress at a trusted endpoint. Keep diagnostic timeouts separate from the strict selector deadline.
4. In auto mode, interrupt only that test instance's ordinary link. Record the two failed health checks, selected ingress, reason, generation and fresh response. Restore the link and retain all comparison rounds. Only three qualifying comparisons may trigger a speed-based return.
5. Exercise a complete node outage and recovery in an isolated scope. Keep application failures during faults separate from steady-state observations. Confirm that stopping the test leaves no capture link, modified system route or active test listener.

Keep raw observations in private storage. The distributable record should contain only aggregate outcomes, executable hashes, test scope and known gaps.
