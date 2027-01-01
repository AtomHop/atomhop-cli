# Shared engine for AtomHop for Mac

The native host links the Rust static library with the CLI feature disabled.
The standalone CLI keeps its existing file format, commands and capture
semantics. Linux uses its own UID and cgroup path.

## Ownership

A host serializes calls to the workspace ABI in [AtomHop.h](../include/AtomHop.h).
An open workspace owns its private directory lock. The catalog stores parsed
connection credentials locally, so use a private directory and private backups.
The host gets random server IDs, display names, labels, group membership,
measurements and sanitized results. An import URL is consumed once.

The library merges at most 4 MiB and 4,096 definitions per import.
Names, ordering and the configuration label do not determine identity.
A credential or transport change creates an unassigned server. Removing a
server records its known sources, and restoring a removed definition does
not restore route assignments. A previously imported legacy profile starts
with no system-wide assignment.

A group missing from the membership map follows System Route. A group with
an empty member list blocks requests that require its proxy. Startup rejects
empty configured groups. A live removal is applied to subsequent connections.
Switching to system routing is an explicit operation.

## First launch

The workspace accepts only status and authorization requests before approval.
Authorization requires explicit consent. The macOS provider check has one
direct rule for AtomHop, no upstream proxies, and DNS enabled so macOS can
ask for the necessary access. It waits up to two minutes for a provider
receipt and immediately detaches after success. A ten-second trial limit
bounds the ready session. Only a successful check and cleanup persist approval.
Declining closes the host. Reopening an unapproved workspace asks again.

Registration for WARP is deferred until the user starts routing. The host
checks the installed provider separately and refuses to start if it is missing
or conflicts with another network client.

## Routing

The macOS host passes verified application selectors to the engine at startup.
Separate loopback listeners stay bound for the duration of the provider lease.
A follower resolves to the system listener's policy and counters. An assigned
agent has its own policy, eligibility set, current route and byte counters.
Private, loopback and link-local destinations are excluded. A dedicated public
request cannot borrow the system route or an unassigned server. TCP port 22
is subject to this policy. The older per-app CLI profile retains its narrower
scope and its own SSH exception.

The provider profile asks for DNS and sendDomain. When a SOCKS request
carries only a public IP on TCP port 443, the macOS provider listener
can recover a visible server name from the initial TLS ClientHello.
It acknowledges SOCKS before inspecting up to 16 KiB for at most 400 ms.
A subsequent upstream failure closes the connection. It preserves all bytes,
never terminates TLS and keeps the original IP on direct connections.
A missing or hidden name can limit coverage. UDP and other ports do not
use this fallback. Unmatched public IPs are direct at the first three
system levels, except for selected Telegram ranges. Dedicated agents and Full
require a proxy even for public IPs. A provider receipt confirms loading.
A verified route confirms an independent HTTPS connection through a specific
local entrance. Neither by itself proves that macOS captured a particular
application. Validate application identity and DNS forwarding on a separate Mac.

## Coverage releases

The desktop repository supplies the initial editable data and upstream license
separately in Resources/Coverage. The trusted release manifest lives in
[src/workspace/manifest.json](../src/workspace/manifest.json). Its four
SHA-256 values cover the original gfw, proxy, telegramcidr and tld-not-cn text
files, in that order. The data source is
[Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules).

To update the data, review the immutable upstream commit and redistribution
terms, replace the four resources together, increment the manifest version,
and test both repositories before publication. The client reads only the
project's HTTPS manifest and fixed upstream paths. A checksum mismatch, an
unparseable list, an invalid CIDR or a missing Minimal suffix in Balanced
rejects the entire revision. Validated data is committed before publication
to the live matcher. The last usable revision survives network failures.
The update cadence is 24 hours with hourly retries on failure. Updating the
data does not import any server definitions.

## Health and proof

A single scheduler checks active routes every 15 seconds. At a minute boundary
each group can retain two preferred alternatives. Six additional slots rotate
through the oldest eligible paths across groups. One round shares results by
server and ingress, with a global limit of six concurrent operations. The
WARP path retains its same-server ordinary alternative. Two failed rounds
are needed before failover. Speed changes require the same target and a
30 ms advantage in three consecutive rounds. A new selection must complete
an independent 204 request using its own listener and the original network
and membership generation. Health checks and direct traffic are excluded
from the displayed proxy traffic totals.

## Validation

Run the pinned parser and guarded test commands in the macOS workflow.
The workspace fixture uses independent loopback servers, ephemeral TLS
keys and a provider test double. It also checks a real-time peer failure,
controlled-clock failures and bounded checks for 10, 100 and 1,000 paths.
The latter pools use multiple logical paths backed by two reference peers.
The acceptance boundary and local measurements are recorded in
[the test report](../tests/macos/WORKSPACE.md).
