# Managed adaptive TCP runtime

Within each existing fair round, recovery remains first. An incumbent recheck
already selected by a group's local rules now precedes another group's optional
reserve turn. The coordinator preserves CPU-only yield debt, the same native
owner, pending work, start accounting and local candidate selection. A signed
two-group virtual-clock regression holds an overdue incumbent behind an eligible
reserve, then requires its confirmation first and permits the reserve only after
the same owner's completion and existing five-second start spacing.

This narrow ordering does not change the existing in-group choice between a
60-second maintenance turn and a still-fresh optional comparison. That cadence
decision, a complete future reservation calendar and the common resource governor
remain open. The source test uses actual ephemeral policy signatures and synthetic
native reports; it does not establish physical traffic or energy acceptance.

The negotiated `route.adaptive-tcp.v1` primitive accepts key-bound configure
policies using compiled algorithm `m4-graph-tcp-v1`. The closed protected wire is
specified by [`adaptive-runtime.schema.json`](../contracts/v1/adaptive-runtime.schema.json).
Graph metadata describes eligibility; only a fresh actual native check receipt
can authorize a data path. A caller cannot replace the signed `route_checks`.

A managed policy can require checks on both adaptive groups and ordinary
outbounds. Each concrete outbound is checked through its own signed plan.
Both kinds share the device's start budget. A required route needs its own
fresh observation after activation begins. On a mode change the client discards
obsolete results and pending ordinary checks. Manual single-route checks use
the same admission rules.

Go and Kotlin use dedicated duplicate/presence/canonical decoders. The original
wire's UTF-8 bytes and number lexemes are retained before JSON normalization.
Limits remain196608 wire bytes,262144 assigned engine bytes,500 normalized
profiles,16 managed TCP groups, four hops,32768 shared decoded tokens and depth16.
The rendered native config has a separate524288 bound for owned TUN/DNS/overlay
material; this does not broaden the assigned policy or wire limits.

Managed VLESS/XHTTP catalogue profiles accept the closed native `xmux` object.
Its five range limits use nonnegative 32-bit integers or exact inclusive
`{from,to}` objects. Only one of `max_concurrency` and `max_connections` may
have a positive upper endpoint. The keepalive period is a signed 32-bit
integer in seconds. Provider spellings and string ranges require normalization
before signing. Android passes the validated catalogue bytes through unchanged.
Hosted coverage verifies this preservation and sends a synthetic payload
through the native catalogue's SOCKS and XHTTP/h2 chain with XMUX enabled.
The signer requires `route.xhttp.xmux.v1` when the adaptive catalogue or an
outer XHTTP outbound of the same adaptive assignment contains `xmux`. The
device verifies that exact requirement against the signed configuration and
checks its recorded capability approval before activating the assignment.

The actual native box registers the managed outbound before options decoding,
then binds its catalogue/hub to that exact registry, router and manager before
Start. No uninitialized adapter or missing selection may borrow a default route.
Configured adapters, dynamic paths, socket holds and unknown constructors retain
their resource reservation until actual retirement. Dynamic UDP/ICMP and NetBird
SDK underlays through a managed group are rejected explicitly.

The local owner derives an opaque scope from a random nonce, native network
epoch, policy/runtime context, wire hash and physical mode. A synchronous bounded
own-UID Binder call invalidates it on every Java network epoch, including loss,
captive and validation-only changes, before publishing the new context. SDK work
runs on one separately owned worker. Cancellation never frees a blocked worker.
BOOTTIME fences apply before subsequent I/O as well as receipt publication.

The private controller serializes this transition. It gives the peer fence and
adaptive invalidation a single 500 ms budget, including queueing. A dedicated
worker makes the blocking Binder calls. The UI runs in a different process.
An overdue operation retains its only slot until the worker actually returns.
A timeout starts retirement of the verified owner. The controller resamples
the latest physical candidates after exit and lock release. It never applies
an abandoned reply to a replacement host.

The Android coordinator scans the bounded frontier, confirms actual native
receipts and commits/discards them once. Lost acknowledgements retry the same
receipt, then request real isolated host retirement; no timer pretends resources
were freed. Fresh exit contradictions withdraw only the affected group's active
flows. An uncertain target/reserve result cannot overwrite another healthy path.
Context-specific negative memory never classifies an unattributed timeout as a
confirmed bad proxy.

When checking a policy change from the app or ADB, read `routeHealth` in the
current lifecycle status. `measurementRevision` identifies the configuration
that owns the observed route. While the lifecycle revision is missing or changing,
wait for the new policy's measurements before using its status or latency.
A matching revision allows the app to display measurements from its current
owner again. [Route status implementation](../app/src/main/kotlin/io/syn443/android/vpn/RouteSnapshot.kt)

A failed check is a separate observation with a compiled finite reason and an
actual native BOOTTIME completion timestamp. Local admission/operation limits,
constructor failures, cancellation, expired budgets and panic remain uncertain.
Only a fresh independently checked replacement for the same group and native
context may trigger immediate recovery. The old path enters context-specific
negative memory after the native selection acknowledgement, and only within30s
of the actual failed check completion; delayed delivery cannot refresh it. A
failed reserve never degrades an independently healthy active path. Backward or
out-of-range coordinator clocks require actual host retirement.

Initial recovery takes priority over maintenance. The coordinator bounds attempts
to8/minute and128/hour across its groups and context rebinds. Healthy metered
maintenance confirms the current route. Optional unmetered exploration requires
adequate battery and no power-saving mode. The active path stays selected for at least 60 seconds during voluntary optimization.
The coordinator timestamps successful observations when the native payload check
finishes on the Android boot clock. Waiting for the selection acknowledgement does
not extend the freshness window in route status or defer the next routine check.
A receipt without a timestamp uses its request start. A receipt with a malformed
or out-of-window timestamp is discarded. The hold time for a newly selected path
still starts when the selection is acknowledged.

A reserve must improve latency by at least 20% and more than 15 ms on three consecutive
checks against a fresh baseline. A voluntary switch also requires a full window of
five successful checks. A stale baseline schedules a check of the current path.
An independently confirmed outage can use a freshly verified replacement immediately. Native
`probeMs` excludes adapter construction time. These are local coordinator bounds,
not a claim that all SDK/telemetry/diagnostic work already shares one governor.

The controller derives ordinary Wi-Fi and cellular modes from the physical
transport. A current home proof or a cellular classification can specialize
the mode before a bounded, policy-authorized local override is applied.
A mode change invalidates evidence from the previous network context.

[Actions acceptance](TESTING.md), signed policy delivery, actual TUN traffic
and recovery on physical devices require distinct evidence. Hosted fixtures
use synthetic profiles.

## Lease renewal and bounded search continuity

A normal five-minute signed lease renewal must not restart a still-authorized
search or discard a healthy selected path. The identity worker prepares an
execution-authority stamp after the existing signature, assignment and engine
checks. Only revision and the four signed lease timestamps are excluded. The
complete remaining payload, exact engine, signer, full pinned root set,
bootstrap authority and installation trust anchor participate. The parent
assignment renewal predicate is shared without relaxing its phase, epoch,
revision, capability, gate or key-binding checks.

The VPN handler reads this prepared metadata under the current assignment
ticket, exact envelope, boot and deadline. An equal stamp may update the policy
revision label while preserving the same native scope, pending one-use receipt,
selection, failure memory and search position. It does not acknowledge a native
lease extension. An expired old owner, a changed boot or a backward clock
requires actual host retirement; a newer signed lease cannot revive that owner.
Other authority, content, mode or runtime-context changes retain the hard reset.
Missing installation-trust evidence permits only strict per-envelope identity,
so it cannot establish continuity across renewals.

Frontier expiry can resume from an opaque, RAM-only mixed-radix position bound
to the exact graph instance, immutable metadata, group, full context and effective
warm hints. This position carries no metric, lease, path authorization or native
receipt and is neither serialized nor accepted over an API. Restoring scans at
most64 template bounds and four digits; subsequent candidates still pass current
eligibility and fresh native checks. Context or clock invalidation permanently
disables that cursor's resume. A64-candidate CPU quantum yields to the next group
even when it finds no eligible candidate. Total8/minute and128/hour admission
limits survive force and context changes.

These changes require named signed-policy, cursor and Android continuity outcomes
in Actions. They do not by themselves establish actual managed-chain acceptance,
unlimited search under changing network conditions, a common energy governor or
a recovery reserve after routine checks consume the hourly budget.

### Failure fence transfer

When the live service has already proved an unchanged physical path and policy,
the negative-history transfer also requires a strictly newer network epoch.
It carries the original observation and deadlines, including an active
half-open hold. The new owner cannot claim the previous trial's result, and
the old hold still excludes another early retry. Verified readiness needs a
new observation under the current owner.

This transfer is process-local. Restart recovery requires an independently
re-established physical-network identity and a checkpoint scoped to the
authorized policy and monotonic clock. The existing storage for probe budgets
does not provide that route-specific identity.

## Recovery capacity and passive symptoms

The next candidate keeps the hard8/minute,128/hour and five-second start spacing.
Routine maintenance/exploration has an additional6/minute and96/hour ceiling.
No-route and confirmed recovery work may use the remaining capacity; routine
work cannot consume it. Due recovery groups precede routine groups. The same
bounded128-record ledger survives force and context changes, and an invalid or
backward clock seals admission. Maintenance is spread over the group count:
max(60s, ceil(groups * 3600s / 96)), giving600s for16 groups. These are local TCP
coordinator limits, not a common SDK/diagnostic/telemetry governor.

A group that spends a CPU quantum without starting I/O yields to other due
groups before competing again, even if it needs recovery. This fair-round state
is bounded by16 groups and cannot be erased by force. A manual refresh requests
a routine current-path check without discarding its actual measurement time or
borrowing recovery capacity.

Each group retains at most one candidate already read from its frontier while
admission or handoff is pending. A storage refusal or confirmed pre-JNI
rejection leaves that candidate eligible for the next fair turn. Any prepaid
budget remains charged. A matching native outcome advances the frontier, and
an owner or route-context change clears the retained candidate. Retention does
not supply a route result or authorize packets.

If a rejected handoff had already acquired a half-open trial, its retained
candidate waits for that trial's original deadline. A manual check keeps the
deadline. Other due groups still get their normal turns, and a later probe
requires a new admission.

Actual admitted TCP read/write failures can request a fresh check through the
existing heartbeat. A selector has one bounded hint slot. Three independent
owned flows must complete with a finite recognized network error inside30s;
each flow counts once. EOF, cancellation, caller deadlines, local refusal,
panic and unknown errors contribute no evidence. There is no destination history,
traffic content, extra timer, worker or I/O. Dial failures and silent blackholes
are deliberately outside this passive signal; paced active checks remain needed.

Every actual native commit captures a safe-integer selection token in its exact
consumed proof. The selected acknowledgement echoes that token and the consumed
receipt; the latter is diagnostic data and cannot authorize a replay. Captures
from draining A or an earlier A->B->A selection cannot affect the current path.
Read/write observation takes only the existing pool mutex and retains real
operation/flow ownership. The stream lifetime, not its initial30s dial budget,
controls eligibility. Token/sequence exhaustion disables only the hint lane.

The controller accepts at most16 closed hint records, under the current native
epoch/scope and matching acknowledged selection token. A newer sequence and a
fresh actual BOOTTIME completion are required. Duplicate heartbeats do not refresh
the timestamp or mint work. A hint changes no verdict, quarantine, selection or
readiness: it schedules a budgeted current-path check. Any replacement still
requires fresh native proof and the exact matching selected acknowledgement.
Busy or pending work keeps its admission until actual completion/retirement.

Actions requires eight additional actual native roots in both ordinary/race
suites (53 total), six budget JVM roots and seven Android controller roots.
Each API29/35/37 matrix requires279 unique actual outcomes without failures or
skips. Synthetic controller reports do not establish packet or physical proof;
signed managed-policy deployment and actual USB/Wi-Fi chain recovery stay separate.

### Rolling stability in the live coordinator

Each comparison group retains at most five attributable outcomes per path over ten minutes. Three failures in that window mark the path degraded. Three consecutive fresh successes clear the degradation. The coordinator accepts a failure from an explicit exit mismatch or a failed incumbent check corroborated by a working replacement and its native selection acknowledgement. Common target failures and passive traffic hints alone supply no path-quality sample.

For a voluntary switch, the reserve needs five successful checks in its current window, three consecutive confirmations of the improvement and the existing hold time. Renewing only the policy lease preserves the measurements. Selection takes effect only once the native engine acknowledges the matching receipt. A confirmed stable reserve can replace a degraded incumbent even when that reserve is slower. A sole usable path and corroborated hard failure still use the existing recovery rules. Samples belong to the current physical, policy and native execution context. Up to 64 paths retain history. The ten-minute pilot window uses elapsed time and consumes no extra background probes on its own.

## DNS failures during recovery

For a completed adaptive dial, a typed DNS failure can carry one of
`dns_not_found`, `dns_timeout` or `dns_failed`. The native client captures
the category before it discards the original error. The report contains
no resolver address, destination or exception text. In a multi-step check,
only the leaf that determined the failure can supply this cause.

Both Go resolver errors and sing-box DNS response codes are recognized.
NXDOMAIN maps to `dns_not_found`. SERVFAIL, REFUSED and other valid
nonzero DNS failures map to `dns_failed`. This applies during the initial
dial and when resolution is deferred to the first TLS write. Text resembling
an error code cannot establish a DNS failure. A late response cannot turn a
cancelled or expired check into a new observation.

A fresh DNS failure permits checking another authorized path within the
existing budget. A switch still requires a successful binding to that path.
The switch does not turn the original DNS observation into a failed proxy
session. A subsequent failed connection needs its own evidence. The client
cannot tell from this category whether two groups used the same resolver.

## Setup cost for a common exit path

The adaptive coordinator also compares independent paths within a
single group when every hop has the same recognized session type.
This covers HTTP, a matching SOCKS version and comparable VLESS TCP
or WebSocket sessions. A chain with fewer sessions can replace a
steady path only after five successful checks, three consecutive
confirmations of the advantage and the usual
switch interval. A degraded path can still yield to a slower reserve.
Unknown or mixed session types keep the latency thresholds. Session
counts estimate setup work. They do not measure battery usage.

When a healthy route and a candidate use the same ordered exit profiles, each extra upstream proxy adds a session to establish. The coordinator uses this structural estimate to prefer the shorter path after three consecutive confirmations within a full window of five successful checks, even if its application probe took longer. A lower latency alone cannot promote a longer prefix to that same healthy exit. Comparable paths with unknown relative setup cost keep the existing latency thresholds. Confirmed path degradation and recovery take priority. The device still requires a live native receipt from the authorized path to switch.

## Answers on the current managed TCP path

Expanded route details can display the number of TCP sessions that received
a response after the current choice took effect. This applies when the TUN
routes directly to the managed group. Nested static wrappers are excluded.
The outer connection manager binds the winning socket after dial success.
The first positive write back towards TUN counts once. Handshakes inside
the chain, probes, DNS clients and later writes cannot increment the count.
A draining connection remains usable but cannot credit a different choice.

Each selector retains a saturating 32-bit positive count and the last
first-response time on the Android boot clock. A fresh selection resets
both, even for an identical path. The existing private heartbeat includes
at most 16 observations. If necessary it drops the whole optional array to
preserve the 32 KiB limit and the original selection receipt.

The controller compares the scope, group, ordered hops and exact selection
token with the acknowledged choice. Only a fresh successful route with a
matching observation at most 60 seconds old can show a count. No new
probe or timer is involved. The number describes the current selection
period. It cannot confer readiness, verify a public exit IP or identify
a destination. The UI requests it locally when details are expanded.
It is excluded from external control responses.
