# Bounded NetBird reports and local views

This change addresses report loss and misleading presentation for a large peer
roster. It does not establish a tunnel crash or out-of-memory root cause. The
SDK still creates its complete connection snapshot before our projection; that
SDK allocation is outside this wrapper's bound.

## Profile without NetBird

When an active VPN profile has no NetBird outbound, route diagnostics say so
and omit peer checks. The local `netbird-status` result then reports
`configuredInRunningProfile: false` and carries no peer rows. A configured
module can separately be connecting, disconnected, or missing a fresh report.
The controller derives profile presence from the configuration of the running
engine for the same VPN intent generation. An unavailable or conflicting
observation leaves the field unknown.

## Peer probe results on Android

The latest manual check appears above the roster. The engine includes optional
`diagnostics.echo_counts` with exactly `replies` and `no_reply` from the same
bounded job. They must add up to `coverage.checked` and account for every
visible outcome. Unchecked peers include invalid targets and peers outside
the retained window. A continuation captures another roster, so its counts
replace the previous job. The app never adds results from different jobs.

Only a finished, current job with planned checks can supply the summary.
It expires 60 seconds after the recorded finish, even if a different page
or a fresh connection sample arrives. A known zero differs from missing data.
Older engines and contradictory totals leave valid page evidence available.
The page breakdown includes its range within the roster. A missing ICMP reply
does not establish a service outage. The assigned resource has its own check.

An unknown or retired network, a controller snapshot older than 25 seconds,
contradictory coverage or unknown row states suppress the breakdown. A stale
running job cannot claim current progress. The UI displays a terminal job's
own finish time in the handset time zone with its UTC offset when both
timestamps are ordered, plausible and present. A newly received report can
still describe an old job. Refreshing the list never refreshes its finish time.
No new command, poll or provider request is needed.

The emulator gate requires six NetBirdProbeEvidenceTest cases covering
partial and complete rosters, continuation offsets, age boundaries, malformed
data, timestamp order and the transition to stale results in the dark UI.
Live Cloud and physical network acceptance remain separate.

## Owned memory and coverage

Our connection projection contains at most16 peer rows. The diagnostic job
retains at most1024 results and independently owned valid probe targets; it
does not retain the complete SDK peer slice for its worker lifetime. Display
strings and numeric fields are bounded before serialization.
Already redacted local startup errors retain readable text within512 UTF-8
bytes, with an explicit limitation marker; they are not silently treated as
enumerated codes or written to durable logs by this view.
A diagnostic
snapshot projects at most16 results before JSON encoding. The combined overlay
report remains within64KiB without discarding the connection header because of
an oversized roster. Failed component projection is explicitly unavailable.

Each peer/result section has `view` metadata: `page`, `page_size` (16), `total`,
`retained` (at most1024), `shown`, `omitted`, `pages` (at most64), and `request`.
Counts are integral and nonnegative; `omitted=total-retained`. Empty views have
page0 and pages0. Requested pages are clamped if the roster changes. A short
page never silently skips the remaining rows.

Diagnostic `coverage` reports `total`, `planned`, `checked`, `unprobed`, and
`omitted`. Planned counts valid admitted targets, checked counts actual reply
or no_reply outcomes, and `unprobed=total-checked` includes omitted and invalid
targets. Only a full check can be completed. Incomplete coverage is partial or
cancelled; a missing ICMP reply does not establish that a peer or tunnel is down.
The existing four workers, per-peer and whole-job deadlines, cancellation,
network epochs and actual-worker admission ownership remain in force.
An epoch change immediately after snapshot-watcher retirement now terminalizes
only the captured preparing job. It cannot leave diagnostics permanently busy
or change a newer job. A deterministic test reaches that exact ordering and
requires a subsequent real diagnostic job to complete. Retired samplers cannot
publish another owner's cache or import its page request.

## Read-only local selection

The private UI/ADB view command is closed JSON, limited to 1024 UTF-8 bytes.

```json
{"kind":"overlay-view","section":"peers","page":1,"request":"example-view-1"}
```

Only sections `peers` and `diagnostics`, pages 0 through 63 and request IDs matching
`[A-Za-z0-9_-]{1,64}` are allowed. Duplicate, missing, unknown, mistyped and trailing fields are
rejected before any state change. The command only selects a view of existing
state. It cannot start probes, call the SDK, reconnect, change a route or policy,
or create a new overlay owner. Existing sampling supplies the correlated page.

The host admits one outstanding page request per section. The peer list and
the diagnostic results can advance independently on the same worker. Each tap
selects a page once. The host can read the existing bounded cache up to four
times over 5.5 seconds and publish a matching receipt before the next heartbeat.
It abandons this follow-up after seven seconds or on a change of network or
runtime. A request on the new network immediately replaces the old
callback for that section. Even a callback that was already reading the
cache cannot release the new request. Ordinary sampling continues at
its existing cadence.

The UI waits eight seconds for its own request ID, then enables a manual retry.
A late receipt clears the warning only while it still matches the last request
for that section. A changed intent generation, profile or physical network
retires the wait. If the roster shrinks, the response may contain a lower page
number. A missing response leaves the VPN unchanged. Legacy reports retain
explicit facts and display unknown values for missing or malformed fields.

## Acceptance boundary

The first full report run44135415802 reached instrumentation but all three
emulator jobs hit their one-hour job limit without JUnit reports. Its log does
not identify the last started test, so the location of the hang remains unknown.
The new paging tests now advance frames during real scroll actions and restore
their original clock mode even on failure. Their pending-request, command-count
and8.1second timeout assertions remain. A scroll may not consume an entire
8second pending interval.

The packaged JNI test constructs an unstarted, direct-only runtime through the
public seven-argument API. The generated Runtime has no public zero-argument
constructor. The test never calls Start, uses an owned null-device descriptor,
requires all three view calls to return false and all Protector calls to stay
zero, and closes the runtime and descriptor. The eight new cases emit only
allowlisted test lifecycle identities and fixed JNI phases. A20minute host
instrumentation deadline fails the harness before external scenarios; it does
not claim that interruption stops JNI. Disposable-emulator cleanup follows.
These markers are diagnostics and cannot satisfy any passing-outcome gate.

The following run44153507385 completed instrumentation instead of hanging;
API29 exposed two paging assertions that read semantics after only one paused
clock frame. A matching response clears pending through a LaunchedEffect and
needs a following recomposition. The test now waits at most256ms of virtual
time for each matching acknowledgement, retaining its existing assertions.
Unrelated and retired responses receive three frames before their negative
assertions, so a delayed erroneous clear cannot hide behind the first frame.
The explicit8.1second timeout and command-count checks remain. This is a
test-clock propagation correction, not evidence of a production paging bug.
The first helper revision in run44161867003 incorrectly queried synchronized
semantics inside a main-clock callback, which runs on the UI thread. The
framework rejected that helper on all APIs. Queries now run on the test thread
between at most16 individual frames, preserving the same256ms bound. The
failed helper run remains a failed acceptance attempt.

Exact source Actions must retain all prior JVM, Android, native ordinary/race,
coverage, contract, ABI, artifact and privacy gates and execute the new bounded
projection, parser, ownership and UI cases. Source CI, protected merge/main CI,
and an installed Xperia USB/Wi-Fi check are separate stages. Large real Cloud
rosters, full SDK memory bounds, the shared resource governor, LTE, battery,
natural Doze and endurance remain separate open requirements.

## Control connection on the home screen

A running VPN profile that includes NetBird shows a separate line below the VPN
state. It describes the module, the management and signal connections, and the
direct or VLESS transport when the two reported mode fields agree. Individual
peer reachability and resource probes remain in route diagnostics. An optional
offline peer has no effect on the main VPN state.

Only the current engine generation and physical network epoch can supply a
connection status. A network change discards the cached report. Cached SDK
data from before that boundary, observations older than 25 seconds and unknown
channel fields display a wait for fresh data. Rendering uses the existing
controller snapshot and starts no additional network requests.

## Selected VLESS proxy

The proxy label describes the current TCP selection for a new connection.
An established session can still use its earlier path. A URL-test group can
have a UDP selection while TCP is unsettled. In this case, the status waits
for a TCP selection, even if the UDP member also supports streams.

The native report follows the selected group members to a TCP-capable VLESS
outbound. Missing, cyclic or unresolved selections leave the label empty.
Android also drops the label for inactive, inconsistent or stale reports.
The configured transport, peer list and diagnostic results remain independent.

## Open TCP connections

For an active VLESS underlay, the secure NetBird screen can show two
observations from the same refresh. One names the group's current choice
for the next dial. The other summarizes the TCP connections still held
by the SDK. The two names can differ after a group switches members.

The root dial still runs through the normal selector or URL test. A
per-dial observer follows its declared group choices to the first VLESS
leaf. A later selection inside that leaf's carrier cannot replace it.
A successful dial contributes to the count only while its connection
wrapper is registered in the current network epoch. Close and network
reset withdraw the observation. Failed dials never enter the count.

The optional local report field `tcp_path` has exactly three fields.

| State | Count | Proxy |
| --- | --- | --- |
| `idle` | 0 | Empty |
| `single` | 1 to 65535 | One confirmed leaf name |
| `multiple` | 2 to 65535 | Empty |
| `unknown` | 0 if unavailable, otherwise the observed count | Empty |

If any connection lacks complete selection evidence, the UI cannot name
a single proxy for the set. Direct mode never includes this field. The
fallback header cannot retain it. The Android screen drops it when the
owner or sample becomes stale and keeps handshake, relay, and resource
checks separate. A registered TCP connection alone cannot prove delivery.

Local route profiles can have longer UTF-8 tags than managed profiles.
Only a local owner can publish `label_limit` equal to 256 for these tags.
The ordinary 96-byte limit and the peer name limits remain in place.
No socket address, destination, credentials, or payloads are added. The
per-connection tags live only in memory. The support and telemetry schemas
remain unchanged.
