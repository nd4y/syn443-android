# M1 route evidence and Android lifecycle

This stage adds per-outbound route evidence, not a universal reachability claim.
Every configured outbound has a row, including unused and unmeasured paths.
`routingRules` counts references to that outbound. An available TUN, optional
NetBird SDK or another successful outbound cannot make an unmeasured row work.

The optional client configuration field `route_checks` assigns a profile:

```json
{
  "outbounds": [{"type": "direct", "tag": "internet"}],
  "route": {"final": "internet"},
  "route_checks": [{
    "outbound": "internet",
    "required": true,
    "checks": [{"method": "https_204", "target": "https://probe.example.org/generate_204"}]
  }]
}
```

At most16 profiles, four checks each,64 total and24,000 UTF-8 bytes of profile
metadata, using all-of semantics. Supported
methods: `tcp`, `ssh_banner`, `tls`, `https_204`. HTTPS requires normal certificate
and hostname verification, status204, no body/transfer encoding and no redirect.
TCP means dial/transport establishment, not an application response or proof of
country; lazy proxy transports may provide weaker destination evidence. Use TLS,
SSH banner or HTTPS when application/data-path proof is required. An SSH banner
requires `SSH-2.0-`. New primitives and all/any/quorum trees remain capability work,
not silently accepted fields. Profiles and targets are configurable, without RU,
NON_RU or private-target assumptions. Missing profiles stay unverified.

Native probes use the requested outbound's actual DialContext, including detours
and selected groups; there is no direct fallback. Measured path IDs show selector
choice and detours. A changed selected path invalidates the sample. The profile is
client metadata and is removed before native configuration parsing. Successful
probes do not establish every routing-rule predicate, every destination/protocol,
exit geography or resilience of untested peers.

One batch, two workers,3s per check and30s total. Cancellation retains admission
until old workers drain; a non-interruptible call cannot grow the pool. No probes
are admitted outside the managed lease; a shortened lease cancels existing probes.
Native monotonic sample time, intent/network/activation/engine/config scope and
request ID are retained. Repeated heartbeats never refresh observation time.
Each result must be sampled on the shared boot clock at or after its request.
A pre-request sample leaves that route waiting for current evidence while the
batch runs. If the batch ends without a current sample, only the affected row
becomes incomplete. Fresh sibling results keep their original observations.
Records live only in controller RAM; no targets, credentials or exception text
enter event logs. Local UI labels can contain private profile names and must not
be copied into public evidence.

States distinguish off/unavailable/unverified/checking/working/failed/stale/
incomplete. Freshness lasts120s; automatic configured checks run no faster than
once60s through the existing supervisor, with a manual check/cancel option.
Unknown, stale or failed required evidence prevents Online. An optional failure
does not restart the engine or withdraw independent traffic. Existing HTTPS/TUN
readiness remains required too. Cancellation/incomplete evidence is not a proxy
failure and does not consume the heavy restart budget.
If global readiness fails while a current assigned-target route still works, the
overall status is Degraded. Independent private traffic is retained; that partial
success never hides the failed global requirement or becomes Online.

ADB commands: `routes-status`, `routes-check` (optional `route-N` argument),
`routes-cancel`. These do not Connect or change user intent. `status.routeHealth`
uses the same memory view as UI. No check starts while Off; unassigned profiles
are visible. Labels/target settings require ordinary protected configuration import.
For now profiles are admitted only by the unmanaged M1 configuration import.
Signed assignment containing this extension is rejected until its activation gate
can include the same outbound-bound required evidence; it cannot silently commit
such requirements through the older generic policy-check protocol. Tags are bounded
to256 UTF-8 bytes. Probe-local exceptions become incomplete `probe_unavailable`
evidence, with no exception text. Authorization is rechecked at I/O and completion
using the boot clock, including after suspend.

The DEBUG-only `health-workers` command samples the existing shared policy-check
pool on explicit request: capacity counters and at most two fixed-name worker
stacks, twelve class/method symbols each, cached for30s. It contains no targets,
arguments, exceptions or configuration values, does not clear work or increase
capacity, and is unavailable in release builds. Emulator policy failures capture
this evidence instead of increasing activation deadlines or accepting incomplete checks.

## Lifecycle contract

The provider and boot receiver can observe Direct Boot. While the user is locked,
they do not create/read StateStore, Keystore, identity or recovery journals.
Status is NeedsUnlock with null desiredOn and desiredOnKnown=false. Commands are
rejected. BOOT_COMPLETED after unlock uses the existing durable intent/OS marker
and validated config/lease; it does not enroll again. No direct-boot copy of secrets
or alternative restart timer is introduced. Force stop still cancels the retained
non-wakeup sentinel; reopening or package replacement cannot silently resume it.

Actual system policy is sampled from an existing VpnService on status request.
With no live service the state is unknown, rather than presenting old cached flags
as current. UI links to ordinary Android VPN settings. Stop keeps precedence even
with Always-on/lockdown; lockdown may block traffic until policy is changed in
Android. The client does not rewrite secure settings or infer new Connect from a
restart callback.

New mandatory CI scenarios cover actual independent outbound/selector traffic,
required failure/optional independence without process restart, late-result Stop,
package update while Off, real secure locked boot/unlock, reboot while Off,
ordinary Settings Always-on/lockdown with newer Stop, and Force stop followed by
package replacement. The synthetic PIN is confined to disposable emulators and
is never set on a physical phone. Existing process/revocation/enrollment scenarios
remain mandatory. Minimum138 outcomes on each API29/35/37; recovery JVM minimum14.

The API 35 Online upgrade scenario also force-stops the enrolled app after
the second signed revision. It samples process and TUN ownership without
waking the provider, opens the UI and requires explicit resumption. After
one Connect, it requires a new TUN, the same enrollment and the third
signed revision followed by a successful request. The independent second
VPN scenario tests revocation before and after returning the emulator
permission. The harness controls AppOps on the disposable emulator, so it
does not exercise the Android consent dialog.

The persisted engine-active flag is a recovery checkpoint. Status reports false
when no live controller service and no owned engine process exist, and unknown
when an orphan process or unavailable OS process inventory prevents a current
ownership claim. This response projection never changes durable intent, restart
budgets or the recovery checkpoint.

The emulator reboot driver requires an advanced Android boot counter. If the
owned host VM exits during reboot, it may cold-start that same AVD once using its
preserved userdata and port, without wiping data, clearing the PIN or replaying
Reboot/Connect. A live but unreachable VM is never replaced. The same150s boot
budget and every locked/unlocked/config/intent/budget assertion remain required.
PIN input waits for the real SystemUI keypad and verifies user unlock before
expecting recovery. CI uses the supported software renderer; the former
`swiftshader_indirect` mode is deprecated in [Android Emulator documentation](https://developer.android.com/studio/run/emulator-acceleration).

Physical Xperia acceptance is recorded separately from CI in the change's validation notes. The phone's
credentials must not be changed to manufacture a locked-boot test. USB/Wi-Fi can
verify supported reboot/update/force-stop/system-policy behavior and real external/
internal traffic. LTE, natural unplugged battery/Doze/endurance and complete M1-M5
acceptance are explicitly outside this stage. Green CI is not physical acceptance.

### Connecting after an enrolled policy expires while VPN is off

The main button and Quick Settings tile can keep an explicit connection
request while a previously committed account policy renews. The tile opens
the SYN443 screen so Android can apply its ordinary foreground and VPN
permission checks. The screen uses the existing account policy refresh.

The request stays in memory for up to two minutes and keeps VPN off while it
waits. A renewed active permit for the same account, device and key lets the
resumed screen start the ordinary VPN flow after Android is unlocked. Stop, a new VPN generation,
reauthentication, a policy denial or expiry retires the request. A staged
candidate follows the existing activation path.

While Android listens to the Quick Settings tile, the tile refreshes its local
controller status and keeps the button state tied to the saved intent. It
shows connection and recovery transitions even while the panel stays open.
The tile uses one asynchronous status read at a time, starts with a short
refresh interval during transitions, and slows down during longer waits or
settled states. When Android stops listening, pending reads cannot update the
tile. A tap checks the current status separately before issuing a command.

The Android permission result applies to the accepted VPN intent generation.
A foreground start rejected by Android shows an explicit retry action. Before
creating an initial TUN for the renewed request, the service verifies the
current committed permit against the rendered engine configuration. Existing
tunnels and Android Always-on or lockdown still retain fail-closed isolation.

### First policy while restart budget is occupied

The first enrolled assignment keeps the TUN closed to user traffic until a
valid activation permit is ready. If local recovery history cannot reserve
both a start and rollback, the controller reports the earliest retry time and
uses the bounded hostless wake interval. The durable budget and the required
checks are preserved. A prepared assignment with an expired or withdrawn
lease remains blocked.

### Physical network preference

The network candidate compares the platform's validation and captive-portal
signals separately from transport. A newly visible, unvalidated Wi-Fi network
does not replace a validated network or the current VPN path with successful
checks. Validated Wi-Fi is preferred. Android can keep two validated Wi-Fi
paths during a transition. On API 31 and later a passive
[best matching network callback](https://developer.android.com/reference/android/net/ConnectivityManager#registerBestMatchingNetworkCallback(android.net.NetworkRequest,android.net.ConnectivityManager.NetworkCallback,android.os.Handler))
breaks a Wi-Fi tie in favor of the system's preferred physical internet path.
The winner must have its own observed link, validation and non-captive
capabilities. A missing, stale or ineligible hint leaves equal choices with
the current owner, including on API 29 and 30. The hint never promotes a
cellular path. Lost networks cannot lend their evidence to a replacement.
The selector does not infer trusted home Wi-Fi or restricted cellular access
from a transport. The controller consumes ordered Android callback values for
capabilities and link properties. Loss of validation or a metering change on
the same network advances the probe epoch and cancels pending measurements.
If the handle and link properties are unchanged, the controller keeps the
native network binding and does not advance the recovery budget. JVM cases
cover ranking, loss and the distinction between capability and path changes.
Physical handover and the four-mode policy matrix require separate acceptance.

When Android selects an Ethernet or other unrecognized physical underlay,
the adaptive runtime uses a distinct local `UNKNOWN` mode. Only entry hops
declared in all four signed network modes qualify. Both the Kotlin planner
and the native selector apply this rule to the first hop, retain the path's
existing exit and capability requirements, and require new evidence on the
new physical network. An empty set of eligible paths leaves the affected
group unavailable. The signed graph schema still accepts four declaration
values. Absence of a physical network continues to suspend probing.

### Route report delivery

The host publishes a route batch as soon as it is admitted, then reads its
result every two seconds while the same batch is running, for at most 35
seconds. Completion, cancellation, network replacement and owner retirement
end the polling window. This moves result delivery off the slower host
heartbeat without scheduling additional network probes. The two distinct
failure batches and fresh reserve checks remain required.

### Reserve probe cooldown

For the enrolled, signed internal Wi-Fi selector, a failed optional reserve
is attributed only when a different member passes the identical checks in
the same batch. The result must name the complete expected chain; missing,
cancelled and changed-path samples cannot create a failure. The second
independent attributable failure starts the existing local cooldown.

Routine checks defer optional members during that cooldown. They still
probe the required selector and any other required routes. A manual
diagnostic or a policy activation keeps its full check set; it cannot
promote a reserve with evidence sampled before the cooldown expires.
After expiry the reserve returns to the bounded probe scheduler and
needs fresh evidence. Changing the network, configuration or engine
fences both observations and cooldown. This is a single-intent Wi-Fi
implementation; it does not claim graph exploration, persistence across
process restart or physical cellular acceptance.

The controller requires the signed `route.reserve-cooldown.v1` capability
on the active, key-bound configuration to attribute optional reserve
failures and suppress their routine probes. Existing signed configurations
continue the previous scheduling behavior. A failed opt-in uses a distinct
rollback fingerprint; the legacy configuration with identical proxy bytes
can still be issued as a newer revision. This is a fixed local evaluator
feature that can be enabled for a reviewed recipient set.

Wi-Fi can be available before Android marks it validated. The first
validated, signed failover batch for the current route scope can bypass
the normal cadence once. It waits for a batch already in progress and
does not reuse its unvalidated measurements as a new receipt. Later
validation callbacks for the same scope cannot repeatedly accelerate
probing. Two independent receipts and a verified reserve remain required.

### Captive portal wait

When Android reports a captive portal, that physical Network is excluded
from VPN admission, even if the VPN previously had good evidence on it.
Other usable physical networks remain eligible. With only captive
networks, the controller keeps the user's intent and waits for Android
network callbacks without issuing route checks or starting a native
owner. A running owner is handled as on ordinary network loss, with new
socket protection fenced to the current eligible network.

The Android UI announces the portal guidance as the current status changes.
When lockdown is active it points to Android's sign-in flow or an alternative
network. The emulator UI fixture checks both messages and clears the guidance
when the status is stale or the portal clears. A real portal login and lockdown
recovery still require device acceptance.

An owned engine on newly selected Wi-Fi can repeat its required HTTPS
confirmation early after a DNS resolution or TLS handshake timeout once
Android has validated the Wi-Fi path. A capability update on the same Wi-Fi path can carry forward
one unused allowance to the current epoch. A newly selected cellular path
continues to allow an early confirmation after a TCP connect or TLS handshake
timeout. Every failed check must qualify, in any order. A later timeout
cannot hide a trust rejection or a failed response. An incomplete batch is
ineligible. The current VPN intent and physical path epoch own each allowance.
Each transport permits one early dispatch in thirty seconds, with at least
five seconds between health checks. A successful authorized HTTPS check is
required before the path can become Online. The native restart budget applies
independently.

Required HTTPS confirmation uses a monotonic retry deadline scoped to the
live path. Native faults use the durable engine checkpoint and its existing
restart window. Successful checks still need to demonstrate sustained health
before clearing an accumulated backoff. A newly selected path starts its
own confirmation backoff at the normal initial interval.

The controller rechecks the eligible physical network, Android VPN consent
and the policy lease immediately before starting a bound native engine. If
these conditions change during binding, the controller reports the applicable
wait state and retires the pending owner without charging a restart attempt.
The controller retains an established TUN while the user's VPN intent remains on. The
emulator fixture delays the bound startup, removes Wi-Fi, verifies the wait
and unchanged retry budget, then checks recovery through the VPN on Wi-Fi.
The same wait applies when Android still reports a selected network but its
interface has already disappeared. While the selected network remains
validated, one in-process timer rechecks local link availability with backoff
from one second to one minute. It holds no wake lock, sends no packets and
spends no native restart budget. Network callbacks retain control of path
selection and cancel the previous timer. Stop, loss of VPN consent and a
blocked policy cancel the timer as well. An invalid lease hands control back
to the normal policy refresh cycle so a replacement policy can be fetched.
Full startup checks run again before the engine can use a recovered interface.

The emulator exercises this timing before and after the native bind. The
same-network case restores the interface lookup after at least seven seconds
without reconnecting Wi-Fi. The other case recovers after a fresh Wi-Fi link
observation. A synthetic policy expiry during the local wait also verifies
that the policy supervisor runs while the native engine stays stopped.

For a running engine, the controller retains the latest undelivered network
change while the local interface lookup is unavailable. The same in-process
backoff retries it without a new Android callback. A changed network epoch
replaces the pending update. Stop and native-owner retirement discard it.
The IPC request is asynchronous. Required health checks, route checks and
policy probes wait until the native worker finishes the interface update
and socket reset. Only the pending session, intent generation and path epoch
can acknowledge it, once. A validation-only or metering change on that
same path retains the outstanding reset and deadline. Timing samples do not
cross epochs. A missing acknowledgement after 15 seconds on the
uptime clock invokes the existing native failure budget. The acknowledgement
carries no application time without diagnostic consent. Recovery is tested
with and without that consent. The emulator holds the interface lookup after real Wi-Fi recovery,
injects missing and throwing results, then checks one delivery, stable
native ownership and renewed VPN traffic. A separate case stops the VPN
before replacing the owner.

The VPN screen shows the system sign-in instruction and a distinct
message under lockdown. The app never opens a bypass socket or changes
Android lockdown. Unknown reachability without Android's captive flag is
not treated as a portal or as a restricted cellular mode. A real portal
and lockdown still need separate acceptance.

### Physical IP families

Open **Маршруты и диагностика** while connected to see the transport that carries
the VPN. For IPv4 and IPv6, the screen separately shows whether Android reported
a non-link-local unicast address and a default route on that physical link. A
private address counts. The result describes the selected link itself. Proving
that a remote service responds still requires a route check.

The controller derives these flags from existing Android network callbacks.
The local `status.physicalLink` field contains only the transport and four
booleans. VPN stop, service replacement or a different network epoch invalidates
the observation. An unavailable observation appears as pending. Reading this
view creates no network traffic and does not request location permission.

### Reading route measurements

The duration and hop list belong to the reported check. If a batch ends or
times out without a result for a route, its duration becomes unknown and its
previous path and check-plan results are cleared. A duration of zero means
that the current measurement completed within one millisecond. The route
screen labels failed attempts and historical paths separately from successful
checks. An exit-country mismatch identifies a failed country condition.

### Keeping measurements across a threshold change

The fixed internal Wi-Fi selector can keep recent successful probe durations
when a signed decision program advances exactly one revision and changes the
confirmation threshold. Both policies need a valid signed diagnostic scope
from the Control Plane. The Android checks also require the same signer,
identity, configuration, route, network and native owner.

The new committed policy must dispatch and complete a successful check on the
same concrete path before the previous durations appear in the local chart.
The chart uses the existing 15-minute, 20-sample limit. A missing or changed
scope removes imported durations. Route readiness, cooldown and selection
use evidence from the current policy.

GitHub Actions verifies the signed transition in the Android emulator matrix
and passes a synthetic policy from the Go publisher to the Kotlin verifier.

## Checking one route

In an active VPN, the route diagnostic screen offers a check on each supported row. The equivalent ADB command is `routes-check --route route-2`. The action applies to the displayed configuration, VPN session and physical network. If these change, refresh the list and select the route again.

For a managed adaptive route the scheduler queues the selected group. Repeated requests before the next eligible check coalesce. Other groups keep their deadlines and the usual capacity, cooldown and energy limits still apply. The button confirms submission. A route's status changes when the engine supplies measurement evidence. Retrieving cooldown details does not change the scheduler's clock.

The Android app can cancel a pending manual check of a currently selected adaptive path. The action applies to the exact displayed check and leaves the selected path, static batches and background recovery in place. An action that joins an existing background check or asks the scheduler to recover a missing path creates no manual cancellation ticket. If the native probe has started, the controller waits for the worker to release its slot. Once a selection command is sent, the cancel action is no longer available for that check.

### History of confirmed failures

The account's VPN diagnostics can show confirmed failures retained over the last seven days. A failure contributes only when the adaptive controller attributes it after a fresh, independently verified replacement and receives the matching native selection acknowledgement. An ordinary recheck, an unconfirmed failure or a probe admission rejection does not contribute.

A separate bounded worker stores timestamps under encrypted account, device-key and reauthentication ownership. Within the same Android boot, age is measured by elapsed time. For a confirmed sample that falls inside the committed assignment's trusted clock and signed validity interval, the record also retains the original possible UTC interval. The clock uses the authenticated service date, measured request duration and bounded oscillator drift. A sample earlier than its time anchor, and every V1 record, keeps only its same-boot elapsed time.

After reboot, the existing same-owner session and signed policy must reconcile before history is available. The lower bound of the new authenticated time interval must reach the previous recorded upper boundary. The oldest possible age is bounded by the new upper bound minus the original sample's lower bound. A sample is retained only while that age is strictly under seven days. The worker saves the authenticated boot boundary once during reconciliation, preserves original sample intervals and retains at most 5000 records. Uncertain or reversed time hides the record. Startup for a newly authorized owner removes authenticated data belonging to another owner. Logout and reauthentication hide the count immediately and queue erasure.

Only expanded same-app diagnostics request the count while a current committed policy permits it. A temporary storage failure is retried after reopening diagnostics or admitting another confirmed sample. Expired entries disappear from the count while disk cleanup finishes. Malformed known formats are discarded, and unsupported future formats stay sealed. This adds no network traffic, background schedules or dependency on the device's wall clock. The same authorized service clock already used for signed policy is assumed to be trustworthy. History never supplies current route samples, cooldown, routing authority or telemetry. General per-path history and configurable decay remain open.

`syn443ctl --local-read routes-cooldown-status` reads the fixed selector's cooldown through the existing temporary diagnostics grant. The device advertises this as a separate optional operation. Each row contains the route ordinal, closed cooldown state and milliseconds remaining. A fresh completed failure observed on that same route may add its age and a closed cause code. These fields describe the observation and do not attribute the cooldown to that observation. The response becomes unavailable when the live VPN, exact assignment or validated Wi-Fi scope cannot be confirmed. The existing `routes-status` schema is unchanged.

The administrator can choose a currently routed local path in the Android admin screen and confirm a reset of its advisory stability evaluation. The app checks the existing online session and the exact device authorization before one local effect. Leaving the screen revokes the pending request. The active selection, policy gates, cooldown and probe budget keep their existing state. This action requires a Control Plane that supports the dedicated authorization.

## Measuring proxy recovery in Actions

Each emulator run declares two samples before starting the existing two-hop
VPN fault suite. One restores the ingress proxy and one restores the egress
proxy. Timing starts when the fixture releases that hop. It ends once the
terminal proxy has served a fresh HTTP 204, Android reports Online, and the
original engine and VPN intent generation are still current.
The synthetic endpoint uses the assigned proxy chain. The deadline is 110 s
per sample. The report rounds elapsed time up to whole milliseconds.

Download the corresponding Android recovery evidence artifact for the API
level. Its JSON includes both planned hops, success within deadline, timeout,
other failure, late completion or incomplete observation. P95 uses nearest rank
over the planned denominator. An unobserved rank has a null value. One run with
two samples measures this proxy restoration fixture only. Physical handovers,
cold route search, external service outages and battery tests need their own
declared campaigns.

## DNS during network changes

The Android resolver owns the cache for its physical network. Ordinary
answers from that resolver leave the local transport with a zero record TTL.
The VPN can stay up across a handover without extending the life of a private
answer learned on the previous network. The transport preserves EDNS flags
and SOA minimums and rejects a reply completed across a transport reset.

Before acknowledging a changed path the engine resets the DNS router and
transports, then resets connections and outbounds. Configured remote
resolvers can still cache within a network. The change neither adds a public
resolver nor changes the signed DNS rules. An application can keep its own
cache. The VPN cannot invalidate such an entry.

The native tests repeat an identical question across three changes for A,
AAAA, negative and remote answers, including a cache hit on the remote path.
The emulator checks a different address for the same name within the
original 120-second TTL on the same running VPN.

## DNS and IPv6 during native owner loss

The AC21 emulator fixture requires an established VPN, validated Wi-Fi and
Android lockdown off. A shell request to the test APK starts ordinary sockets
from an application UID distinct from the VPN owner. It verifies the VPN
address, both default routes and the configured DNS server. The client sends
UDP A and AAAA questions to the VPN DNS address and requests HTTP over IPv6.
The controlled DNS server and CONNECT proxy must each see the current
challenge. Each phase uses a new challenge and the DNS answers have zero TTL.

Before either positive sample the fixture waits for two normal health
batches in one network epoch. The second UID must see the VPN at each
observation. The fixture inspects each distinct batch once. An interface
update still pending or applied after the first sample invalidates the
pair. The next eligible batch begins a new pair within the original
35 second deadline. The fixture requests no warm-up DNS query
or additional health check. It checks the epoch again after each sample,
even on a DNS timeout. The stopped phase has no readiness wait. Each phase
gets one sample with a 1,250 ms socket timeout. A failed assertion can report
only the phase, checkpoint, fixed outcome and three receipt bits (A, AAAA,
IPv6). The challenge, shell output and response contents stay out of CI.

The debug owner termination command stops the application-owned native
process. The existing missing-interface fixture delays its replacement while
the controller keeps the same TUN and user intent. The test requires the
absence of the native process, known inactive engine state and a working
Wi-Fi observation on both sides of the sample. Both DNS receives and the
IPv6 TCP connect must time out. An invalid reply, a missing route or an
unexpected socket error fails the case. Releasing the fixture must restore
both application responses with a replacement process.

The test records no packets. It measures delivery to the two controlled
destinations during a bounded interval. It does not establish a working
physical IPv6 path or rule out packets reaching other destinations. A direct
underlay observation with positive controls, the platform system resolver,
lockdown on, loss of the controller itself and physical devices require
separate checks. The existing lockdown and Stop test concerns user intent.

## Closed TLS handshakes during live health checks

Only the running tunnel's mandatory internet checks can retry an interrupted
TLS handshake. The probe closes the failed raw socket, keeps its original
DNS result and opens one fresh connection. It uses the next address if one
is available. The two handshakes share the existing worker, deadline, host
identity, trust configuration and maximum of four socket attempts.

A retry requires an EOF or socket closure from the handshake, either directly
or through a bounded chain of known TLS exceptions. Trust, hostname and pin
errors, ambiguous cause chains, timeouts, TLS setup failures and errors during
HTTP exchange end the attempt. There is no replay of sent HTTP bytes. A retry
needs a complete, valid HTTPS response to pass. Failed checks still enter
recovery. The separate early handover confirmation remains rate limited.

A current, owner-matched internet check that used this path exposes
`handshakeRetried: true` for at most 30 seconds. The flag stays out of passive
exports and ordinary policy checks. The probe does not intercept or replay
application traffic. Independently measure traffic through the tunnel and
record both the first successful HTTPS response and the time to confirm its
active policy, including any renewal.

## Refresh attempts when control connectivity is intermittent

A valid local policy and a renewable login have separate deadlines. The
registered device prepares a new refresh operation in memory. A DNS failure,
a refused TCP connection or a failed TLS handshake cannot submit an HTTP
refresh. None of these starts the replay clock for a new operation.

After TLS verification, before writing headers, the controller rechecks the
owner and durably records the exact operation and original monotonic start.
After this write it rechecks the route, deadline, proof, owner and cancellation.
If a request could have been sent, the attempt stays recorded even on failure.
A nonce challenge reuses the operation and signs a fresh proof. No retry,
process restart or late reply can extend the 180-second window. Existing
recorded operations keep their original deadlines after an upgrade.
An expired operation requires a new login. It never extends a policy lease.

During an active VPN session the ordinary replay interval is 30 seconds.
If the next scheduled retry would fall outside the original 180 seconds,
the service can make one final attempt after a physical network change.
This requires a transport failure before the previous replay could write
and the same VPN generation. The network handle is an in-memory scheduling
hint. The exchange selects and verifies its physical route independently.
A refusal, a possible write, a different VPN generation or another failed
final attempt cannot trigger this exception. The original request, owner,
proof checks, operation expiry and policy deadlines still apply.

The identity suite covers pre-write failures, an admission race, cancellation
and nonce negotiation. The Android test compares a failure before submission
with a lost reply after the server rotates credentials. After 181 seconds,
only the former can start a new refresh. Physical acceptance must distinguish
a control connection failure from a failure of an application stream.
