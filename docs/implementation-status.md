# Implementation and acceptance snapshot

## Browser sign-in and network recovery

On [Android main e07b93fb](https://github.com/nd4y/syn443-android/actions/runs/51252756329),
the eight identity tests in `MOBILE_OIDC_REQUIRED` checked PKCE S256, the
registered callback, state, nonce, issuer, audience and signed tokens. Two
additional tests on each of API 29, 35 and 37.0 checked controller restart
and single-use error callbacks. The app delegates sign-in to the system
browser. The public-client request and exchange contain no client secret.
An existing physical installation completed browser sign-in with the same
device key and received a newer signed policy. This covers AUTH-01.

AC12 remains open. Two separate runs on one physical installation of version
279 each included 50 full cycles. The clock starts when the physical path is
eligible and stops at the first confirmed HTTPS 204 through the VPN. Each
direction uses the nearest rank over all 50 observations, including retries.

| Run | Direction | Responses | p95 | Maximum | Above 15 s |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 | To Wi-Fi | 50/50 | 13.218 s | 22.750 s | 2 |
| 1 | To cellular | 50/50 | 13.688 s | 18.219 s | 2 |
| 2 | To Wi-Fi | 50/50 | 11.000 s | 12.937 s | 0 |
| 2 | To cellular | 50/50 | 12.875 s | 24.313 s | 1 |

The first cellular TLS exchange failed on four transitions in run 1 and
two in run 2. The two later failures followed successful internal checks
with no TLS retry. The observations do not establish the cause. An earlier
attempt stopped when roaming changed both Wi-Fi and the policy revision.
It is outside these two fixed-policy cohorts. A separate rapid series
verified twenty network changes and one final payload. Qualification on
another physical device and under sustained concurrent load remains open.

For AC21, both retained-TUN tests verified synthetic DNS and IPv6 traffic
from another UID across native process loss, with lockdown on and off.
They cannot observe other packets leaving a physical interface. For AC37,
the process log and telemetry checks complement the replacement-key tests on
[Control Plane main da61aeb9](https://github.com/nd4y/syn443-control-plane/actions/runs/51235941405).
Physical camera interception and a two-owner rebind remain open.

The newer tests for AC20, AC87 and NB-06 cover a proxy change inside one
TUN, a reader held across controller death, and expiry of live peer facts
on screen. These require separate CI evidence for the changed code.

## Invitation, routing and support chat acceptance

[Android main e07b93fb](https://github.com/nd4y/syn443-android/actions/runs/51252756329)
and [Control Plane main da61aeb9](https://github.com/nd4y/syn443-control-plane/actions/runs/51235941405)
passed all eight jobs in each repository. Each emulator on API 29, 35 and
37.0 passed 1,357 distinct tests. The table identifies the checks behind
the register entries. All workloads used controlled fixtures.

| Case | Evidence and limits |
| --- | --- |
| AC34 | `BootstrapTrustTest` and `LoginControllerTest` reject link and account substitution. `TestSQLInvitationToPublisherToNormalSessionAndCancellation` covers role forgery, a first use exactly at expiry, replay, and an unchanged session owner. |
| AC36 | Three SQL tests exercise a real HTTP 503 response from the issuer, both before publication and during retrieval. The publisher already has its verification keys. `InvitationControllerTest` distinguishes a network interruption from an unavailable enrollment service and retries with the original key. A cold publisher without keys is outside this result. |
| AC47 | `PackagedSharedIngressTest` checks two groups through the native bridge, including NXDOMAIN from a local resolver. `ManagedFailoverTest` checks a failing shared target and independent paths. A DNS error category alone cannot identify a resolver. |
| AC48 | `DecisionTest`, `AdaptiveRuntimeTest`, `ManagedAdaptiveRoutesTest` and `FailoverAdmissionTest` check hard filters, stability history, estimated energy, latency bands, confidence, tie breaking and attempts to substitute a direct route. Physical battery use has separate criteria. |
| AC95 | `ChatStorageTest` checks rotated video and audio, cancellation after export starts and scratch-file cleanup. The composer tests cover cancellation with a blocked encoder and injected encoder and storage errors. Both [the PR](https://github.com/nd4y/syn443-android/actions/runs/51231332020) and main passed on all three APIs. Hardware codec coverage is separate. |
| AC97 | Android tests exercise hostile text and opaque files. The SQL and web suites check ownership on every part, inert download headers, safe names and credential exclusion. Playwright covers both web entry points. |
| AC98 | `enrolledChatRestoresMissingPartAcrossWifiLossWithoutRestartingVpn` verifies the interrupted queue across a background transition, Wi-Fi loss, a fresh tunnel exchange and foreground return. The first failed payload aborts the test. Separate SQL checks restore a message and attachment, resume a partial upload and replay after a database and API restart. |
| CHAT-03 | Real Keycloak fixtures cover PKCE, signed claims and DPoP. SQL tests withdraw privileges during upload and verify download authority per part. `TestChatAccessExpiryBlocksBufferedDownload` checks the deadline at one nanosecond before expiry, at expiry and after it for both login and refresh. |

The chat checks include all 15 required Playwright cases, each matched
to its source suite. The network and recovery results above concern their
specified fixtures. Carrier latency, provider access, battery life and
physical device coverage are tracked independently.

## Invitation and routing evidence

[Android 249](https://github.com/nd4y/syn443-android/actions/runs/51053644939)
and [Control Plane](https://github.com/nd4y/syn443-control-plane/actions/runs/51147451873)
verified AC35 with synthetic credentials. A lost claim reply and a lost
completion reply reuse the original key and request. The SQL test checks
one device and one session. The broker test checks a single reservation
and peer in a simulated provider. Live provider enrollment has its own
acceptance cases.

[Control Plane #485](https://github.com/nd4y/syn443-control-plane/actions/runs/51160927246)
checks AC37 with PostgreSQL. It revokes a first invitation, issues a
replacement for the same owner and verifies the key that receives the
signed policy. The test checks persisted records. It cannot attest to
camera input, process logs or a complete deployment.

The [archive status checks](https://github.com/nd4y/syn443-control-plane/actions/runs/51160781548)
cover a separate read grant, proof of the original request and a matching
receipt. A late response cannot replace the selected device or command.
Physical delivery, consent withdrawal during transfer and operational
enablement remain separate checks for AC74.

| Android check | JVM | Per emulator | Observations |
| --- | ---: | ---: | --- |
| AC47 | 2 | 10 | Shared entry, DNS and check service failures leave independent paths eligible. |
| CHK-08 | 9 | 4 | Check the entire 204 response, refuse redirects and require evidence beyond a status code for selection. |
| MOD-10 | 0 | 9 | Match the packaged engine, reject unknown versions and retire a frozen or crashed host before recovery. |

Each row counts selected tests in the Android 249 run above on API 29,
35 and 37.0. The [later run](https://github.com/nd4y/syn443-android/actions/runs/51128298106)
repeated these cases. The AC47 tests supplied controlled failure reports.
The later Android 279 checks above exercise the packaged native bridge.

[Android #545 on API 35](https://github.com/nd4y/syn443-android/actions/runs/51142482674/job/157976478967)
exposed a native codec crash during cancellation. The later Android 279 runs repeated cancellation and
cleanup on all three emulator APIs after that failure.

## Android 249 historical results

[Android main 3eee9165](https://github.com/nd4y/syn443-android/actions/runs/51053644939)
passed all eight jobs. Each emulator on API 29, 35 and 37.0 reported
1,194 distinct successful tests without skips. The checks below use the
names in the XML reports and the results from
[Control Plane main 9f498ca](https://github.com/nd4y/syn443-control-plane/actions/runs/51056369276).

| Case | JVM tests | Tests per API | What the runs confirmed |
| --- | ---: | ---: | --- |
| AC60 | 6 | 5 | A status code alone cannot select a route. A shared target failure does not penalize a proxy without an independent comparison. |
| AC77 | 7 | 2 | A signed update recovers the required international route with an existing NAS outage. A new mandatory regression triggers one rollback. |
| AC95 | 2 | 30 | Rotated video retains audio in bounded H.264/AAC output. Cancellation, encoder errors and low space discard incomplete files. |
| AC96 | 3 | 5 | Logout, account changes and loss of operator access fence late uploads. The server rechecks authority before sending the message. |

The [native tests](https://github.com/nd4y/syn443-android/actions/runs/51053644939/job/157632740160)
verify the approved TLS target, exact response bytes and an empty HTTP 204
response. SQL and browser tests cover capability enforcement and access
revocation. The combined activation test uses simulated NAS and external
responses. The video tests inject storage and encoder failures.

The autonomous TUN failover scenario measured 94,912 ms, 93,799 ms and
93,678 ms on the three emulator versions during a synthetic primary
outage. Physical Wi-Fi and cellular recovery have a separate acceptance
procedure and timing budget.

## Steady HTTPS after a handover in version 248

The initial passive window now spans 45 seconds from the first confirmed
check. The observer still needs a pair of early closures on separate
streams and an independently verified reserve. Freshness, authorization,
the four-second comparison budget and the single-attempt limit still
apply. The current internet snapshot distinguishes a recovered TLS close
from a timeout. Physical verification remains open.

## Verified requirements and acceptance boundaries

The register records the result for each stated condition. Performance
targets and field combinations have separate acceptance cases.

* [Android main 2a000c2e](https://github.com/nd4y/syn443-android/actions/runs/50870408963)
  and [Control Plane main d5368621](https://github.com/nd4y/syn443-control-plane/actions/runs/50903187782)
  exercise the finite graph bounds and small-graph completeness for ARC-05
  and AC67. The client resumes a 500-path search past the initial batch
  (AC53). Stability wins over speed (AC43). At equal stability, AC49
  checks the energy budget before latency. AC59 and AC61 cover rejecting
  incompatible probes and invalidating observations when their scope
  changes. Carrier recovery percentiles belong to AC12.
* The same Android run contains ten synthetic overlay status cases and
  six photo cases per API level (29, 35, 37.0). OVL-07 covers the available
  provider and the reserved providers' unavailable states. CHAT-08 and
  AC94 check JPEG, PNG and WebP input, EXIF orientation and GPS removal,
  bounded decoding, JPEG output and unchanged originals. The input and
  output bounds do not measure peak RSS over a day (AC13).
* [Isolated management outages](https://github.com/nd4y/syn443-android/actions/runs/50886627560)
  exercise AC17 on all three API levels, including restart under a valid
  lease. AC70 uses disposable keys to exercise loss and replacement.
  The [server checks](https://github.com/nd4y/syn443-control-plane/actions/runs/50903187782)
  bind approvals to the claimed key and reject replay.
* AC24 combines the real tunnel after an enrolled upgrade in Android main,
  the [historical upgrade](https://github.com/nd4y/syn443-android/actions/runs/50819794619),
  [same-version rollback](https://github.com/nd4y/syn443-android/actions/runs/47724127120)
  and isolated server restore. The physical upgrade from 220 to 227
  preserved the binding, key, application UID, consent and configuration.
* [Release operator checks](https://github.com/nd4y/syn443-android/actions/runs/50888823775)
  cover ADB-03. Shell reads require local consent. Both entry points
  reject foreign applications. Managed writes remain unavailable.
* The client implements the device-side conditional fetch and failure
  markers for SUB-08 and SUB-09. The control plane owns the
  [import boundaries](https://github.com/nd4y/syn443-control-plane/actions/runs/50865649890)
  and [quarantine rules](https://github.com/nd4y/syn443-control-plane/actions/runs/50877531638).

## Single overlay network

PROTO-04 was verified on the two main branches. The provider, resource,
network and device-local identity have separate scopes. Version 1 accepts
one active NetBird network. The additional provider names remain reserved.

- [Android 2a000c2e](https://github.com/nd4y/syn443-android/actions/runs/50870408963)
  passed all eight managed identity and assignment unit cases. API 29, 35
  and 37.0 each rejected both a second network behind a selector and a
  reserved provider with or without managed metadata.
- [Control Plane d5368621](https://github.com/nd4y/syn443-control-plane/actions/runs/50903187782)
  passed eight distinct Go and PostgreSQL cases across shared identity
  vectors, network preparation, signing, catalogue validation, malformed
  references and reservation.

Physical enrollment, handover and identity continuity during incompatible
upgrades remain separate checks. This result covers the one-network model.

## Reserve confirmation and provider updates in versions 219 and 220

Version 219 reports an empty provider response with a signed v2 marker
and optional quota. Both upload endpoints use their own size limits.
An invalid explicit port on an activation URL fails validation before DNS.
See [device subscriptions](device-subscriptions.md) for server ordering.

Version 220 uses one GET with strict response framing to confirm a TCP
reserve and to reinstate a cooled-down primary. Ordinary latency checks
retain HEAD. An early health check allows for IPC delivery and comparison
without renewing the timer when the handler runs late. The original retry
budget and the periodic check remain in effect. See the
[recovery tests](TESTING.md#recovery-after-two-closed-tls-handshakes).

On an earlier build, two separate tunnel requests reached 204 after a
mandatory check reported consecutive TLS closures. Neither response
establishes that the required target succeeded by its own deadline.
The cause of the closures and the physical recovery p95 remain open.

## Mobile administration and handover checks in version 210

Only an authenticated poll for an existing configuration job asks for
`X-SYN443-Configuration-Review: reasons`. On a rejected job, an authorized
operator can see that a proxy chain is incompatible and edit the local
draft. Successful previews retain their original signed shape. The client
rejects this reason in a mutation receipt, an unrelated job, a result
with a payload, or any other state. An older server can still report
an ordinary denial. A poll never resends the publication.

The AC12 and AC15 emulator checks reuse the network epoch confirmed by
two independent observations. If the network changes during the traffic
app's readiness check, both observations must be obtained again within
the original deadline. DNS traffic is sent once. This change tests the
measurement procedure. Physical recovery times require separate trials.

## Physical handover in version 190

[Android PR 417](https://github.com/nd4y/syn443-android/pull/417) and the
[main build](https://github.com/nd4y/syn443-android/actions/runs/50310189864)
passed all eight jobs, including 1,021 cases per emulator at API 29, 35
and 37. The measured APK came from the latter build. Updating the test
installation retained its signing identity, device key, application UID
and settings. The control plane recorded the activation for the same binding.

One physical client ran four known-configuration series, each starting
on Wi-Fi and alternating cellular and Wi-Fi 50 times per direction.
The clock starts when the physical network is usable and stops at the
first confirmed new HTTPS 204 through the same owned tunnel. A retry,
new epoch or changed policy during a request cannot erase elapsed time.
The observer checks the profile, identity, transport and certificate.
All 400 transitions completed within 65 seconds. Measurements below
include every ordinary series, with nearest-rank p95 in milliseconds.

| Network sample | Wi-Fi p95 | Cellular p95 | Wi-Fi over 15 s | Cellular over 15 s |
| --- | ---: | ---: | ---: | ---: |
| A, first 50 pairs | 9422 | 7844 | 2 | 0 |
| A, second 50 pairs | 12125 | 12719 | 2 | 2 |
| B, first 50 pairs | 19422 | 23141 | 4 | 3 |
| B, second 50 pairs | 13343 | 11313 | 1 | 0 |
| A, all 100 pairs | 11328 | 9078 | 4 | 2 |
| B, all 100 pairs | 13578 | 11593 | 5 | 3 |
| Both, all 200 pairs | 13343 | 11313 | 9 | 5 |

The combined figures are descriptive. One series exceeded the goal
in both directions. The slowest Wi-Fi recovery took 45594 ms.
Measured from the radio switch itself, including physical association,
the combined p95 was 22594 ms for Wi-Fi and 12218 ms for cellular.
Transient TLS failures and timeouts still occurred. No new application
faults were recorded during these series.

Two additional rapid sequences each retained the connection intent
and advanced the network epoch on 20 switches. Only the last switch
was checked with a fresh HTTPS request, at 24907 and 8579 ms.
These sequences are separate from ordinary handover timing. In another
exercise the controller survived both UI and engine process loss.
Following process replacement, independent requests succeeded in
2266 and 3953 ms respectively. Both the second physical client for
AC12 and sustained mixed-use and unplugged idle evidence for AC13
remain outstanding. The three-point USB trial only exercised collection.

## Cellular confirmation in version 216

When Android updates validation or metering on the same cellular link,
the controller can reschedule one already pending health confirmation.
It keeps the original start time, five-second minimum spacing, current
backoff and thirty-second cooldown. A replaced link, captive portal or
changed owner loses that wake. The next network epoch requires a fresh
result. Physical recovery timing still needs a separate measurement.

## Wi-Fi probe dispatch in version 190

On a running tunnel the first required probe can wait up to 1,500 ms
from registration of a new, unvalidated Wi-Fi network. Android validation
ends this wait. The existing five-second minimum interval runs concurrently
and still applies. Repeated notifications cannot extend the window, and
no result from the previous epoch can establish connectivity. A cold
start and a cellular network do not incur the new wait.

A queued URLTest task checks cancellation and scan generation before
contacting a member. The race test holds the old TCP slots, requires
a full new scan and then releases the old slots. Retired work cannot
initiate new dials or disturb the new history.

[Version 189 on main](https://github.com/nd4y/syn443-android/actions/runs/50252581803)
passed all eight jobs and 1,017 tests on each emulator. Physical testing
included complete series with 50 handover pairs, interrupted series,
two rapid-switch sequences and controlled UI and engine losses.
The Wi-Fi target was not met consistently. Some returns stalled on a
weak radio link. Separate TLS closures occurred even with strong signal.
The second client and the endurance runs remain open.

## Resolver cancellation and Wi-Fi diagnosis in version 189

The DoH transport checks caller cancellation before an exchange and again
under the pool lock before a reset. One canceled lookup must leave other
callers' connections intact. An interrupted internal dial still has at most
one retry under the original deadline. The race suite requires separate
outcomes for nine cancellation, interruption and trust cases.

On validated Wi-Fi a DNS SERVFAIL can use the existing initial handover
confirmation for a single real, required HTTPS 204 check. It cannot extend
the retry window after success, bypass a cooldown, change resolvers or
satisfy the health check. Other DNS responses and incomplete batches
remain ineligible. The link diagnostics and redacted bundles distinguish
Android validation and metering from VPN reachability on that same epoch.

[Version 188 on main](https://github.com/nd4y/syn443-android/actions/runs/50203911667)
passed all eight jobs including 1,013 tests per emulator. In physical testing,
some Wi-Fi transitions still exceeded the 65-second deadline. Direct HTTPS
also stalled after disconnecting the VPN. These observations do not isolate
a single cause or meet the directional recovery acceptance target.

Two proven EOF closures on independent TLS handshakes within one required
check may request a fresh comparison of a reserve. This hint requires an
unchanged owner, the exact signed check URL and a result within five seconds.
It has the same one-per-epoch and 30-second limits as consecutive failures.
A different address family on timeout, a trust failure or a generic transport
error cannot trigger this shortcut. The native group independently checks
the reserve before switching. Only a fresh required response can restore
the online state.

## Delayed Wi-Fi validation in version 188

A managed Wi-Fi path can spend several probe cycles waiting for Android
validation. A connect or resolver timeout can leave its mandatory HTTPS
check waiting on backoff even after connectivity returns. On the first
validation after at least 15 seconds, an eligible recovering path can ask
the existing engine to refresh its interfaces, DNS state and group checks.
The same acknowledgement barrier and minimum probe gap apply. A fresh
required check must pass before the service can report Online.

The allowance expires 45 seconds after the last qualifying failure.
A successful probe, an unrelated failure, a different owner or activation,
an active overlay or a pending native update prevents this refresh. The
30-second cooldown survives path changes. This operation leaves the
heavy restart and early retry budgets unchanged. It may interrupt sockets
on that failing path. Device measurements must cover slow network joins
separately from the interval between readiness and HTTPS recovery.

[Version 187 on main](https://github.com/nd4y/syn443-android/actions/runs/50154938046)
passed all eight jobs including 1,008 tests per emulator. The DNS handover
fixture checks a cache hit and a new answer before the original TTL expires
from a separate app UID.

## Network transitions and mobile administration in version 187

A successful mandatory HTTPS 204 check may start a 25-second observation
window on the managed final VLESS pool. The pool must own that exact check
URL and a fresh selected path. Two distinct tunneled TCP connections on
port 443 closing without reply within eight seconds can request one
independent check of a reserve. The observer keeps no destinations or
traffic contents. A close alone cannot switch a route. The reserve needs
a fresh 204 response within the existing budget. Replayed application
requests, bypass routes and forced DNS resets are outside this mechanism.

The observer is limited to a clean EOF after a completed write. A timeout,
a TLS alert carrying bytes and a certificate failure do not establish this
condition. The Android and native tests exercise eligibility and revocation.
An end-to-end measurement still requires fresh TLS traffic and matching
network, owner, tunnel, policy and configuration before and after the request.

Mobile administrators can bookmark up to eight devices while the panel stays
in the foreground. Each shortcut resolves the exact identifier against the
current server-authorized inventory. Changing the active account or leaving
the foreground clears the shortcuts. They are local UI state and confer no
permissions.

## Network transitions in versions 184 through 186

The VPN retires cached and in-flight DNS work when the underlying network
changes and preserves established TCP connections during pool rebalancing.
A reserve can be confirmed against the signed HTTPS check. Waiting for an
ongoing scan to publish a candidate shares the four-second check deadline.
The [version 186 workflow](https://github.com/nd4y/syn443-android/actions/runs/50044569890)
passed 1,002 instrumented tests per API level. Full physical acceptance
remains open, including interrupted Wi-Fi availability and recovery outliers.

## Network transitions in version 183

Two independent transport failures from mandatory checks can ask the
current engine to verify the selected TCP member of an unambiguous final
URLTest group. The signal carries only session and network ownership
and expires after two seconds. It cannot supply a destination or switch
routes. The group checks its own configured endpoint. Only a failed
member check with a verified alternative can influence future TCP dials.
Existing connections and UDP selection are preserved.

## Network transitions in version 182

On validated Wi-Fi a single timeout while connecting or waiting for a
mandatory response can use the initial confirmation for the new path.
Mixed failures, incomplete batches and failures of certificate validation
cannot request it. This schedules one health check on the existing tunnel.
The five-second gap, per-transport cooldown and post-success rules still
apply. Application requests are never replayed.

## Network transitions in version 181

A burst of local DNS lookups can queue two requests for up to 120 ms
within the original deadline. The service rechecks ownership after reading
persistent state and after binding a socket. An adaptive group closes any
late TCP or UDP connection opened on a retired network. A verified handshake
EOF can delay the existing pre-request retry by 250 ms within its deadline.
The client never replays HTTP to recover from this failure.

The USB observer collects each ownership snapshot in one framed shell call.
It still checks both sides of the external HTTPS request independently.
Physical recovery percentiles require fresh measurements on each network.

## Network transitions in version 180

The VPN service retires pending physical DNS requests when their network,
epoch or session changes. Both resolver slots stay occupied until platform
cleanup returns. A late reply cannot be used by a replacement session.
After the first successful Wi-Fi check the service can align its existing
timer with the next ordinary probe. The confirmation window, retry budget
and health backoff remain unchanged.

The evidence gate requires cancellation and scheduling tests. A physical
handover run still needs independent HTTPS observations and separate
latency distributions for Wi-Fi and mobile data.

## Local trials and recovery

The [trial session](local-trial-recovery.md) verifies a scoped permit,
consumes each handoff once in an encrypted journal and requires fresh
baseline health checks before reporting restoration. It is exercised
through a controller adapter. No production entry point starts a local
trial. AC31 remains open pending policy delivery, native dispatch and
physical acceptance under loss of the management path.

## Required checks and optional uploads

The controller defers telemetry and runtime reports when a mandatory check
is waiting or running. It cancels active report requests and rejects their
late replies. Assignment refresh stays available. A simultaneous periodic
check takes precedence without advancing an unsent report's timer. This
covers the Android admission boundary. A simultaneous physical workload
is still required for AC76.

## Peer checks and optional uploads during handover

A tap captures the VPN generation and network epoch on screen. The shell
uses the current snapshot. A single pending start must obtain a routine
slot from the durable probe budget before the engine can claim it once.
The controller accepts the claim for less than two seconds and checks
the original owner, configuration, network and lease again. A queued
response does not certify that the SDK started a job.

Starting a check runs off the UI thread. An unanswered call retains its
slot. After queue acknowledgement, the original 18-second wait survives
closing and reopening details for the same owner. Cancellation stays independent. A newer terminal report dismisses the
waiting message even if a short job finished between polls. Telemetry and
runtime reports also remember the owner before queueing, so cancellation
on network change invalidates work before it can open a new transport.

These checks cover start admission and cancellation boundaries. AC76 still
needs combined measurements for the traffic, CPU and concurrency budgets
and end-to-end cancellation evidence during a physical handover.

## Lost session replies

Chat and background reporting share the same login journal. A transport
failure after a refresh write is tracked independently from the result of
the command that started it. While a cached policy is usable, the next poll
can retry after 30 seconds without waiting for the ordinary refresh interval.
The device reuses the original operation within the original 180-second
window. A cancelled owner or a refusal cannot grant a new transport retry.
An outage beyond that window still requires sign-in.

## Expired sign-in and recovery priority

A registered device can finish a timed-out browser attempt in the foreground
even when it has no valid offline policy. The app keeps the device binding and
requests another sign-in. The five-minute browser deadline and the original
offline expiry still apply. A fresh sign-in explicitly requests login from
the identity provider.

Required VPN recovery takes priority over [optional cellular checks](cellular-detection.md).
Native peer diagnostics bind a queued request to the original outbound and
network epoch. Both changes cover part of AC76. A simultaneous workload across
telemetry, route search, peer checks and diagnostics still needs verification
against the combined budgets and the cancellation deadline.

## Managed support status

The Diagnostics screen can fetch an assigned, signed status request while its
local owner is in the foreground. The user opens a preview before sending one
bounded runtime snapshot. The transport binds the request and receipt to the
current device, key and session. Host tests cover consent, replacement of the
screen owner, and the closed permit and transport. The reviewed source passed
610 JVM cases and 778 Android cases on each of API 29, 35 and 37. This is
the status command in LOG-07. The full managed support command set and
physical acceptance of this feature remain open.
[Status flow](support-status-foreground.md) ·
[Reviewed source run](https://github.com/nd4y/syn443-android/actions/runs/46608641033)

## Physical Wi-Fi recovery on version 161

An existing test enrollment repeated Keycloak sign-in and accepted a new signed
policy with the original device identity and key. An HTTPS probe through the
app-owned tunnel restored traffic after a Wi-Fi interruption in 14.7 seconds
and after a controlled native-process stop in 9.6 seconds. A phone reboot with
Wi-Fi and USB connected restored the tunnel in 45.2 seconds. During a separate
nine-minute connected observation, all ten HTTPS samples passed and the device
accepted newer signed policies. The measurement applies to the installed
version 161. It covers Wi-Fi while connected by USB. Cellular transitions and
unplugged power behavior have separate acceptance.
[Build for physical installation](https://github.com/nd4y/syn443-android/actions/runs/46496046356)

The [offline support archive candidate](offline-support-bundle.md) adds private
encrypted collection, a component/hash preview, explicit Android document
export and guarded CLI collection/status/cancel/export. It excludes config
decryption, identity files and native stacks, and marks these sources missing.
Source, full Actions, resulting-main and Xperia acceptance remain separate;
remote consent/upload/server audit remain open.

Continuity/evidence source7744876 passed all eight jobs in
[Actions44141188869](https://github.com/nd4y/syn443-android/actions/runs/44141188869),
with independent522JVM/476unique outcomes per API29/35/37 and retained native,
coverage, contract and artifact checks. Protected mainc63f3d9 passed its own
[Actions44151360340](https://github.com/nd4y/syn443-android/actions/runs/44151360340)
and has the exact same source tree. This does not establish phone acceptance
or erase the earlier recovery failures. The separate diagnostic-only PR98
closed unmerged: the original controller-death case passed three bounded
API29 trials, while one full trial failed later preparation stages. Its cause
remains unverified.

The [bounded NetBird report candidate](netbird-report-views.md) projects16 rows
per section before encoding, retains at most1024 owned diagnostic results and
targets, and exposes explicit counts, unknown state and read-only local paging.
Source, Actions, resulting-main and physical acceptance remain separate. This
repairs a report-loss/presentation defect; SDK full-snapshot allocation, a tunnel
crash RCA and the common socket/byte/CPU governor remain open.

The [negative path-history candidate](negative-path-continuity.md) preserves only
compatible cooldown and half-open debt across validation/metered changes on the
same observed OS path in one live service. Every positive route proof is still
retracted. The opaque service token, exact policy/boot/lease fences and bounded
owned copy do not implement persistent BAD-08 history or physical network identity.
Its source, Actions, main and physical acceptance are separate.

The [native-owner recovery candidate](native-owner-recovery.md) retracts stale
adaptive readiness and makes groups recovery-due after an accepted native
epoch/scope change. It retains compatible negative evidence and shared start
debt, and waits for typed current-owner idle before replacing pending work.
Source-level protocol evidence is distinct from physical reproduction and the
historical crash RCA. Source 512e54e1f3f2002193cb9baafbd40e59f9c35638 passed all
eight jobs in [Actions 44102955347](https://github.com/nd4y/syn443-android/actions/runs/44102955347).
Independent raw evidence confirms 519 JVM and 470 unique outcomes per API 29/35/37,
including all three retained regression roots on every API. The protected
main b7689dc has a separate failed run44115155327: API29 timed out during the
retained controller-death TCP recovery scenario; the other seven jobs passed.
The exact data-path cause is not yet verified. Source acceptance does not erase
that main-stage failure, and phone acceptance remains open.
The [failure-evidence change](process-recovery-evidence.md) adds bounded
observations without relaxing the original110s or PASS criterion. Its new
Actions/main checks are separate; the original cause and phone acceptance
remain open.

The following continuity/diagnostic source8ff3039 passed seven jobs in
run44129925465, but API37 failed its external Always-on scenario behind an
uncorrelated foreground ANR. Its430 instrumentation cases passed. The
[Settings evidence revision](vpn-settings-evidence.md) preserves that refusal
and adds bounded failure-stage observations; it does not claim an ANR fix or
an accepted source/main release.

The [durable adaptive admission candidate](durable-adaptive-budget.md) adds an
owned counter checkpoint and asynchronous storage before dispatch. Process,
service, network and force changes cannot erase its debt. Conservative reboot
restoration uses BOOT_COUNT and relative ages, with no wall-clock forgiveness.
Its source cdf2df59929ed3609fc481ad3e98694da7daf4e1 passed all eight jobs in
[Actions 44084709221](https://github.com/nd4y/syn443-android/actions/runs/44084709221).
Independent raw evidence confirms516 JVM,464 unique outcomes per API29/35/37,
seven checkpoint and18 Android budget roots, and the retained native ordinary/race
and coverage gates. Protected-main and phone acceptance remain separate. This is one adaptive
start ledger, not the full common socket/byte/CPU governor or ARC-06 completion.

The [bounded check-profile v2 component](route-check-profiles-v2.md) adds source
support for all/any/quorum and sequential stages while preserving legacy checks,
mandatory transport/exit gates and local proof/resource limits. Android advertises
the optional capability on new enrollment and can request it after an upgrade.
Assigning a profile requires a device with the approved capability. CHK-04 and
AC58 still require broader expression support and checks on an enrolled handset.
[Android capability negotiation](https://github.com/nd4y/syn443-android/pull/135)

Its exact Android source 5d5fc52577b4a9ac87bcec650b352515ff68d276 passed all eight
jobs in [Actions 44062289165](https://github.com/nd4y/syn443-android/actions/runs/44062289165).
Independent raw evidence confirms 509 JVM tests, 446 outcomes on each Android
API 29/35/37, and 504 native bridge outcomes in each ordinary/race stream. The
104 identity and four new policy classes meet the independent 90% coverage gate.
Protected integration and physical acceptance are recorded separately; these
source results do not activate an advanced capability on a real device.

Snapshot: 2026-11-17. Specification0.9 contains292 requirements and98 acceptance
scenarios. Those numbers describe scope, not completed work or test counts.
This document supersedes repository-wide readiness claims in historical stage notes.

The version91 [managed route search status candidate](route-search-status.md)
adds bounded per-group progress without changing route selection or readiness
authority. Exact bdbb7f4ffbed2d0f00265e52ba99a5e62206ed7a passed all8 jobs in
[Actions44019011044](https://github.com/nd4y/syn443-android/actions/runs/44019011044),
including437 outcomes per API29/35/37 and all ten new search cases. Protected
integration00fa13228b5dace5ff213e40ad73e364cb0ef754 passed all8 resulting-main
jobs in [Actions44026532486](https://github.com/nd4y/syn443-android/actions/runs/44026532486).
Separate USB/Wi-Fi acceptance passed79 physical cases, two Wi-Fi recovery cycles
and native-process fault recovery while preserving identity and configuration.
The ten new search simulations remain CI-only, and a real managed chain is open. The full
autonomous-routing requirement is not closed by this diagnostic projection.

The [operation-reconciliation source](operation-reconciliation-android.md)
adds body-bound historical receipts, explicit lookup and confirmed atomic
absence sealing, original publication deadlines and stable encrypted editor
ownership. Forty-nine exact JVM roots across seven test classes and29 exact
Android roots raised floors to249 identity and427 per API29/35/37. All seven new operation core types
join the unchanged90% independent class-coverage gate. Actual Go conformance
requires a same-run owned temporary corpus, not a packaged or uploaded fixture.
Exact c2a549b9a4ad2609bc69bab3caf54af29899a8e7 passed all8 jobs in
[Actions44012133076](https://github.com/nd4y/syn443-android/actions/runs/44012133076):
498 JVM/337 identity cases,427 outcomes on each API29/35/37 and53 native roots
in ordinary/race runs. All104 required coverage classes meet90%. Protected
integration2ca75cab passed all8 jobs in resulting-main CI44018639542. Its
[v90 USB/Wi-Fi checkpoint](non-lte-acceptance-20261117.md) passed79 physical
outcomes; real native administrator acceptance remains separate.

The third candidate CI ran334 identity cases:333 passed and one existing
socket-cancellation assertion failed (`TRANSPORT` observed, `CANCELLED`
required). Earlier26 fixture failures were fixed with valid strict templates,
without relaxing validation or tests. A one-line Scope-priority correction
and three bounded real-loopback cancellation/transport/worker-retirement
regressions passed in the accepted c2 source above. A later three-case Android
fixture failure used the old descriptor-owner binding before reaching its
deadline assertions; its test-only correction also passed that source run.
Those earlier attempts remain failures, with no coverage exception.

The earlier accepted v89 / `0.9.61-admin-compare` checkpoint passed68 scoped
physical USB/Wi-Fi outcomes. The later [v90 checkpoint](non-lte-acceptance-20261117.md)
adds eleven presentation cases and accepted real recovery without establishing
authenticated mobile publication. Its
[comparison and local-rebase scope](native-layered-editor.md), pure presentation
fixtures and recovery checks do not establish authenticated native admin SSO,
live server ACL/MFA or a real publication. The richer CP57 Go projection
artifact remains a separate accepted checkpoint. Initial device assignment
still uses the web panel; local comparison is neither typed VPN compilation
nor publication authority. Live outcome-reconciliation integration remains
open despite this source implementation.

The v84 administrative-auth source and actual-main checks passed. Its exact
Actions APK passed the [USB/Wi-Fi checkpoint](non-lte-acceptance-20261116.md):20
physical outcomes, two real Wi-Fi interruptions, native-process recovery and15
independent restoration checks. This historical checkpoint used a Direct policy
and is superseded by v89 above; it is not native-admin SSO or managed-chain acceptance.

The v85 [current signed administrative admission](mobile-admin-discovery.md) and
[controller-owned adaptive RAM budget](probe-budget-owner.md) source
`69ca262301bf08490e816a782881bb10cda613a6` passed all eight jobs in
[Actions43885499560](https://github.com/nd4y/syn443-android/actions/runs/43885499560):
293 actual Android outcomes per API29/35/37,54 newly affected mandatory JVM
outcomes and53 native roots each ordinary/race. Its protected merge is
`f9af8f8186da7c5b7409aac445a698e6cc92db56`; actual-main CI remains pending at
this source snapshot. Its APK has not been installed.

The v86 / `0.9.58-native-admin` source connects a separate
[administrative controller](mobile-admin-controller.md),
[owned key journal](mobile-admin-key-journal.md),
[three read-only Control API actions](mobile-admin-control-api.md) and
[dark native UI](mobile-admin-native-ui.md). Administrative credentials remain
in RAM; controller-process recreation retires the persisted owned admin key and
requires a fresh admin login. It preserves the ordinary VPN/device identity.
A fresh worker verifies each browser handoff and returns a one-use URL with an
original five-second deadline. A revoked or unpublishable refresh pair retires
its whole family. Configuration replies preserve the full bounded document;
their dedicated reader accommodates server-generated provenance without
relaxing OAuth/signature JSON limits.

The candidate requires13 new JVM and34 new Android outcomes,327 unique Android
outcomes per API and ten new90% security-class coverage checks. They have not
yet executed for this candidate. Live Keycloak mobile-client registration,
current signed descriptor/API routing, real native login/ACL/MFA, editing,
preview/publication/rollback, full mobile administration and physical acceptance
remain separate. Main shortcut visibility still uses the existing web grant;
explicit separate-account login is available in initially collapsed account
settings without promoting that device session into an admin role.

The historical v87 / `0.9.59-admin-discovery` candidate introduced
[anonymous fixed-origin descriptor transport](admin-service-discovery.md),
[installed-root and exact ordinary-projection Store refresh](admin-service-discovery-store.md)
and explicit login fallback before administrative-key reservation. Eight new
JVM and six Android outcomes are mandatory; current floors are 143 identity and
333 unique Android outcomes on each API29/35/37, plus three additional 90%
transport-class checks. Existing gates remain mandatory. No execution result,
live public descriptor publication or physical native-admin acceptance is
recorded for this candidate. The installed v84 Direct-policy checkpoint above
is not changed by these source additions.

## Earlier physical/source checkpoints - v82 and v83

The earlier [v82 USB/Wi-Fi checkpoint](non-lte-acceptance-20261116.md) records that
historical installation and its exact eight-job source CI:284 actual Android outcomes per
API and53 native roots in ordinary/race suites. The phone's final observed-window
batch has20 outcomes, including11 virtual coordinator cases, plus two real
six-second Wi-Fi cycles and native-process recovery. Identity/configuration,
consent, authentication method and empty outbox were preserved and original settings/radios
restored. The receipt preserves the original sleeping-screen chat failures, a
guarded precondition stop and the later cleanup RuntimeError with its cause
`NOT_VERIFIED`. Three subsequent read-only samples over28 seconds establish the
actual owned TUN/HTTPS204/Online restoration separately from that exception.

The same checkpoint pins v83 source CI at287 actual Android outcomes per API,
53 native roots and20 newly affected mandatory JVM outcomes, not the total JVM
count. Signed managed-chain acceptance, normal configuration publication,
authenticated administrator readback and full adaptive routing remain open.
Earlier v79 and pilot Control Plane binary rollout evidence stays historical.
The [v77 chat/source checkpoint](chat-acceptance-20261115.md) retains its earlier
device-only chat scope.

See the [2026-11-15 source, CI and USB/Wi-Fi checkpoint](non-lte-acceptance-20261115.md)
for the earlier Android v73 and Control Plane snapshots, delivery provenance,
physical recovery, live console readback and remaining scope. This refresh does
not promote a broad requirement from a component test or merge status.
The [v75 runtime checkpoint](runtime-acceptance-20261115.md) supersedes runtime
delivery and integration status without closing the remaining milestones.

## Historical foundation integration - 2026-11-01

The following table and counts document the earlier accepted foundation.
Current source and acceptance are pinned in the checkpoint above.



| Component | Accepted implementation | Integration into main |
| --- | --- | --- |
| Android | `e2291a71fa8491497f342fe26fbdf36788e2b59a`; [Actions41284851623](https://github.com/nd4y/syn443-android/actions/runs/41284851623) | [PR25](https://github.com/nd4y/syn443-android/pull/25), merge57038f4249b71766f5146af0d3298210192afab5 |
| Control plane | `c1fae966a2a0030a2d6e949b35716d767ea79e4c`; [Actions40510900456](https://github.com/nd4y/syn443-control-plane/actions/runs/40510900456) | [PR11](https://github.com/nd4y/syn443-control-plane/pull/11), merge3d7763ac39f445d52e8ae32c102143fae2d88d2e |

Each integration preserved the exact accepted source tree and commit ancestry.
Superseded stack PRs are closed with integration links; this does not turn a
historical failed/intermediate CI run into a passed run. Unverified side branches
and dependency updates are separate. Subsequent main/PR CI validates integration
and documentation commits independently. A merge is not a production deployment.

The accepted Android snapshot passed159 JVM methods and138 mandatory outcomes on
each API29/35/37, with zero skips/errors/failures. It retained the previous122 cases.
The exact Actions APK v26/0.7.0 also passed57 physical UI/storage/media/Keystore
checks on USB Xperia. Real public HTTPS, NetBird/internal SSH, independent optional
failure, visible route outcomes, Wi-Fi loss/return with fresh evidence, controller
death, reboot Off/On, update Off, Force stop/update/foreground and actual Android
Always-on/lockdown were checked. Newer Stop wins; a saved engineActive checkpoint
cannot claim a currently owned process. Configuration, two SDK identity fields
and original system/mobile-data settings were preserved/restored; main APK was
retained, test APK removed, Wi-Fi validated and VPN Off at final device readback.
Full status readiness after Wi-Fi return took73.12s including the probe interval;
this is not packet-outage latency. Device records/screenshots/configuration stay
private. This historical receipt covers the version installed at that test.

Control-plane acceptance includes Go/race, PostgreSQL process/role/transaction,
temporary Keycloak and browser support-chat checks. Prior isolated synthetic
deployment/phone evidence covers SQL history and complete25MiB files, user/admin
reply, role withdrawal and device image/video compression. Production deployment
and physical browser download persistence are not implied by browser CI.

## Milestone boundaries

| Milestone | Implemented scope | Remaining gate |
| --- | --- | --- |
| M0 | Shared bounded Go/Kotlin reference ranking, coordinator and contracts | Foundation only; not full route exploration |
| M1 | Real TUN/native host, durable intent, bounded recovery, direct/two-hop/NetBird paths, per-outbound evidence and reproducible Android lifecycle | LTE/restricted LTE, natural Doze, unplugged battery and endurance; full OS/routing predicate matrix |
| M2 | Keycloak/OIDC/PKCE/DPoP pilot, Keystore identities, SQL device sessions, signed assignments, refresh/cache/lease/revoke, transactional activation and rollback | Release invitations/QR/manual binding and live acceptance for full enrollment, managed overlays and root rotation |
| M3 | Embedded engines, a scoped Remnawave API resource, subscription normalization and addressed Wi-Fi fetch, separate API/worker/web processes | Live provider and complete protocol acceptance, native mobile edit/publish, all managed settings and administration workflows |
| M4 | Reference comparator, bounded graph planner, managed target checks, partial diagnostics, internal Wi-Fi failover candidate, [technical telemetry pilot](technical-telemetry.md) and basic SQL support chat | Runtime graph exploration/quarantine across all four modes, cohort policy rollout, full telemetry/incident pipeline and retention controls |
| M5 | Reproducible CI and scoped physical evidence | Complete version1.0 security/reliability/update/migration/restore and production acceptance |

HTTP/SOCKS/VLESS/SSH/selector/url-test and NetBird are accepted configuration
types in the embedded adapter. Full physical protocol/transport/chain acceptance,
including XHTTP and restrictive-cellular emergency VLESS paths, is still separate.
NetBird direct mode attempts P2P before relay fallback; VLESS mode has a dedicated
detour with no hidden direct fallback. Direct home access was physically checked;
that is not restricted-LTE acceptance or managed overlay enrollment acceptance.

The completion branch adds signed route-check activation and the managed overlay
vault/controller/private-host protocol; see managed-overlay.md for exact accepted
components and still-pending integration/device evidence. Inline overlay secrets
or paths remain rejected. A source implementation is not milestone acceptance.
Multiple Remnawave resources, x-ui/3x-ui and Tailscale/ZeroTier remain extension
contracts by design, not implemented version1.0 requirements.

## Evidence index and register semantics

The registers track product requirements, including cross-component contributions.
Evidence may point to this pinned cross-repository inventory when implementation
lives in the other component. Local evidence links are also retained. No normative
register text, ID, acceptance row or specification hash is changed by this update.
Targeted evidence/scope notes retain their existing partial or planned status;
a candidate core is not a full requirement pass.

- `planned`: no accepted implementation contribution recorded for that row.
- `partial`: concrete code/tests cover a subset; the full requirement is open.
- `implemented`: all clauses are implemented, but required acceptance is incomplete.
- `verified`: every clause and its required acceptance are proved for the declared scope.

Test counts, line coverage and existing file paths alone never promote a broad
requirement. New partial rows contain implementationScope and remainingScope.
Existing partial evidence remains historical unless a new snapshot says otherwise.
No full M1-M5 or production-readiness claim is made by these statuses.

| Requirements | Concrete contribution | Unaccepted remainder |
| --- | --- | --- |
| ARC-02/03/04/07, REC-01..06, ENG-01/02/08, AC82..90 | Durable controller, Stop/generation fences, bounded crash/hang recovery, actual per-outbound target evidence and USB Wi-Fi/OS cases | Full cross-mode/admission/budget matrix, LTE, natural Doze, energy/endurance and every OS/routing predicate |
| MOD-01..10, ENG-05 | Isolated host/TUN adapter, source/patch/toolchain locks, built-in modules, native alignment and ordinary/race tests | Complete capability/version matrix, signed release inventory/SBOM, all update/retirement acceptance |
| NB-01/02/05/06/07 | Direct-first/deferred SDK, strict VLESS detour, local identity, bounded cached roster/diagnostics and home traffic proof | Managed account credential retirement, backend peer lifecycle, DNS/route conflict and full handover matrix |
| CHK-01..12, CHECK requirements | Bounded TCP/SSH/TLS/strictHTTPS all-of checks through selected outbound with fresh scoped samples and check/cancel/status | Full rule/class/template plan model, any/quorum/stages, exit attribution, scheduling/dedup and visual profile editor |
| LOG-01..04, ADB-01..04 | Bounded redacted lifecycle/exit/resource snapshots and [debug ADB client](adb-control.md) | Full log channels/retention, configuration operations, release opt-in and server audit |
| AUTH/PROV/SEC partial rows | Pilot protocol/Keystore/journals, signed device-key policy and SQL authorization/publication | Full release onboarding, invitation trust, rotation, managed overlays and operational acceptance |
| CHAT partial rows | SQL message/file integrity and atomicity, Android user/admin and web chat, compression/retry/withdrawal | Complete retention/quota administration, production operations and restricted-network acceptance |
| ARC-03/05, REC-01/02/04 | Bounded continuity/recovery source CI and v82 Direct-policy USB/Wi-Fi/native recovery; coordinator phone cases remain virtual | Activated managed adaptive chains, full mode/lifecycle matrix and shared global energy/admission remain open |
| MOB-01/03/06 | Trusted Custom Tab URL/intent source and phone checks; v83 separately signed metadata/encrypted cache accepted in emulator CI | Actual browser/Keycloak/MFA/device-card acceptance, native API screens, local edit/push and complete one-hand workflows |
| AUTH-02, MOB-04 | v87 source joins anonymous descriptor transport, installed-root/exact-projection Store refresh and same-owner pre-key admission; eight JVM and six Android outcomes are source-pending | Actual HTTPS/Keycloak mobile login, live ACL/MFA/capability recovery, mutation workflows and physical native administration; metadata is not credential or role authority |

Source/test inventories for review:
- [Android controller and UI](https://github.com/nd4y/syn443-android/tree/e2291a71fa8491497f342fe26fbdf36788e2b59a/app/src/main/kotlin/io/syn443/android/vpn)
- [Android acceptance drivers](https://github.com/nd4y/syn443-android/tree/e2291a71fa8491497f342fe26fbdf36788e2b59a/tools)
- [Native engine adapters and tests](https://github.com/nd4y/syn443-android/tree/e2291a71fa8491497f342fe26fbdf36788e2b59a/native)
- [Enrollment/SQL/worker/chat code](https://github.com/nd4y/syn443-control-plane/tree/c1fae966a2a0030a2d6e949b35716d767ea79e4c/internal)
- [Control-plane acceptance](https://github.com/nd4y/syn443-control-plane/tree/c1fae966a2a0030a2d6e949b35716d767ea79e4c/docs/TESTING.md)

An earlier isolated API29 policy-bootstrap unavailable/rollback event has no
proved root cause and did not recur in the final three-API snapshot. Bounded
DEBUG worker diagnostics remain available; unrelated changes are not called its fix.
All builds run in GitHub Actions. Physical USB/Wi-Fi and privacy/cleanup evidence
remain separate. No production secret, provider URL, identity file or raw device
log belongs in source, fixtures, Issues, Actions artifacts or releases.

### Android chat composition and encrypted outbox

The shared user and administrator composer keeps the IME composition range. A message or attachment can enter the outbox only after composition ends and the user activates Send. The outbox checks Unicode before encoding or changing an existing draft. Instrumentation covers the button, Enter during composition and SQL reopen after rejected malformed and oversized replacements.

### Common probe failure and NetBird status

A failed check at the same destination on both the active and reserve paths leaves both eligible for another attempt. The coordinator needs a fresh, independently verified and selected replacement before attributing a failure to the previous path. A cancelled or unavailable check has its own status. This covers the shared-target case in CHECK-07. Wider correlation across independently managed health services still needs acceptance.

The Android NetBird screen distinguishes a reported connection from missing evidence, limits the peer list to the current owner, and shows the reported direct or proxy path. The OVL-07 register entry covers this NetBird view. The optional [overlay health query](managed-overlay.md#read-provider-health) adds a scoped peer path and an independent route result. Reserved providers return only their implementation status. The linked older run covers the original view. [Protected source and emulator checks](https://github.com/nd4y/syn443-android/actions/runs/44923778498)

## Assigned home Wi-Fi TLS checks

An adaptive policy with `network.home-proof.v1` can nominate one private
TLS service. On an eligible Wi-Fi network the client binds its TCP socket
before connecting to the assigned IP. The handshake requires the ordinary
certificate chain, the assigned DNS name and the leaf public-key pin.
The client sends no application request. A successful handshake admits
home-specific graph entries for up to three minutes and the policy lease
may shorten that time. Unconfirmed Wi-Fi keeps its ordinary route choices.
New native TCP dials and route probes recheck the monotonic deadline.
The status panel shows the result for the current network and engine.

## Assigned and temporary network mode

On the main VPN screen a running adaptive profile shows its current mode and
whether it was detected, assigned by the administrator or selected manually.
When permitted, choose a mode and duration in minutes. The same dialog can
cancel the temporary choice. Network replacement, policy withdrawal and time
expiry retire a previous choice. A home mode requires a fresh TLS proof on
the current Wi-Fi even when explicitly selected. A mode selection grants no
additional direct egress.

Opening the dialog selects the current mode if the policy allows the user
to choose it. Changing the duration alone keeps home Wi-Fi or restricted
cellular selected. For an existing manual choice the initial duration is the
remaining time rounded up to minutes and capped by the policy. Confirming
starts a new interval, still bounded by the policy lease. If the current
mode is outside the available choices, select an allowed alternative before
confirming. Cancel discards the draft. Clearing a manual choice restores
the assigned or detected mode, even if the draft duration is invalid.

A new detector result can change the cellular mode while the physical network
and both available choices stay the same. The controller replaces the command
stamp when the effective mode, source, available choices or maximum duration
change. An unchanged observation preserves an open draft. A replacement
closes it and rejects a late confirmation from the previous observation.

The eight required controller and Compose tests use synthetic observations.
The enrolled emulator also exercises traffic before and after a temporary
ordinary Wi-Fi choice. AC09 remains partial pending physical verification,
route-choice explanations and traffic checks across all four modes.


## Management outage on Wi-Fi

AC17 now combines the connectivity test with a full encrypted queue.
Only the Android test APK seeds 128 synthetic records on a disposable
emulator after enrollment and consent, before VPN startup. The fixture
rejects telemetry with HTTP 503, including while management is reachable.
The test requires a complete batch of 32 before interrupting the shared
management path. After the traffic checks and policy renewal, it stops
the VPN and reads the same consent-bound queue. It requires 128 entries,
a new event, positive overflow and zero time-based removals. The
instrumentation returns only a verdict. It does not measure throughput
or claim an existing TCP stream survived process death.

The issuer-only stage keeps the policy API reachable while telemetry
continues to reject batches. The driver witnesses a discovery failure on
the loopback TLS issuer and arms the next device-session rotation. It
checks that the API accepted the new session for revision 2, the client
committed that revision, the TUN interface and owner stayed the same,
and independent traffic still used the assigned proxy. Once the combined
outage ends, the restarted client must receive revision 3. This covers
device-session renewal during an issuer outage. A fresh interactive login
requires the issuer.

Local source gaps count missing sequence positions ahead of a complete
64-record lifecycle ring. They provide no evidence about the kind of
records lost. They are separate from encrypted queue overflow and never
enter a wire batch. The main encrypted queue retains its exact v1
format. A separate encrypted checkpoint uses the same erasable key
and distinct authenticated context. It retains the previous count until
the queue advances to the matching cursor. A legacy client can acknowledge
events without knowing about this checkpoint. Missing or invalid counter
data cannot supply a trusted count. Older clients do not count new gaps.


The enrolled VPN test can disconnect the shared issuer, policy API and
telemetry endpoint while the application proxy continues to answer. It checks
a TCP refusal from the application UID before and after killing the controller,
then checks application traffic at the proxy. The replacement controller and
engine must keep the original binding and active policy within its offline
lease. After restoring management, the test requires a fresh signed revision
and another application response. This exercises BOOT-01 on the disposable
Wi-Fi emulator. Physical Xperia recovery has its own acceptance record.


## Packaged backup exclusions

Release CI reads the compiled Android manifest and resolves its extraction
resource in the APK resource table. It checks the default and all qualified
variants. Both cloud backup and device transfer must exclude the entire
application storage domains, including credential and device-protected files,
preferences and databases. The normal APK also disables legacy full backup.
The release fails if any selected XML grants access or cannot be resolved.
Physical device migration and other NFR-04 clauses have separate acceptance.
[Android backup rules](https://developer.android.com/identity/data/autobackup)


## Rechecking the last working route

When the native owner restarts on the same observed link, or Android updates
that link's metadata under a compatible signed policy, the coordinator can
probe the most recently working path first. It keeps one hop list per group
for up to two minutes from the original measurement. The frontier checks the
new context and removes duplicate candidates. A failed retry gives the other
eligible paths their ordinary turn.

The new context begins with no measured route, latency or traffic permission.
The native engine must return a current probe result and confirm selection.
A different link, changed policy authority, suspected failure or expired hint
uses the normal cold search. This history is process-local.

## Fresh adaptive checks at activation

When a signed policy enters its trial, the controller requests a fresh check
for each required adaptive group. A result from work started before the trial
cannot establish availability in the new window. The next check uses the usual
native receipt, current network scope and probe budget. The regression case
delivers an earlier selection after activation starts and checks that a new
request is necessary. The enrolled emulator suite also runs independent TCP
traffic through a signed candidate on Wi-Fi.

## Route selection and cooldown acceptance

The protected Android build exercised five JVM cases and twelve distinct
Android cases on each of API 29, 35 and 37 for AC43, AC46, AC53 and AC55.
They cover the stable slower reserve, a single half-open trial, retained
cooldown and resuming a 500-path search. The acceptance register records the
remaining scope for each case.
[Protected routing checks](https://github.com/nd4y/syn443-android/actions/runs/45070035378).

## Physical Wi-Fi and LTE handover measurements

The 7 December 2026 series used independent HTTPS checks through the app-owned
tunnel after changing physical transport. The table keeps each recovery
measurement series separate and reports p95 for each direction.

| Tested source | Wi-Fi to LTE | LTE to Wi-Fi | LTE p95 | Wi-Fi p95 |
| --- | ---: | ---: | ---: | ---: |
| Reference `85d258cd` | 50/50 | 50/50 | 10.704 s | 16.891 s |
| PR #349 `2f741246` | 6/6 | 6/6 | 10.484 s | 9.297 s |
| PR #351 `568c8ccb` | 50/50 | 50/50 | 10.734 s | 21.844 s |
| PR #357 `3280d97f`, one device | 50/50 | 50/50 | 10.9 s | 14.4 s |
| PR #364 `cdcaa6cc`, one device | 50/50 | 50/50 | 10.6 s | 14.4 s |

The reference and PR #351 50-cycle series exceeded the 15-second Wi-Fi p95
objective. Five Wi-Fi returns in the PR #351 series took longer than 15 seconds.
The six-cycle series has its own timing sample. [Reference build](https://github.com/nd4y/syn443-android/actions/runs/47774236873) · [PR #349 build](https://github.com/nd4y/syn443-android/actions/runs/47829787803) · [PR #351 build](https://github.com/nd4y/syn443-android/actions/runs/47838210013)

### Single-device #357 measurements and rapid switches

Each recovery was timed from the first observed eligible physical underlay
through the same-epoch and same-transport readback after an independent owned
HTTP 204.
The p95 uses nearest rank for each direction. The #357 50-cycle series met
the 15-second p95 target in both directions on one physical device. It
recorded zero timeouts. One LTE recovery and two Wi-Fi recoveries exceeded
15 seconds, with a maximum of 44.2 seconds across both directions. The
measured APK came from PR #357 at `3280d97f`. Protected main `8f80c1be`
contains the same source tree and has its own push workflow.
[PR #357](https://github.com/nd4y/syn443-android/pull/357) · [Measured APK's PR CI](https://github.com/nd4y/syn443-android/actions/runs/47869535108) · [Protected main push CI](https://github.com/nd4y/syn443-android/actions/runs/47894584344)

A separate series on the same device completed 20 rapid switches. The final
owned HTTPS check completed 6.7 seconds after the first eligible Wi-Fi
observation following the final switch. The Android event log showed zero
new crash or ANR events during this series. AC12 remains partial. It still
requires a second physical device and verification of the crash, ANR and
deadlock criteria across the full two-device campaign.

### Single-device #364 measurements and rapid switches

This cohort used the same timing and percentile method as #357. All 50
transitions in each direction recovered independent owned HTTPS. The slowest
LTE and Wi-Fi recoveries took 14.3 and 15.4 seconds respectively.
Zero LTE recoveries and one Wi-Fi recovery exceeded 15 seconds. Two Online
epochs, one per transport, each recorded three independent TLS failures before
the independent HTTPS check recovered.

A separate 20-rapid-switch series on the same physical device recorded the
final owned HTTPS check at 10.6 seconds and zero new crash or ANR events in
the Android event log. AC12 remains partial and still requires two-device
acceptance. The measured APK came from PR #364 at `cdcaa6cc`. Its PR CI
passed all eight jobs. PR #368 integrated that same source tree into
protected main at `3a91fec0`, with a separate push workflow.
[PR #364](https://github.com/nd4y/syn443-android/pull/364) · [Measured APK's PR CI](https://github.com/nd4y/syn443-android/actions/runs/47893838866) · [PR #368](https://github.com/nd4y/syn443-android/pull/368) · [Protected main push CI](https://github.com/nd4y/syn443-android/actions/runs/47931371921)

### Separate TLS observations and no-VPN control

Paired HTTPS checks on the PR #351 build observed TLS failures after TCP
connected. On one Wi-Fi return, the independent check had yet to receive
HTTP 204 at the 67-second cutoff. A separate diagnostic cycle recorded
`SSL_SYSCALL` after TCP connected and later recovered independent HTTPS.

In a separate no-VPN control, both HTTPS targets returned HTTP 204 after
each of six Wi-Fi returns, for 12/12 successful requests.

A later diagnostic on the #357 build, separate from the 50-cycle series,
recorded eventual recovery in 10/10 transitions in each direction. During a
Wi-Fi return, a mandatory same-epoch check returned HTTP 204 while the
independent check saw `SSL_SYSCALL` twice and then returned HTTP 204 by
11.1 seconds. One LTE recovery took 42.9 seconds with repeated TLS `EOF`.
The intermittent delays and the cause of the TLS failures remain unresolved.
The Wi-Fi p95 objective across devices, restricted-cellular detection,
natural Doze, unplugged energy and endurance still require evidence.

## Bidirectional TCP and UDP switches

The native test suite exercises a primary exit, its reserve and the return to
the primary. The TCP test requires fresh evidence before each selector change.
Existing streams exchange distinct payloads after both changes. A new stream
uses the current exit. Counts at both HTTP proxies and the echo target include
the route checks themselves. Network invalidation also restores the default.

The UDP case keeps SOCKS associations open and checks both existing and
reopened associations. It compares the datagram counts at both proxies with
the target after each echo. Both protocols have a final negative check with
the selected listener closed. Unexpected delivery or use of another exit
fails the test. These bounded loopback cases run in normal and race builds.
Physical TUN handover and sustained load remain separate AC20 checks.

A concurrent native case holds numbered echoes across two selector changes.
Two TCP and two UDP flows start on each visit to a path. The fixture then
closes the listeners and active connections of the selected path with frames
outstanding. It accounts for received, disrupted and refused requests and
requires recovery only after explicit selection of the reserve. Independent
target and proxy observations detect unexpected deliveries. Normal and race
runs must each execute the case once.

## Split DNS over the Android tunnel

The AC15 instrumentation case sends requests from a separate app UID.
It verifies working public A and AAAA lookups around two private lookups
while the NetBird service lacks registration. A public resolver trap must
observe neither private request. A separate assigned test resolver returns
the address used for a challenge-bound HTTP exchange. This positive path
checks DNS-to-HTTP delivery through the tunnel. A provisioned overlay must
still demonstrate the same delivery on a real network.

On failure, the traffic UID reports whether the VPN, DNS and routes are
still observable. The receiver records unrelated datagrams separately for
each resolver before and after the test call begins. These observations
cannot change the original verdict or identify the exact instant of loss.
The fixture sends no additional probe and retains the 1,250 ms timeout.

## Probe budget and reserved providers

[AC55 checks](https://github.com/nd4y/syn443-android/actions/runs/50508301497)
include three JVM cases and five cases on each of API 29, 35 and 37.
With 16 healthy groups, 96 routine starts left capacity for the failed
incumbent and a reserve. A second scenario counted a cancelled peer check
against the same rolling limit. Once all eight minute slots were occupied,
the search waited for the oldest charge to expire and resumed at the next
candidate. Owner replacement preserved the 128-start hourly ceiling.
Device power measurements remain part of AC13.

[OVL-03 Android evidence](https://github.com/nd4y/syn443-android/actions/runs/50557911977)
and [paired server evidence](https://github.com/nd4y/syn443-control-plane/actions/runs/50561721668)
cover the two reserved overlay names. Tailscale and ZeroTier cannot use
an existing NetBird identity. On all three Android API levels, the provider
query reported their availability without reading the NetBird snapshot.
Only the extension boundary is included in version 1.
