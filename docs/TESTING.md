# Testing and release gates

## Source usage and scheduling

Exercise a second import with an unrelated routing change. Verify isolation
of approved addresses, usage and success times from direct dispatch limits,
source-specific revocation and renewal evidence. Include a lost reply,
credential rotation on either side, a skipped profile, reordered slots, a
shorter requested interval and reboot. Upgrade a legacy encrypted record
twice and verify both interrupted replacement and the original projection.
Check the manual deadline after reboot, repeated replacement with inactive
timers and a damaged cache when switching to an offline profile. A revoked
reader must retain its denial while the replacement observes a provider
expiry. A new reservation admitted after clock rollback must supersede the
old interval even if the device reboots before receiving a reply.

The local subscription inventory requires 55 journal, 12 scheduling and
11 control outcomes on each emulator. Verify fresh and spent uint64 counters,
independent quota ages, missing or contradictory evidence, separate readers,
clock rollback, process restart, elapsed lifetime and reboot. The 280 dp UI
case uses 200% font scale. Confirm a single pending timer retires each source
even with VPN off. Return a manual refresh result before the next frame and
check only the requested source is fetched. At the nearest subscription
deadline require a local journal read without another network request.
Repeat after clock changes. On a backward clock adjustment, hide traffic
amounts until the last displayed clock reading is reached. Check recovery
both with a freshly parsed copy of the same reply and without any reply.
The elapsed deadline must still hide the amount even if wall time is behind.
The host TLS test sends one legacy panel reply, a gzip
provider response and two panel receipts. It rejects a usage request header
on a direct connection and verifies the accepted measurements after reopening
the encrypted journal. The cold scheduling scenario checks an initial bounded
delay and verifies that recorded attempts retain their exact next due time.
A separate encrypted-journal case commits two responses out of receipt order
at millisecond precision. It checks both lifetime bounds after a delayed
write, a real backward adjustment, cold reopen and an already expired lease.
A second case holds the decoder lock through receipt. The response time must
precede the wait. Cancelling a waiting reader must clear the response body.
Jump the wall clock in both directions. Reopen the encrypted journal between
admission, completion and the next possible dispatch. Check the last millisecond
of both periods, mode changes, a failed read, the reboot path and older records.
Reopen the journal after the first dispatch on a simulated new boot, without
recording a reply. A previous date must never restart the wait on rollback.
For an independent administrator login, pause the activity with account
settings expanded. The button must remain disabled until a fresh account
frame is available, even when the generation has not changed.

## Mobile invitations

Actions requires 15 named JVM outcomes and 33 instrumentation outcomes
for the wire format, signed discovery, invitation lifetime, bounded Binder
messages, controller, QR delivery and on-device admin screens. Missing,
duplicated and foreign-class substitutions fail the evidence checks.
Five invitation classes each retain the 90% line coverage requirement.
The recipient lookup accepts the exact account, signed service ID and
revision only. A 280 dp screen with 200% font scale verifies the displayed
expiration. Changing owners and switching to manual entry retire the review.
After expiry, verify a blank recipient and the original duration. Dismiss
the editor and wait for one fully visible, settled action. The fourth lookup
must have the new form values and cannot authorize an expired invitation.
Stop and resume the activity with an issued invitation. Verify that only
an explicit status check reads it again and that no QR code is restored.
Open the completed device only on request. Check the exact recipient,
membership before and after the reads, revision changes, a paused visit
and a replaced login. A nearby match must never open another card.
Resize a QR from one pixel too narrow to the exact module threshold,
remove it and repeat. Neither resizing nor removal may copy a link.
Replace the session, expire a captured action and confirm that neither
can dispatch a stale request. The recipient must explicitly reveal the
pairing details on each visit. Both values disappear together on expiry,
including when a controller read stalls.

The pinned Control Plane produces a fresh signed test enrollment link.
The Android administrative protocol verifies that link and processes
pending approval, provisioning, a temporary failure, readiness and
withdrawal. A recipient read supplies the current grant and limits the
draft lifetime before a separate issue request. Go checks the exact seven request envelopes against the
catalog schema, including the leading zeros in the approval code, the
positive lookup version and the final observed version. A separate
negative case sends version zero to the schema validator. Another rejects a grant in the owner-only lookup. The test
fixtures use disposable keys and local synthetic endpoints only.

On a disposable emulator the Android bridge crosses a wrapped in-process
resolver for the positive case. A synthetic authenticated controller hands
off one review and accepts one issue. Returning the first result must not
cancel the transferred review, and a duplicate issue must not reach the
server. A second case crosses the actual Binder boundary and verifies a
refusal for an unavailable session. The successful exchange uses a test
provider, so this pair does not establish a live cross-process login.

Physical acceptance still requires scanning between two test phones,
a scoped account, confirmation on the receiving phone, an independent
status check, and inspection of the system clipboard preview. Never
withdraw a real registration to test invitation withdrawal.

## Late invitation actions

Use real clicks on enabled controls. For a late event, capture the very same
handler supplied to the button before the dialog or the foreground visit
ends. A detached Compose node no longer owns a valid accessibility action.
The debug-only composition observer forgets each handler on disposal. The
test holds one old reference and invokes it on the UI thread after checking
the old control has been retired. Check the command list, QR state, code
and fingerprint after each event. No observer exists in the release build.

## Native administration over HTTPS

The JVM and APK job requires the Android protocol to complete a disposable
Keycloak login and refresh. The focused Native administrator HTTPS workflow
also runs on test/native-admin-* branches when the protocol or fixture
changes. It can be started manually for a selected revision. It uses no
deployment secrets or release signing and uploads no artifacts. Both paths
run tools/run_admin_keycloak.py on a hosted Linux runner. See
[the protocol checks](mobile-admin-bootstrap.md#https-login-conformance-in-actions).

## Separate sign-in on a phone with a local VPN

Thirteen mandatory emulator cases cover the signed service selection, read-only
trust store, account journal, independent administrator login, portal and callback
routing, and foreground changes. A repeated selection or a recreated controller
invalidates a previous launch. The UI tests offer the administrator action with
the local VPN on. Confirm on hardware that browser Back returns to the current
screen, that a new visit requires a new tap, and that the VPN owner, configuration,
routing and device registration stay unchanged through login and logout.
The portal-only descriptor must still offer browser access without native sign-in.

## Returning to the browser and the current network

Four additional emulator cases cover a browser return without a stop,
a stale service selection after controller recreation, retiring the screen
instead of retrying against that selection, and dropping card contents and
favorites on an authoritative list withdrawal. The API fixture separately
tests scoped and complete withdrawal without ending the OIDC session.

Two local home cases advance elapsed time across an uptime pause, deliver
a late TLS success, and check a DNS response against its original deadline
even after a valid early renewal. The native tests compare the TCP and UDP
choices on screen to the next dial after a failure, before the next scan.
No Android alarm is added. Real Wi-Fi handover still requires hardware.

## Mobile administrative entry and card refresh

Five mandatory AdminOperationRouteTest cases cover registration withdrawal.
They exercise a fresh device confirmation, cancellation, two taps, a lost
response, an explicit status check, a changed user scope, an account switch
and expiry of a report while the write is in flight. A timer may close a
filtered card without invalidating the result of an already sent command
from the same administrator. Changing the session still discards that reply.
The component suite uses a 280 dp column at 200% font scale. The protocol
and controller suites use synthetic credentials and fixtures. No test
revokes a working registration.

Two required AdminOperationRouteTest cases cover the user directory. They
exercise explicit search, keyboard submission, a literal prefix, invalid and
empty input, continuation across two pages, owner selection, device search,
refresh and reset. The tests reject a changed account on a card, deny a
scoped read, change the login generation and cancel an outstanding lookup
at logout. Fake bridge calls are counted so an unintended global list read
fails the test. The protocol and controller suites cover the request and
reply bounds, the account digest and the absence of a broader retry.

A separate prototype test verifies that the model actually starts, waits
for a result and stops before it rejects the late result. This check covers
a UI model only. The VPN lifecycle suite tests the service separately.
Camera denial diagnostics retain only categories for window and layout
changes and elapsed times. A final observation can never authorize a tap or
substitute for the system permission decision.

The existing browser and inventory suites cover the home and menu actions
together. They exercise a large-font layout, grant changes on one account,
two taps in a single frame, rapid foreground changes and an intercepted
Custom Tab intent. Card checks include a second page, a truncated prefix
with 32 other matches, late owner change, a runtime denial and recovery
from a short controller busy state. A device that leaves the issue filter
keeps its updated row and loses the hidden card and its actions.

AdminActivationInventoryTest now checks the selected assignment, issued
revision and explicit provenance against the device receipt. Matching numbers
alone cannot confirm delivery. Checks include different counters, restricted
activation, rollback with and without a previous policy, a missing source or
clock, malformed states, owner changes and independent expiry in both orders.
The Compose scenario checks the selected lines and drops them on filtering.

Two required AdminOperationRouteTest cases cover the independent receipt
deadlines. One pauses a visible activity, advances the device clock, resumes
and lets two rows expire without another request. The other holds a runtime
read beyond both deadlines. A late reply cannot restore an expired issue,
and expiring a row preserves independent editor state. The API and bridge
suites cover malformed timing, zero after rollback, a concurrent report
newer than the list observation, legacy snapshots and the single optional
field compatibility request. Another required case verifies the sample and
receipt clocks of a runtime report, all seven VPN phases, an absent policy,
strict field types, the size limit and expiration during a read. Physical
mobile acceptance is tracked separately.

When the emulator shows an error dialog, an unparseable event can identify
only a bounded field category and a possible focus category. These diagnostics
cannot establish ownership, permit a click or turn an error into a pass.

## Mobile access checks

The identity tests exercise all eleven admitted pairs of registration
and broker states. The controller fixture checks the exact request,
reply bounds, cancellation, and denial. Named emulator cases verify
the IPC decoder, retirement of an open card, an explicit check after
removal, and changes of user scope and session during the request. Failed
reads must drop old documents if a fresh local session check fails.
The result also runs at 280 dp and double font scale. No test issues
a device revocation on a live server.

## Mobile diagnostic results

Two named instrumentation cases cover the private reply decoder and the
foreground device card. They check exact response shapes, the 4096-event
budget, expiry across device sleep, a replacement request, an explicit
refresh, and an administrator change while reading. The controlled
transport fixture also decodes the controller's actual IPC payload and
checks request counts, permission denial, cancellation, and a fresh MFA
challenge. A narrow, large-font UI fixture checks the seven counters,
their accessible collection and the absence of private identifiers.

## Capture to packaged engine

The local route phase on each disposable Actions emulator receives one
deterministic, synthetic capture converted by the real Python sender. The
runner supplies the exact bytes and digest only to this phase, without a
file, a device export or an APK asset. A missing input fails the check.
The Android reader verifies the digest, both selector choices, ordered DNS
and routing, the installed and absent package mapping, and rejection of a
different UID. After a storage round trip the same document must construct
and close the packaged Go runtime twice. The Wi-Fi projection uses direct
NetBird. The mobile projection uses VLESS through a URLTest group.
The fixture has a WireGuard endpoint and incoming connections remain blocked.

This checks compatibility through engine construction. It neither starts
the engine nor exercises enrollment, connectivity or a physical handover.
Only the synthetic input in tooling is eligible for instrumentation arguments.
Real captures must stay in memory on the operator host and off CI.

## Local decisions since a mark

Run the native activity and first-reply cases with and without race
detection. Require a random, process-local window marker on every active
read, including an empty one. Network resets and a new engine must have
different markers even for equal totals. Late replies cannot move between
windows. The packaged TCP and UDP drivers compare observations within one
window across selection and address updates. The wire reader still supports
a legacy snapshot for cumulative display only.

Exercise the mark through the local screen with a fresh baseline read,
another application in the foreground, a changed window with higher totals
and manual clearing. Verify that late reads, an altered rule, a missing
row, a decreasing count and a five-minute deadline retire the comparison.
Test the maximum of 513 rows, totals above a signed 32-bit value and
independent TCP and UDP saturation. No mark, window marker or delta belongs
in a transfer file, telemetry or a diagnostic export.

## Local route import in a fresh emulator install

Each supported API runs two test-only driver calls after ordinary instrumentation.
The first uses an encrypted synthetic document and the same app-UID provider as
the route screen. It rejects a mismatched package owner and an unreviewed install,
checks the preview without mutating state, saves the profile and a manual selection,
and leaves another replacement at the preview step. The host stops the package,
verifies the controller is absent and starts the second phase. The chosen member
and base document must survive. The uncommitted review must be lost before its
ten-minute expiry. A newly reviewed replacement must allow both home modes.

Before the first TCP or UDP counter snapshot, the test requires at
least three separated observations spanning 2.5 seconds of one active
network epoch. Each observation checks the same VPN generation and
installed revision on both sides of the route status request. A startup
change can restart only this observation interval within the original
55-second budget. After the snapshot any change invalidates the run.
No selection, address rotation, probe or delivery is replayed.

Host checks still reject a different epoch, even on the same transport.
Diagnostics compare only the bounded physical link flags and never print
the network, an address or an arbitrary value from a status response.

The TCP traffic fixture separately installs an ordinary engine document.
A preview of an encrypted local plan must disclose the replacement. Reject
confirmation from a previous review of identical bytes, a changed base,
a missing decision, and wrong types. Only a fresh confirmed review can
replace the original. The UDP and empty-install fixtures retain their
original review format.

The debug composition captures button callbacks for delayed delivery. Test
the old callback after a new visit or generation without invoking a detached
Compose modifier. Exercise the visible controls for both active and offline
choices. The release variant does not retain callbacks.

For NetBird, compare the preview with the checked Wi-Fi and cellular
branches. Test single VLESS, automatic selection and a document without
an overlay. A confirmed receipt can survive a temporary change of peer.
A pending setup still needs enrollment. A stale registration decision
must fail before changing the document, selector, schedule or pending read.
Exercise both receipt states in the import dialog, including 280 dp with
double font scale. Malformed summaries block confirmation and never echo
untrusted values. A replacement with the same digest resets confirmation
when the registration decision changes.

This fixture never starts a VPN, uses a real subscription or registers a peer.
It runs only on the disposable Actions AVD, between two fresh installations.
Only exact successful phase results pass. The host never prints untrusted driver
output. A separate TUN scenario allows only the test APK UID to reach a
loopback listener. It requires a nonce exchange and the corresponding increase
in the route counter during the same network generation.

A second disposable install runs `run_local_route_traffic.py --datagram`.
One test UID sends a UDP payload and receives an exact reply, then asks the
VPN DNS server for an A record over UDP and an AAAA record over TCP. Both
names match two ordered suffix rules. Two UDP listeners on runner loopback
distinguish the primary from the broader rule and the final resolver. Only
the primary can answer the challenge. Any test name at the fallback fails
the scenario. The test application checks the A response and the empty
NOERROR response to AAAA. It requires the same IPv4-only VPN on both sides.
The UID rule must gain exactly one UDP decision and no TCP decision.
In the TCP and UDP trials the same rule must go from no corresponding
reply to one session with an attributed reply and the expected path.
A receipt without the session count cannot satisfy the host. Native tests
cover an unchanged path, a late reply after selector change, multiple
writes per flow, ambiguous choices, concurrent delivery and saturation.
The maximum local readback includes 513 rows with both counts and two
five-node paths per row. Only this readback has a 96 KiB wire limit. The
intercepted DNS requests do not count as ordinary flows. The test does not
exercise IPv6 forwarding or any public resolver.

The same UDP run holds two synthetic subscriptions. Its seed temporarily
disables the disposable app's own boot receiver. Both periodic downloads
are scheduled outside the test window. The imported profile includes two
unused VLESS entries. Their addresses are compared with the launch plan
before and after the live selector change. Only the debug AVD has a
non-exported, same-UID fixture in the controller process. It rejects a
stopped VPN and a different base. For the two fixed test sources it
confirms the first address again and changes only the second. Both update
times must stay at the seed value through both refused rotations and the
selector change. Both must advance together on the accepted update. The
host requires the ordered comparison receipt before the UDP exchange.
The test must still see current/pending and the same two update times
afterwards. A separate UI check keeps edits disabled while Stop retires
the engine and removes both comparison labels. It does not dial either VLESS
entry or prove a provider refresh. The separate HTTPS trial checks the
delivery modes, stale data and a projected new launch.

A separate fresh install exercises cold subscription scheduling with VPN off.
The first driver persists two synthetic records and their attempt times before
a scheduling request can be sent. The fixture temporarily disables its own
boot receiver to isolate a controller start from a boot-triggered reschedule.
The host force-stops the app and verifies the controller is absent. The second
driver verifies the queue is empty and restores the receiver before the first
controller call. A new controller must restore both periodic jobs with about
40 minutes and 22 hours left, without an explicit schedule call. Check each interval, network constraint, delay,
attempt count and corresponding Android JobScheduler job. Replacing the document
with an approved profile without sources must retire both jobs in WorkManager
and the OS. A request to an actual provider and scheduler timing on a physical
device remain separate acceptance steps.

Before the cold start, the schedule fixture saves a manual selector and
changes one source mode while the other source holds a read. It must reject
a second hidden change, keep the first source's attempt time, and invalidate
its read when the original document is imported again. The journal tests
pause between HTTP completion and storage for a successful address update
and a provider revocation. Both outcomes must survive a sibling mode edit.

The import dialog tests cover a status retry without a new key or deadline,
the first visible review line at double font scale and a fresh confirmation
after write access returns. Recovery tests complete a Wi-Fi check after the
cellular callback, including a change of Android validation on the same
physical link. A failed real check can only trigger the usual ranked choice
of an already validated network. Device handover timing is measured separately.

## First run and VPN notifications

The emulator checks that the first sign-in action distinguishes a managed
installation from one requiring a signed invitation. Initial generation zero
with no VPN phase is accepted only with an observed inactive engine and
disabled VPN intent. The setup action cannot turn intent data into a trusted
server, and rotation preserves the review mode. Check both the ongoing
notification text and its stop action while exercising host retirement.
Installed release verification on a physical device remains separate.

## NetBird resource freshness

The client uses the monotonic capture time and the age of the check to
recover the original observation time. A result stays current through
120,000 ms. At 120,001 ms the resource summary becomes unknown and the
individual check results disappear. Peer state has a separate deadline.

The emulator suite covers the exact boundary, a delayed or repeated
snapshot, a new observation, and legacy reports with only a relative
age. The screen test advances the Compose clock and fails on any command.
An independent snapshot test verifies that the internal clock stamp stays
out of the ordinary external report. These checks cover what the screen
can claim. Verifying a physical peer path still requires live traffic.

## Cross-origin redirects during route checks

Two local HTTPS servers listen on different ports. The first responds with
302 and a Location pointing to the second. For an empty 204, a body digest,
an exit IP, a country and GET or HEAD status checks expecting 200, the
native test requires a failed check, exactly one dial and no connection to
the second origin. A refusal by the chosen dialer must reach neither server.
An explicit request to the second origin must succeed. The ordinary and
race-enabled suites both require all six cases.

These checks do not authorize redirects or establish that an external
provider has a stable response format.

## Automatic UDP checks in URLTest groups

Android checks the configured UDP destination and the effective group exits
before starting the tunnel. A successful TCP check alone cannot show that
the configured DNS probe can run. A group may still include TCP-only members
if it has a usable UDP path.

The ordinary and race-enabled native suites send an A question to an IPv6
loopback resolver through HTTP CONNECT and VLESS over TLS. A successful test
requires exactly one connection at each hop and one DNS question. Invalid
HTTP credentials must stop at the first hop. An invalid VLESS identity must
reach both hops without reaching the resolver. This exercises IPv6 at the
exit, independently of the physical carrier's IP version.

## Engine class boundary

Both Android build variants collect the production classes from the app
project before D8. The check also reads the compiled main classes from
every declared core module. A clean, variant-specific staging directory
prevents debug-only classes from satisfying the release check. Missing
inputs, duplicate files and incomplete module coverage fail the job.

Only the Android engine host service and its nested classes may refer to
the gomobile packages. Typed class references, method signatures, generic
signatures and annotations count. Text literals do not. This static check
cannot detect dynamically constructed reflective lookups and does not
prove runtime connectivity or feature availability.

## Mesh bootstrap and manual enrollment

A NetBird DNS server refers to one peer by its outbound tag. The resolver
graph follows that dependency through the upstream transport and rejects
a circular bootstrap before rendering. Tests cover explicit, inherited and
transitive resolvers, a wrong peer, a numeric first hop and independent DNS.
An application DNS default alone does not bootstrap a proxy hostname.

The manual enrollment screen runs with a test provider and the normal
invitation controller. A lost reply and HTTP 503 preserve the original
claim and device key. Two explicit retries reach pending approval without
opening a browser. The fixture holds automatic polling to isolate each tap.
These checks run on disposable emulators.

## Interrupted chat delivery

On a disposable Android emulator the test APK seeds a two-part synthetic
attachment in the normal encrypted queue. The enrolled VPN starts before
the chat opens. A loopback server accepts part zero and drops the response.
The driver backgrounds the app and disables emulator Wi-Fi in airplane mode.
An explicit server outage also covers the reverse ADB connection, which
would otherwise remain available when the physical network disappears.

The driver requires a new network epoch and an HTTP 204 through the proxy
before restoring the chat service. The engine and controller PIDs, VPN
intent, restart budget, assignment and registration must survive. The
foreground chat must query upload status, finish only the missing part,
send once and show one message with a save action. The server compares
both parts and the complete digest. Only the outcome goes into JUnit.
Separate Compose cases cover activity recreation during a retry delay
and invalidation of stale attempts when the login generation changes.
The activity owns only in-memory retry timing and error categories.
Process death and real device radio performance are separate checks.

## Chat markup attachments

On each supported Android API, the controller tests read synthetic HTML
and SVG through FileProvider, reopen the encrypted outbox and verify
opaque file bytes and sanitized names. Compose renders untrusted markup
as literal text. A tap on it cannot launch a URL or download a file. The
save button selects the original attachment. Local IPC replies exercise the
download client, digest checks and cleanup after a denied part or changed
payload. These tests have no live account and do not operate the system
file picker. The server access tests run in the control-plane repository.

## NetBird management checks on a restricted cellular network

Engine API 3 also accepts one connected TCP socket for the reverse
management check. The Android worker needs an explicit signed public
IPv4 target, a fresh budget and the original network handle. It protects
the socket from the VPN and binds it to that network before connecting.
The host duplicates the descriptor and retains it until JNI leaves the
worker. The linked peer checks the original management name over TLS
and authenticates the management exchange without a second dial. The
receipt expires with the session, route, lease or underlay.

Nine required emulator outcomes cover the socket and host boundaries.
Native CI requires five bridge and five peer cases both normally and
under the race detector. Fixtures use synthetic sockets or local test
peers. These checks exercise the components separately.

## Cold start with a registered peer

An enrolled keyless peer with the signed restricted plan can be rendered
in a local hold. The controller validates both branches against the
unchanged signed bytes. Only the private launch receives the hold marker
and the expected identity digest. The native module locks the existing
namespace and compares the manifest and configuration to this digest.
It does not start the SDK, enroll, dial, or repair missing identity data.
A hold cannot forward traffic to the overlay.

Only the verified management checks may nominate a first path. Restricted
cellular requires the approved VLESS leaf. Ordinary cellular and validated
Wi-Fi require a protected connection to the explicit direct target.
The checks keep their single-use, expiry and physical ownership rules.
No path is restored from the previous process on trust.

The gate adds one policy case, seven Android cases and eight native cases
in both standard and race runs. Restricted capability negotiation is
separate from enrollment. A registered peer must already be running
without a setup credential in the committed account assignment.
The ordinary direct and fixed VLESS modes keep their existing behavior.

## Verified Wi-Fi return for an enrolled peer

A validated Wi-Fi path, including a late Android validation, needs
a native acknowledgement of its current network epoch. The existing
mandatory HTTPS checks must all pass on the same activation and device
session. The resulting observation can admit a separate management
check for at most 30 seconds. No more than one observation is issued
per minute. Failed and synthetic batches cannot grant access.

For home Wi-Fi, a signed home proof must still be current and no home
verification can be running. After confirmed retirement the original
deadline may follow a new engine on exactly the same link. The
replacement cannot extend the proof. Neither Wi-Fi mode can reuse
a cellular vote.

Nineteen required emulator outcomes cover the admission, evidence,
network reports, expiry, descriptor transfer and restart boundaries.
They do not replace radio tests or verify the initial activation.

## Return from VLESS on ordinary cellular

The controller requests a direct observation only when the current
enrolled peer runs through VLESS. It requires two agreeing cellular
measurements, an automatic mode, a fresh matching native report,
a signed IPv4 target and an IPv4 route on the same physical network.
An ordinary cellular report must omit the temporary mode deadline.
The signed lease, decision and management response still expire.
The identity can be reused only after confirmed retirement. The new
engine inherits the remaining routing interval and needs fresh
evidence for any later switch.

The detector and return dialer read a socket option before calling
Android VPN protection. This creates the kernel descriptor without
connecting. A rejected or throwing protection callback closes the
unconnected socket and cannot count as evidence of a restricted path.

Fourteen emulator checks cover these conditions and use a loopback
listener for descriptor transfer. A stale or cancelled call must
discard any late host handle. This suite does not prove a live
provider or a physical handover.

Engine API 2 introduced a private, same-UID check. The controller binds the
current automatic cellular decision, policy, peer namespace, direct owner
and VLESS detour to a single request. A delayed worker must still meet
the original probe budget. Native code verifies the actual route and
consumes the result once. The check cannot start or stop a peer.

The emulator gate requires ten host cases and three controller cases on
every supported API. They use the actual Binder classes and a synthetic
native exchange. The inactive JNI test also calls the packaged method
and requires no network activity. Neither test qualifies a working VPN.

For a handoff the last cellular result must corroborate the chosen mode.
Ordinary routing can retain a prior observation during a disagreement.
Switching NetBird requires a new pair of matching observations in that case.
Before stopping, the detector freezes only the current proof for the original
deadline. A new path, a new dispatch, a changed login or a different material
instance invalidates the attempt. A matching configuration hash alone cannot
authorize the replacement. Rendering uses the original signed bytes and
collects observations locally. Callers discard them on any error.

Four JVM cases check the dispatch and supervisor exit evidence. Twelve more
emulator cases cover ownership, detection, route projections, retirement and
revocation. The tests drive the handoff directly with simulated observations.
The ordinary service passes the exact launch stamp from render through bind.

The initial enrollment path declines a restricted detour. The local
inventory review can later propose the exact extended capabilities for a
registered peer. An authenticated approval in the current account session
enables a policy read. Approval alone never selects a path. A separate
signed assignment, current detector evidence and a management check
are required. The service must confirm retirement before starting the
replacement. Verify the complete transition on physical networks.

## Explicit direct management target

A signed managed NetBird plan may pair the restricted detour with
`direct_return_ipv4`. This is a single public IPv4 address for a
direct management check against the signed HTTPS origin on port 443.
It does not change the management URL or authorize a DNS lookup.
The field is absent by default. Without it a restricted connection
cannot be switched to Direct by a positive observation.

Both launch projections remove the permission. Tests check a changed
origin, address substitution, aliases, a missing grant, local imports
and unrelated nodes. Only a reviewed capability proposal can request
this option after registration. Live return probing and Wi-Fi recovery
need separate tests.

## Restricted-mode management scheduling

The controller accepts an idle routing owner on the confirmed physical
network, including metered cellular. The epoch and scope come from the
engine. A configure command, a configuration hash or a previous owner
cannot stand in for a fresh report. A routine grant covers one observation.
Mandatory recovery, stale reports, a different account, a changed lease or
a new path invalidate pending work.

The controller freezes the corroborated decision before retiring the peer.
It requires a confirmed exit and an unlocked identity before handing the
same provisioned namespace to the new engine. The signed deadline and the
physical network are checked again at dispatch and READY. No automatic
direct fallback follows a failed probe.

The emulator gate checks 16 routing, scheduling and lifecycle outcomes per
API. The Go test also exercises 14 rejected peer states before any dial.
The VLESS switch uses a synthetic enrolled peer in these tests. A manual
mode selection does not prove automatic detection. A running direct peer
can observe a new physical network before the controller receives the
required evidence for a restricted replacement. The VLESS-only boundary
applies to that transport after selection.

## Saving a reviewed DNS draft from the mobile editor

Saving creates an independent destination draft. The original source and
publication state must stay unchanged. The device writes the exact request
to encrypted storage before sending it. A fresh, matching review can retry
those bytes. After a restart the administrator can request a read-only
lookup. A previous save cannot confirm a new operation on the same device.

For a version 2 operation with an unknown outcome, an explicit second
confirmation lets the server record that the original write had no effect,
if it is still absent. Check the device, editor revision, owner and request
again before dispatch. A stale confirmation, an ambiguous response or a
version 1 lookup must leave the pending operation intact. Never publish,
delete a draft or issue another write as a side effect of lookup.

The emulator matrix checks the coordinator, private result codec and
confirmation dialog. These cases use synthetic identities. A real
administrative session and a server advertising guarded creation are
required for live acceptance.

## First steady HTTPS requests after a network change

The final VLESS pool has one nonrenewable 45-second observation window.
Two separate eligible streams must close without a reply within eight
seconds. The last four seconds are reserved for checking the alternate
path with the signed URL. A reply vetoes a queued comparison. No client
request is replayed. Observer expiry cannot consume the explicit check.
The native job requires both the steady and steady-replied cases in its
ordinary and race runs.

A successful current internet check that retried TLS can report the first
failure as EOF, TIMEOUT or TRANSPORT. The field expires with that observation
and is omitted from passive exports. A successful retry cannot identify
which proxy handled an independent failed connection. Keep both results
when evaluating physical handover. Do not count the retry as user recovery.

## USB handover observation

The [physical handover observer](handover-measurement.md) verifies an existing
pilot tunnel and a fixed policy across Wi-Fi and LTE. The host unittest suite
checks the USB parser, recovery clock, negative evidence and planned denominator.
A second Wi-Fi connection that takes over during status confirmation can no
longer inherit the first connection's HTTPS latency. A change to the routing
table must preserve coverage of the actual remote address.

The Android handover gate requires thirteen named outcomes. Eight cover DNS
freshness. On the same VPN interface a physical path change or a new policy
causes the next mandatory batch to bypass the platform DNS lookup cache.
The resolver still uses the VPN and permits normal cache writes. Admission
failure, cancellation, a failed lookup or a stale callback cannot clear an
outstanding refresh. A later TLS failure still confirms that DNS completed.
Activation and local restoration must also make a fresh DNS lookup per
independent decision. Neither can consume an in-flight handover refresh.
Ordinary probes and validation-only updates keep their previous behavior.
The tests use synthetic links and an injected DNS callback. They verify flag
selection and state ownership without measuring radio or resolver latency.
Physical AC12 remains open until the required devices and runs are recorded.

## Local trial authorization and recovery

The hosted suite requires 7 policy methods, the independent Go-to-Kotlin
permit test, 13 lifecycle methods, 9 emulator journal tests and 6 emulator
session tests. All run alongside the existing 7 baseline observation tests.
The Go fixture uses ephemeral signing keys and the same locked corpus of 36
trial cases. Test keys and journals have a separate emulator-only namespace.
A simulator cannot establish production delivery, physical network behavior
or a power-loss guarantee. See [recovery scope](local-trial-recovery.md).

The peer diagnostics inventory requires 19 distinct emulator results per API.
Seven test the shared start gate and five exercise paging, start, cancellation
and fast completion in Compose. Six cover reports and native view access.
One combines peer and route starts under a single checkpoint budget. It
cancels delayed work across network changes and checks that the original
charges persist while recovery retains priority. Two more mandatory controller cases cancel queued telemetry and
runtime observations before network selection. All older requirements remain.

The emulator gate requires seven additional recovery cases on each API.
Two cover foreground expiry of registered browser attempts without a usable
offline permit. Five cover cellular deferral, preemption, late receipts,
repeated health deadlines and denied starts. The checker matches source
method names and rejects missing or foreign outcomes.

Native diagnostics require twelve results in both normal and race runs.
Five cover admission while the owner is busy, a new physical network or
owner before dispatch, and lease loss before or during the SDK roster read.
A queued request cannot transfer to the replacement owner.

On API 29, 35 and 37.0 three mixed-route cases check contention for one
probe slot. Adaptive recovery takes precedence over an optional check,
required static confirmation precedes reserve exploration, and a turn
that only advances an empty frontier page leaves the slot available.
These tests cover two producers in the VPN controller. Whole-device
socket, byte and CPU budgets require additional evidence under ARC-06.

The first UDP datagram has a deterministic regression test in
`native/udp-guard`. Two disposable Go overlays install the real handler
between the nil snapshot and packet copy, or after enqueue as a control.
The upstream version must strand exactly the first query in the former
ordering. The patched version must deliver each query exactly once in
both orderings. Both cache modes run normally and under the race detector.
The hook is absent from the module used for Android builds.

`TestRuntimeFirstDNSAfterNetworkUpdate` separately holds a platform
response across a network change, then repeats with the same interface
index. It checks the first new answer, stale cancellation and remote cache
invalidation without a warm-up. These tests do not establish how often
packets are lost on a real TUN. AC15 and AC21 still require device evidence.

The [administrative home entry](mobile-admin-browser.md) requires five
`AdminPanelEntryTest` Compose outcomes and one explicit cached-grant expiry case
in `LoginControllerTest`, in addition to all six earlier trusted-browser roots.
The API29/35/37 checker requires each exact method; Python verifies the additive
inventory against the actual test sources. Check the native and full web
destinations, dismissal, the compact layout at 200% font scale, independent
administrator login and a single explicit browser launch. Denied, stale,
paused and disposed actions must never retry or open another destination.
The emulator intercepts the intent before a real browser login.

The account lifecycle tests require an initial grant, revocation, actual
Activity recreation during an unfinished read and a fresh grant from the
replacement Activity. Unchanged replies avoid replacing the status object.
Missing or unreadable replies remove the old grant. A foreground visit also
bounds inventory confirmations, including a pause and resume in one frame.
The recreation case runs three complete cycles. Each must observe placement
on the Android main looper for both activities and wait for the cancelled IO
job to finish. Both buttons are read from one semantics snapshot before the
individual assertions. The account lifecycle, local route receiver and mobile
destination suites use the [Compose v2 rule](https://developer.android.com/reference/kotlin/androidx/compose/ui/test/junit4/v2/package-summary)
to queue test composition work while keeping real IO and Android lifecycle events.
No production dispatcher or timeout changes.

On interruption the host reports only known test identities, phase and bounded
failure categories. It may attach a validated checkpoint from the last failed
case, never from an unfinished case. Layout failures and off-main placement
use distinct fixed labels. A previous outcome identifies a test boundary.
It does not establish a root cause. Crashes, timeouts and skips fail the suite.

The [signed cellular grant](cellular-detection.md) requires exact parser,
identity and Android runtime outcomes. Hosted tests cover signed capability
negotiation, classic clients, bound TLS probes and conditional mode
classification. Restricted and ordinary cellular detection still require
physical acceptance.

The [passive ingress dependency projection](ingress-dependency-evidence.md#passive-local-dependency-diagnostics-bad-10-partial)
adds seven exact Android outcome roots to the existing API29/35/37 evidence gate:
two `IngressDependencyProjectionTest`, two `ManagedAdaptiveRoutesTest`, two
`RouteSearchStatusTest` and one `OperatorReadConsentTest`. They exercise finite
fields, original monotonic expiry, opt-in/current-owner fencing, generic failure
exclusion, passive UI and the unchanged archive boundary. They add no transport
probe or shared capability. Exact-head hosted execution remains required.
The local CLI decoder also has a positive/negative regression for both allowed
cooldown boundaries, unknown fields/reasons and strict JSON integer typing.

The [pending native owner](native-dispatch-owner.md) adds twelve exact JVM
outcomes to the hosted host-lifecycle gate, preserving its coverage thresholds.
Four Python gate tests protect that inventory and one actual-host handshake
retirement case on every emulator API (minimum536). Ordinary bind/start/retire now
carry a pending receipt. Automatic trial execution remains disabled.

The [current check-condition explanation](route-check-profiles-v2.md#read-only-explanation-in-routes)
adds two exact `RouteCheckProfileTest` roots and one `RouteCheckPlanTest` Compose
root. The existing source-bound gate rejects every missing or foreign-class
outcome, with all previous floors and roots retained. Only hosted builds execute
the Kotlin and Android tests; the change does not add probe or device scenarios.

The adaptive fair-round priority change adds the mandatory Android outcome
`ManagedAdaptiveRoutesFairnessTest.signedMandatoryIncumbentPrecedesAnotherGroupsOptionalTurnWithoutExtraStarts`
on API29/35/37. It uses the existing signed assignment fixture, two assigned groups,
synthetic native acknowledgements and the unchanged shared start ledger. It checks
mandatory-before-optional ordering, retained pending ownership, spacing, exact
charged-start accounting and the subsequent optional opportunity. Existing sparse,
cooldown, hourly-budget and in-group reserve assertions remain unchanged. The named
gate is additive to the existing535 floor and rejects a missing or foreign-class
outcome. Local Python/source checks do not execute Android or establish a TUN.

The [private assigned route bridge](assigned-route-private-bridge.md) adds eleven
mandatory named emulator outcomes for the signed current-assignment, foreground,
single-start and request-specific native owner seam. These source tests and the
ready-only adapter have not been executed locally; exact-head Actions is required.
No production command, UI consent or remote diagnostic result is admitted here.

The independent [installed-root transition gate](bootstrap-trust.md#hosted-installed-apk-transition-gate)
adds one exact hosted API35 outcome in the existing installer AVD, using actual
APK A/B and the existing enrolled upgrade helper. It does not change the
API29/35/37 general instrumentation floor. Five Python roots validate the public
profile pair, hosted-only admission, strict outcome rejection and actual
install/migration/identity-readback wiring, and cleanup/restoration after failed
preparation. Local Python/static checks are not
evidence that either APK compiled or the migration ran.

Each emulator installs both APKs from the same workflow's scanned build artifact.
Pinned transport test libraries can resolve through the Google-hosted Maven
Central mirror when the shared runner's Maven Central IP is rate limited.
Before installation it checks their package metadata, bytes and SHA-256 against
the manifest for the checked-out revision and workflow run. AndroidJUnitRunner
executes the complete suite. Its per-test start, finish, result and final count
are verified before the existing mandatory named and system scenarios run.

The scoped [large-text viewport contract](ANDROID_UI.md) adds seven exact named
`LargeTextViewportTest` outcomes on every API29/35/37 runner. The initial per-API
floor becomes 531; the existing additional 15 structured-journal outcomes still make
the final effective floor 546. All previous required cases and coverage stay intact.
These synthetic presentation checks use a constrained 320 dp viewport and local
font scale 1-to-2 without changing device settings or invoking product I/O. They
do not replace seven-Activity startup, physical geometry or full contrast acceptance.

The dual-stack VPN lifecycle case checks both default routes in Android's
active VPN and uses ordinary app sockets with numeric destinations. Its HTTP
proxy counts IPv4 and IPv6 requests separately from the engine's health checks.
An explicit IPv6 block must preserve IPv4. Removing the block must allow
the same IPv6 destination to return HTTP 204 through the proxy. The synthetic
fixture runs on all three Android API levels. Physical dual-stack Wi-Fi is
a separate release check.

[Offline support archive](offline-support-bundle.md) adds39exact Android roots
across archive/projection/owner/source/UI/passive-cache classes and one actual
fresh-emulator Provider/CLI case. The composed per-API floor is524, including the eight
NetBird report outcomes below. Existing roots and coverage stay required.
The actual protocol case runs before ordinary status/login initialization,
checks collect/export/cancel and retained identity/VPN file absence and native
owner absence, and scans its synthetic ZIP without publishing it. Ten new
Python roots cover CLI limits, ZIP/manifest validation and lost-ACK behavior.
The gate rejects any missing new outcome or source inventory drift. Compilation
and execution remain Actions-only; physical collection/export is separate.

[Bounded NetBird report views](netbird-report-views.md) require 41 named
Android outcomes plus the separate path checks. Three model cases and two
profile cases verify that the selection for future dials can differ from the
leaf serving open TCP connections. They exercise stale and contradictory
evidence, display changes and byte limits. Both native streams must include
39 source-bound module roots and five bridge roots plus both package
completions. The hosted VLESS peer also requires at least one tracked TCP
connection through its expected exit. The direct peer must report no VLESS
socket observation. Physical carrier checks remain separate.

Three native tests follow explicit 1,024 + 1,024 + 1 peer windows, verify
terminal job eligibility and reject malformed or contradictory echo counts.
Three Android cases compare the same job across pages, cover partial tails
and reject contradictory counts while retaining valid page evidence. A new
snapshot must not prolong the finished check in the UI.
The optional local peer service has seven named native tests in both Go
streams. They require a single dial on the captured SDK, a uniquely assigned
peer, no application writes and no success after cancellation or a network,
authorization or peer change. A synthetic peer supplies the socket here.
Both streams must include the three cases where a 1,025-peer job shrinks
during its initial scan or its continuation. The original job keeps the
ICMP results and cursor. Only a new bounded job can check a TCP service.
The direct bridge runs one manual diagnostic while its local sender uses
VLESS. Its only assigned peer must answer ICMP and independently accept
exactly one empty TCP connection on a dedicated SDK listener. Six
application transfers and direct recovery must also complete.
The local-identity cycle uses three URLTest members. The first accepts a
connection and refuses the handshake. Both other members can reach the
HTTP 204 probe. Probe traffic is counted separately from SDK connections.
The fixture observes the actual TCP winner after delivery, then closes
that entrance. The same SDK must reach the same peer through the survivor.
An empty TCP handshake checks readiness. It cannot count as a payload.
A new nonce and the receiver's advancing WireGuard counters prove the
fifth exchange. Both peers must attest it. Closing both working entrances
must block the next delivery despite a live physical bridge. Only an
explicit return to Direct can complete the sixth exchange.
The separate managed emergency fixture uses one VLESS exit and also
delivers payloads through two real listeners.
Both Android page sections must be able to request fresh views concurrently.
The test delays one receipt past the UI wait, changes the request and owner,
and independently rejects expired native callbacks. Each section must
replace callbacks from a retired network, including one already reading
the cache. A burst of 32 network changes leaves just one callback queued.
The paging and local operator tests press attached controls twice and
capture the exact submitted action. After the page, owner or permission
changes, invoking that action must leave the new controls and command
count unchanged. A retired semantics node is never used to dispatch it.
Instrumentation covers consent, direct and detoured rendering, fresh
status and expiry on screen.

Manual refresh shares the two download permits with the periodic workers.
The schedule and datagram fixtures exercise the same-UID command before a
deadline with VPN off and with a live selector. They reject a changed mode,
document, generation, missing slot or terminal denial. They compare the
sibling, attempt times, VPN addresses and schedule before and after the tap.
The cold schedule rejects a mode change on the withdrawn third source.
Switching the daily source to direct and back must replace only its own
job each time, keep both intervals and retire all four observed job IDs
after replacement. Neither switch may issue an immediate network read.
The HTTPS fixture verifies the encrypted reservation at the first write.
Reopening the journal without a completion must retain that interval.
Compose checks the explicit action separately from a passive status read.

The local refresh tests suspend an in-flight read, queue a duplicate and
admit a sibling. They cover cancellation at both queues, two active reads
at most, cross-slot collisions on an imported reader or provider, reversed
completion order and a reopened journal. Changing one mode invalidates its
own work. A replaced profile or VPN generation invalidates both results.
An executor refusal before the first write preserves the original schedule.
A late HTTP 410 must reach the next schedule review even while an earlier
pass awaits a Binder reply. No stale cancellation may target a replacement.

Local source cards distinguish the last successful address update from a
later attempt. The journal and narrow Compose tests require separate expiry
and quota evidence for each source. Only an attempt in the displayed
mode is shown. The effective deadline still applies across modes. The UI
skips invalid dates and suppresses superseded limits after withdrawal.
The local subscription tests reopen the encrypted journal across a direct
read and scheduled panel reads. On independent hourly and daily schedules
they check rollback of addresses, expiry and quota restrictions. An equal
timestamp cannot release a restriction. The tests also require successful
renewal one millisecond beyond the last applicable observation, including
when quota and expiry have independent ages. A repeated explicit deadline
can establish newer evidence even when its value is unchanged. Both the
panel and a direct provider can reconfirm the deadline. The direct cases
include an empty response, an HTML page and an incompatible set of exits.
An omitted or zero expiry inherited by a new response cannot establish
that evidence, including when the client has already removed expired data.

Expiry checks include a cold reopen after moving the simulated clock back.
The tests cross the deadline on launch, display, schedule recovery, polling
and response recording. They also cover an older encrypted journal with a
failed attempt at the deadline, a sibling write, the last millisecond before
expiry, blocked responses with inherited dates and a later explicit renewal.
A mode switch must keep an existing restriction visible while the panel
waits for the first new response. A revoked source cannot keep polling alive.
The suite checks that ordinary observations leave the encrypted file intact.
The transient failure test uses one clock for polling, reading and recording
each failure. A cold read rejects both a backward time step and an attempt
one millisecond before the deadline. The exact deadline permits a retry.

The packaged view test uses the actual public Runtime constructor without
starting it. Each emulator runs ten bounded instrumentation phases on the
same verified APK pair. The ordinary suite has 20 minutes (25 on API 37).
An API 37 run reached its limit after 1,133 of 1,170 ordinary methods.
Three completed classes accounted for 196 seconds of host observations.
The five-minute state_ui phase runs 33 methods from AccountNavigationTest,
NetBirdProfileStateTest, PackagedSharedIngressTest and AdminEditorRouteTest.
The other 51 administration UI methods in ten classes have their own
six-minute phase. The editor and trial dialog run together later.
This keeps the six editor navigation methods in state_ui.
An earlier API 37 run reached the ordinary limit after 1,152 of 1,184 cases.
The invitation UI and return classes took 157 and 89 seconds respectively.
One secure dialog replaces its invitation four times without resizing.
Both the QR and the copy fallback must follow the current link. After
each change the old copy and conceal callbacks must have no effect. The
test counts one dialog disposal. In the actual inventory dialog, the
keyboard Done action for both long identifiers clears focus without
submitting. Check both values and wait for the keyboard to close before
a single tap on the next button. The original host-destruction scenario
remains independent.
All 24 invitation tests in four classes now follow the administration UI
in a mandatory 7-minute phase. The
runner rejects missing or duplicate methods before combining the reports.
All 24 chat storage methods run next with a 4-minute budget. They include
real media encoding and an encrypted 25 MiB round trip. A slow ordinary
suite on API 29 reached its deadline after 1,056 completions. Timing the
storage work separately helps isolate its contribution.
The publication comparison requires five JVM tests and seven instrumented
methods covering adjacent revisions, identity and origin checks, bounded
results, and cancellation or replacement of the selected card. The UI
counts field and restriction changes separately, shows at most eight rows,
and distinguishes the network mode and the approval deadline. The report
contains no setting values and does not attest activation on a device.

The 17 local route classes have 6 minutes. The editor_ui phase allows
5 minutes for AdminEditorUiTest, AdminTrialUiTest, AdminTrialRouteTest and
AdminTrialConsentTest. Login and operation routing share 10 minutes.
A 90-second phase for the temporary engine precedes the 10-minute VPN
lifecycle suite. The host reports the count and elapsed time of each
completed phase. An interruption, failure, missing or repeated case
stops the run. Only the exact union of all ten source inventories can
produce the final JUnit report. There is no retry of an interrupted phase.
Paging tests temporarily advance frames, preserve the eight-second pending
window and restore clock mode on failure.

Before either APK is installed the camera harness requires two observations
of the same unlocked launcher window and its visible content. Each sample has a
fresh XML path. A recognized, temporary absence of a UI root resets the
two-sample check. A transport error, an unknown dump result or malformed XML
fails the run. The readiness
budget is 60 seconds with a 90-second host bound. Every observed system error
dialog stops the run. A malformed process name belonging to a different
numeric PID can produce only a fixed diagnostic note on a verified ANR.
A malformed record for the affected PID leaves the attribution unknown.

[Owned VPN Settings evidence](vpn-settings-evidence.md) adds six synthetic
helper cases to the existing documents job. It preserves the actual Always-on
and lockdown scenario, owner checks, timeouts and recovery authority; an unknown
ANR stays a failure. Finite correlation diagnostics and launch classification
add no transport. This is evidence collection, not an ANR recovery fix.

[Recovery fault evidence](process-recovery-evidence.md) adds eight synthetic
Python helper/driver cases in the existing documents job. The original process
fault commands,110s recovery deadline, all assertions and PASS predicates are
retained. It adds no normal-poll ADB reads or new workers, and only bounded
pre-cleanup observations on failure. This instrumentation is not a recovery
fix or proof that the original API29 failure was a transient runner problem.

[VLESS/XHTTP wire evidence](xhttp-wire-matrix.md) adds a source-bound native gate
to each existing ordinary/race JSON stream: two roots, eight positive transport
leaves and20 XHTTP authority-failure leaves, plus one independent hard-deadline
fixture case. All31 ordered outcomes (30 protocol +1 fixture) and one bridge
package completion are required. A separate [nested gRPC close check](xhttp-wire-matrix.md#nested-grpc-close)
uses the existing patched dependency race results. The documents job discovers
eight bridge validator cases and three for nested gRPC. Android, JVM, coverage
and privacy checks remain in place. CI must run the matrix on the commit under
review. Physical protocol acceptance requires separate evidence.

[Managed route search status](route-search-status.md) source adds ten exact
Android outcomes (six coordinator and four snapshot/presentation cases). The
per-API29/35/37 floor is437; identity remains249. These ten exact outcomes
passed Actions44019011044 on sourcebdbb7f4, within437 per API. Existing required
outcomes, coverage thresholds and privacy gates remain unchanged. These are
source-stage requirements do not establish version91 device or managed-chain
acceptance. The separate [v90 delivery](non-lte-acceptance-20261117.md) has its
own79-case physical receipt. Historical candidate counts below are retained.

[Operation outcome reconciliation](operation-reconciliation-android.md) source
adds49 exact identity JVM roots across seven test classes and29 exact Android
roots. The required floors are249 identity and427 unique passing actual outcomes on each API29/35/37
emulator. Seven operation request/receipt/queue/enum/codec classes retain the
same independent90% per-class requirement; source-name and class-presence
self-tests reject drift rather than dropping an existing outcome. No new
execution, coverage, native administrative SSO or publication acceptance is
claimed before exact-head Actions and the separate live checks.

The third candidate CI executed334 identity cases:333 passed and one existing
`BoundedHttpTest` case failed with `TRANSPORT` instead of expected `CANCELLED`.
The prior26 fixture failures were corrected with valid complete templates;
no validator, assertion or threshold was relaxed. The source correction gives
an already-cancelled Scope priority over a socket exception arriving before
`Future.cancel`. Three new real loopback socket race cases cover that ordering,
ordinary uncancelled transport failure and retained permits until actual worker
retirement. These three added outcomes and the49-root candidate require the
next CI; the failed attempt is not converted into acceptance.

The six Go-conformance JVM roots require the actual pinned Go producer in the
same Actions invocation. Its owned `RUNNER_TEMP` corpus contains eight exact
original envelopes and36 actual Go outcomes; it is neither a packaged resource
nor a public artifact. All three deadline, ten coordinator and five encrypted
owner-migration Android roots are CI-only for future physical selection. Only
the eleven new UI/wire/route roots use isolated presentation fakes eligible for
later phone execution. The installed v89 checkpoint's68 accepted physical
outcomes are prior evidence, not acceptance of this source or real admin SSO.

Historical source-stage counts below are retained for their original scopes.

[Native publication provenance](mobile-publication-provenance.md) source adds
six mandatory identity outcomes and seven mandatory Android outcomes for the
explicit exact-history metadata request, authenticated DPoP controller read,
closed projection, wrong recipient/time/shape rejection and foreground/session
cancellation. The new facts class retains the 90% class gate. These additive
named gates do not change historical floors or establish live/physical acceptance.

### Shared HTTPS failures on adaptive routes

For AC47 and AC60, two distinct paths can fail the same mandatory check
before a third path recovers. When the sole target and typed TLS or HTTP
failure agree, the earlier result cannot identify one faulty path.
Preserve the failed route state until a verified replacement is selected.
Do not write the first failure to that path's history on later selection.
A subsequent fresh measurement of the incumbent starts a new comparison.
The original recovery deadline stays fixed. Tests cover legacy checks,
single-leaf versioned reports, additional required routes, mixed errors,
multiple targets, stale reports and a subsequent independent failure.
These comparisons do not identify a common DNS resolver or demonstrate
that any particular proxy caused a failure on a physical network.

### NetBird page ownership

The page request includes the displayed VPN generation and network epoch
on the private Android call. Lifecycle tests check that a missing or stale
owner cannot dispatch a page and that the current network can. Both
pending requests retain their original eight-second deadlines while the
diagnostic panel is collapsed. Reopening must neither send new commands
nor re-enable an outstanding page. A current echo received while hidden
resolves the request on reopening. An old echo cannot do so. The debug
CLI retains its separate empty-extras contract. Compose tests retire a
cancel callback across a close and reopen of the same job. A cancellation
already submitted keeps its own acknowledgement and timeout. The test
waits for the fake IO reply before advancing the UI clock. On failure,
only predefined paging or cancellation stages, categories and sites can
appear in the host evidence.

### Device subscription HTML quarantine

A nonempty HTTP 200 labelled text/html cannot supply profiles or cache
validators, even when it contains syntactically valid profile bytes.
The device signs the status and explicit HTML marker in the v2 result.
Only a single bounded quota header can accompany it. Control Plane checks
the provider deadline before quarantining the rejected content. Upgrade the
enrollment service and worker before rolling this client out. Legacy upload
cannot represent the marker and must refuse the body. JVM tests check the
signed metadata, ambiguous headers, complete reads and ordinary provider
responses. Live provider delivery remains separate.

### Instrumentation failure diagnostics

For failed split DNS, retained TUN and handover checks, the test APK
distinguishes observed synthetic name and type, strict match and reply sent.
The per-call socket code records a successful send on a new local port (n),
a reused one (r) or no observed send (x). Overlay codes separate denial (d),
timeout (t) and missing evidence (x). No port number, query name, raw provider
output or packet is exported. A name match alone never authorizes an answer.
One datagram per question and the 1250 ms response budget are unchanged.
A client send without a resolver match cannot identify the point of loss.

Packaged instrumentation failure diagnostics record **host-observed receipt
offsets**, using the host monotonic clock after spawning the owned ADB client.
They are not on-device execution durations: ADB/host buffering can make several
events share an offset. Only start/finish records accepted by the unchanged
instrumentation parser can confirm timings, and only checked-in
`VpnLifecycleTest` methods are retained. This distinguishes an observed late
case start from a long observed active interval without inventing old timestamps.
The main invocation keeps its 1200/1500-second budget and 8 MiB raw bound.
All 30 `VpnLifecycleTest` methods run in a separate 600-second invocation.
All ten phases share a shell deadline of 3,600 seconds on API 29 and 35
or 3,900 seconds on API 37. The complete job allows 180 minutes on API 29
and 37, and 195 minutes on API 35 for the additional database journeys.
All three APIs remain mandatory. One API 37 job took 3,169.558 seconds
for eight phases before the addition of the engine host. Its outer limit
of 120 minutes stopped the run after 17 of 19 enrollment checks. These
limits include boot, real WorkManager intervals, traffic and evidence
collection. Individual VPN deadlines and recovery targets are unchanged.

The browser return test observes the request job across pause and resume.
It checks that the button is disabled while pending and becomes usable
again without a second scroll. The invitation test waits for focus to
return to the dialog after editing the pairing code. A single emulated
tap must send exactly one approval before the error notice is checked.

In a 791-case API 37 run, the lifecycle class began at 1249 seconds. The
runner reached 1500 seconds after 18 completions and only six observed
seconds in the active method. These offsets measure receipt times.
The main uses `notClass` and the lifecycle phase uses the exact `class` filter.
Only eight complete, passing, disjoint results matching every current source
identity can produce the aggregate XML. Missing, duplicate, foreign, interrupted
or nonpassing outcomes cannot satisfy it. The runner removes stale XML before
dispatch. Existing final evidence gates and external scenarios remain required.
Each invocation has its own receipt-clock origin. A fully parsed, source-matched
failing phase is retained separately as `instrumentation-phase-failure.xml`.
An interrupted prefix never becomes a passing XML outcome.
The
collector has no reader threads; cancellation/timeout kills and reaps only its
owned child, closes its pipe/selector and never admits post-deadline bytes.
Real synthetic pipe tests cover EOF, long valid output, a partial final event,
timeout, cancellation, nonzero exit, cleanup and the exact8MiB boundary. Python
3.12+ supports nonblocking Windows pipes for those lightweight fixtures;
[the standard library documents this platform support](https://docs.python.org/3.13/library/os.html#os.set_blocking).

Only a failed run writes the closed, bounded
`public-evidence/emulator/instrumentation-timing.json` and a fixed numeric log
summary. It includes no raw status/exception text, XML, logcat, device ID, PID or
network address. The existing collector, privacy scans and artifact upload are
unchanged. If no valid XML exists, the collector still refuses the artifact;
the closed Actions-log summary remains available. Timing evidence never admits
a partial test suite, changes its outcome or increases a timeout. Missing,
mismatched or invalid timing samples become explicitly unavailable while a
previously valid complete outcome stream retains its existing admission rules.

[Native comparison and local rebase](native-layered-editor.md) v89 source adds
14 required identity JVM outcomes and21 Android outcomes. The pending floors
are200 identity and398 unique passing actual outcomes on each API29/35/37
emulator. All11 new stable handwritten comparison/projection classes join the
unchanged90% per-class line-coverage requirement in both verifiers. These are
mandatory source gates, not executed v89 acceptance; Actions, physical UX and
live administration remain pending. The historical v88 paragraphs below retain
their original narrower scope and counts.

[First device assignment](native-layered-editor.md) adds four required
coordinator outcomes and one route outcome to the editor gates. Device
restore adds two coordinator outcomes and one route outcome. The 70 editor
and 21 comparison outcomes are mandatory on each API. They include encrypted
copy recovery, a stale list, editor isolation, exact retries, owner and draft
changes, a mismatched preview recipient, and publication after explicit review.
Restore tests cover cancellation, stale confirmations, account and head
changes, unavailable history, encrypted cold recovery, pending work and the
separate preview and publication calls. The initial and restore projectors
join the 90% class coverage checks. These
fixtures use synthetic identities and require separate live acceptance.

[Native layered administration](mobile-layered-editor-contract.md) v88 source
adds 43 required identity outcomes and 44 Android outcomes. The identity floor
is 186; every API29/35/37 emulator must report at least 377 unique passing actual
outcomes. The additions are 23 codec, four layer-reader, seven authenticated
layer-protocol, four ownership and four fresh-authentication JVM cases; Android
adds 12 encrypted-store, five private-wire, ten presentation, ten coordinator,
four route and three existing-controller/browser cases. The 19 handwritten layer
classes, including their owned DTOs and scoped JSON reader/document, require 90%
line coverage through both Gradle and the independent class-presence verifier.
Named-root and class-list regressions must match the real source methods.

These v88 outcomes are source-pending, not executed acceptance. They cover the
five distinct revision domains, exact Go-produced parent bytes, local encrypted
pending envelopes, explicit reconciliation after lost acknowledgements, fresh
administrative authentication and explicit preview/review/publication. They do
not establish live mutation/MFA/ACL, physical editor UX or a complete product.
That historical slice did not cover changed-head rebase or first assignment.
Current coverage is described above. All existing thresholds and required
APIs continue to apply.

[Administrative service refresh](admin-service-discovery.md) v87 source adds
eight required identity JVM outcomes and six Android outcomes: two signed Store
cases, one ordinary-context adapter case and three controller fallback cases.
The API29/35/37 matrices now require 333 unique passing actual outcomes; the
identity floor is 143. The three transport classes require 90% line coverage in
both Gradle and the independent class-presence/coverage verifier. Named outcome
and class-list regression tests retain the exact required source methods.
This candidate is source-pending: these new executable outcomes have not been
verified for v87, and no live descriptor publication/login is implied.

All v86 native-administration roots remain mandatory: 13 identity JVM cases,
34 Android cases and ten API/JSON security classes. They cover isolated
Keystore/journal/controller ownership, refresh/cancellation and recreation,
signed ordinary-device fencing, private UI/browser and separate-account entry.
The configuration-only JSON reader retains wide-card, exact 4096-origin and
negative boundary cases; OAuth/signature/default JSON limits remain unchanged.
No existing name, failure/skip check or coverage threshold is relaxed. All
product builds and executable suites run in GitHub Actions. Synthetic tests are
not live Keycloak/MFA/ACL, cellular, Doze, battery, endurance or physical
managed-chain evidence.


[Trusted mobile administrative navigation](mobile-admin-browser.md) adds four
intent/URL cases and one prequeue-cancellation case; the prior current-generation
discovery case remains mandatory. Its earlier 284-outcome baseline is retained
within the current API29/35/37 floor above, with no failures, errors or skips.
Actual Custom Tab rendering,
normal Keycloak login and the live device card remain physical acceptance gates.

[Recovery admission and passive symptoms](managed-adaptive-runtime.md#recovery-capacity-and-passive-symptoms)
add eight ordinary/race native roots (53 total), six budget JVM roots and seven
Android roots, increasing the actual API29/35/37 floor to279 unique zero-skipped
outcomes. Actual native tests include two-hop sockets and completed errors while
owner/hub locks are held. Controller simulations separately test routine cutoff,
reserved recovery, stale A->B->A tokens, malformed hints, matched receipts and
unchanged pending ownership. They do not replace real managed-chain acceptance.

[Lease/search continuity](managed-adaptive-runtime.md#lease-renewal-and-bounded-search-continuity)
requires six named cursor JVM outcomes, five signed lease-semantics outcomes and
13 Android continuity/fairness outcomes. Each API29/35/37 matrix requires272
unique actual outcomes with no failures, errors or skips. The500-candidate
simulation performs real signed assignment renewals every300s under unchanged
8/minute and128/hour limits. Its native reports remain synthetic; actual signed
managed-chain, Wi-Fi recovery and policy rollback are separate physical gates.

The [exit-country primitive](exit-country-probe.md) adds strict native TLS/JSON
cases, an independent signed capability verifier case and a mandatory Android
configuration/status case. The floor is259 actual outcomes on each API29/35/37,
with no failures or skips; the policy JVM floor is17. Native private hub and
work-budget ownership regressions must pass both ordinary and race executions.
These counts establish component behavior, not physical adaptive route acceptance.

[Real chat background transitions](chat-background-fixture.md) retain all five
observed stop/resume cycles in the same Activity and five recreations, plus the
original root/title/status and VPN intent assertions. An owned foreground cover
drives the OS lifecycle; no transition, method or platform case is skipped.

[Actual ART heap preparation](emulator-art-startup.md) requires241 actual
zero-skipped Android outcomes on API29/35/37. The API29 framework preparation
is restricted to the fresh, owned disposable CI AVD before APK installation.
The running ART heap is checked separately from heap properties; every existing
media/storage/process/OS assertion remains mandatory.

[Emulator observation boundaries](emulator-observation-boundaries.md) require240
actual Android outcomes perAPI29/35/37. The real idle-peer and read-only owner
readiness cases are mandatory; frozen-host recovery and all original assertions
remain required. The readiness probe is debug/emulator-only and cannot reset a
budget or bypass a pending Stop. Test frames use pinned Compose junit4.v2.

[Chat availability recovery](chat-recovery.md) requires eight additional named
identity JVM outcomes and a separate90% scheduler coverage check. Healthy/offline,
manual/throttled, cancelled/stale/concurrent and changed-account schedules remain
bounded. All original238 Android outcomes remain part of the240-case matrix.


### Optional runtime selector

The same pinned Go source as the operation corpus generates a synthetic
policy with one omitted outbound. Kotlin must compute public indices 2 and
0 even though the raw positions are 3 and 1 and the configured default is
different. The JVM test writes its real v2 request into the private runner
directory. The Go fixture must reject a different, otherwise valid member
and accept the unchanged Kotlin request. An absent, skipped or cached
fixture cannot satisfy this exchange. All artifacts stay inside the
temporary directory and are removed with it.

The handset tests cover consent replacement with the dialog open,
revocation without losing the technical telemetry grant, trusted time
bounds and the one-way cursor reservation on controller death. The
administrator IPC tests send restore commands to a real provider with an
ineligible generation. They verify the distinction between an invalid
request and an unavailable session. The authorized publication round trip
has a separate encrypted coordinator fixture.

[Runtime observations](device-runtime-observations.md) require nine named
identity wire/queue cases and seven additional Android cases on each API29/35/37
(minimum235 outcomes, zero skipped). The bounded queue, immutable retry,
consent/Stop fences, current engine evidence and physical network attribution
and durable radio/error budgets across restart and consent changes are mandatory.
The runtime core retains a separately verified90% coverage gate.
Synthetic checks do not establish physical report/readback or cellular behavior.

[Managed activation reporting](activation-reporting.md) adds two mandatory
identity JVM cases (minimum109) and one Android case per API (minimum187).
Its renewal-observation gate additionally requires four named identity cases,
four Android cases per API and three Python checker cases. Receipt capture,
owner/Stop/time fences and quiet durable updates are mandatory; existing floors
and coverage remain unchanged. Source validation is not physical acceptance.

[Activation diagnostics](policy-check-diagnostics.md) adds two mandatory health
JVM cases (minimum23) and three mandatory Android cases per API (minimum186).
These tests and builds run only in Actions. Exact-source CI and physical
acceptance remain pending until their recorded results are verified.

Capability negotiation adds ten required JVM cases (identity minimum107), a
separately checked90% negotiation-core line gate and four required controller
cases on each API29/35/37 (emulator minimum183). See
[scope and lifecycle](capability-negotiation.md). Pending/transport outcomes must
retain the current assignment; old unknown enrollment bodies stay immutable.

The [NetBird diagnostic lifecycle](netbird-diagnostic-lifecycle.md) adds five
native/race cases for an SDK-independent local cache, bounded roster preparation,
no replacement of blocked workers, cancellation and late-result fencing. All
builds and application tests run in Actions. Source-level regression coverage
does not close the failed physical peer-health observation.

Four additional TestDiagnosticEpoch cases are mandatory in normal and race
runs of io.syn443/engine-netbird. They cover a running second page and a new
job after cancellation, a blocked SDK recorder, overlapping interface updates
and the 30-second control stability boundary across adjacent samples. These
use synthetic peers and do not establish physical handover latency.

All automatable implemented behavior must run on pull requests and main in GitHub Actions.
- Documents: source hashes, 292 unique requirements, 98 unique sequential scenarios, traceability/evidence integrity.
- Contracts: strict schema validation, shared fixtures, unsupported fields/versions and bounded numeric inputs.
- Go: unit, property/permutation, fuzz seed/smoke, race detector, vet, coverage and HTTP boundary tests.
- Android: same fixtures on JVM, lifecycle/state tests, lint, APK build and connected instrumentation on emulator API 29, 35 and 37.
- Host lifecycle: eleven JVM methods, including concurrent requests and 10,000 deterministic randomized events; actual JUnit evidence is mandatory. Real process death/FD ownership still needs Android integration fault injection.
- Debug process harness: three actual Binder/process cases plus three UI cases are mandatory on every emulator API. Tests cover a remote worker, death, blocked-worker termination/rebind, a foreign session, dark rendering/contrast, safe insets and controls. They do not cover production native/TUN ownership.
- Cross-platform: identical fixture bytes and SHA lock; server/client expected route and explanation agree.
- Later: Postgres migrations/transaction races, job retries, provider fixtures, browser UI/API E2E, fault/load/security checks as components arrive.

Physical-only release gates: real restricted LTE, RF handover, vendor power management, measured idle energy, external-provider availability and long endurance.

Disposable AVDs use an explicit256MiB Java heap; API29 also selects the Pixel2
hardware profile and2048MiB RAM. The generic old16MiB heap caused system_server
to die in ConfigUpdateInstallReceiver during an automatic system update, before
the instrumentation suite could complete. A hardware/serial-gated preflight now
checks the configured maximum and growth properties before installing the app. This does
not change application limits, omit media/OS cases or substitute for physical
memory/battery acceptance. An interrupted run remains failed.
CI must list these as pending rather than skip them and report success.
Resource observations add ten JVM cases with a 90% line-coverage gate and two Android cases for the real proc source/cache/intent invariants and manual UI. See [measurement semantics and limits](resource-observation.md).
Coverage applies to implemented code; line coverage alone is not behavioral coverage.
All fixtures use synthetic endpoints, identifiers and secrets. No real provider credentials are needed in CI.
Every later feature PR updates requirements-register with scope and concrete evidence.

M1 recovery gates (REC-01-06 / AC82-AC90) remain partial; see [implemented paths and limits](m1-vpn.md). CI builds the native AAR from pinned source, checks ELF alignment/privacy, runs eight deterministic recovery tests and fifteen policy methods (including a Go-issued ES256 fixture). It requires 59 emulator outcomes across UI, TUN, two-hop proxies, optional startup, process faults and managed activation. Twelve external policy scenarios cover scoped delivery, changed-engine commit, validation/import locks, native failure/rollback, required regression, degraded baseline, Stop, interrupted apply, lease expiry, offline delivery signed management release and budget waits longer than activation timeout. Policy probes in this emulator harness use a visibly synthetic HTTP response; they do not prove production TLS or physical Internet reachability. NetBird adapter and SDK tests separately cover leases, cancellation, private-route failure, blocked snapshots, actual loopback VLESS, relay ordering and exclusive transport. Physical-only evidence must separately report RF handover, actual OS restart/Force stop/revoke/Always-on/lockdown, Doze, energy and endurance. Never equate a live process or short charging run with these gates.


Bounded health checks: `:core:health:check` and `check_test_evidence.py health` are mandatory in Actions. Loopback/JVM regressions (18 methods, 90% line-coverage gate) cover cancellation, slow responses, complete versus incomplete observations, strict response parsing and a saturated non-interruptible resolver pool. The existing three-API managed-policy instrumentation covers the real application caller. Production HTTPS and internal-service probes require separate physical Wi-Fi evidence; JVM/USB checks do not close LTE, natural Doze or battery gates.

M2 identity/enrollment pilot: see [scope and evidence](enrollment-pilot.md). Actions must run strict OIDC/DPoP crypto and schema tests, real temporary PostgreSQL role/transaction races, Keycloak code/key/refresh conformance, and the Android identity JVM suite with its 90% protocol-class line gate. These do not establish Android browser enrollment or physical policy activation. Raw operator identity/device evidence is never an upload payload.

APK runtime asset admission: only the decision example and exact checked-in license contents are allowed; test-only contracts/signature fixtures stay in JVM resources. Check the built ZIP member set and bytes, including extra/missing/altered/duplicate assets and empty instrumentation assets. The recursive payload secret scanner remains mandatory with unchanged exceptions.
Identity protocol/recovery: minimum 72 actual JVM methods, zero skipped; 90% class gates include AuthProtocol, IdentityOperation, IdentityScope, TrustedTime, LoginRecovery, LoginIntent, RegistrationTombstone and LoginPayload. Test scope/boot/time/service/key fences, exact persisted retry bodies, account-scoped cleanup capacity, protected-payload binding, acknowledged retirement, one nonce retry, session rotation without absolute lifetime extension and real signed-policy rejection. External-browser interaction, managed-policy handoff and physical enrollment remain separate gates.

Identity storage adds eight Android cases to the preceding44-case emulator gate (52 total on each API). Seven exercise actual protected AtomicFiles/Keystore with synthetic namespaces, and one proves cancellation/creation/deletion ordering under the Keystore lock. Require those exact method names, not only aggregate counts. Interruption between intent/ciphertext, cancellation before a late crypto commit, cross-generation/namespace/authority substitution, corruption, backup recovery and UI-thread rejection must fail closed. Existing app data and other Keystore aliases must remain untouched. These tests do not establish external-browser login or managed-policy activation.

Identity coverage evidence independently requires every critical class (including nested Scope/Companion classes) in the XML report and checks its actual LINE counters at90%. Missing/unmatched class patterns cannot silently pass. Boundary tests cover Java/VM name conversion, absent counters/classes and subthreshold/invalid/duplicate counts.

The registration-only controller adds seven required emulator methods, for59 outcomes on each API. Three use the actual provider/callback Activity; four use a debug emulator-only isolated controller with the real protected journal and Keystore plus synthetic RS256/ES256-checked issuer/API replies. They cover start/cancel/restart, callback rejection/single use, successful registration, exact retry after server commit/response loss, cancellation of a committed enrollment, owner cleanup, online revoke and cancellation with unreadable metadata. No external service is contacted or enrolled in CI. The UI explicitly keeps assigned-policy activation unavailable until its separate signed handoff is implemented; no automatic VPN Connect or unsigned fallback follows login.

Assigned-policy cache adds six required Android cases (65 per emulator API) and seven JVM methods. See [assigned-policy-handoff.md](assigned-policy-handoff.md). Require encrypted assignment erasure, scope/AAD checks, receipt gating, signed-key rejection and exact session-rotation retry. Native managed activation and refresh during VPN remain unaccepted.

The login controller reserves a pending-command ticket before executor admission. A deterministic Android case pauses that boundary, verifies busy/duplicate-start rejection, cancels before enqueue and proves that the next generation still starts. A second case covers queue rejection, discarded pending commands and a fresh login after cancellation. Emulator minimum: 67.
Identity physical transport adds two JVM cases (minimum 66) and five Android cases (minimum 72 on each API). The real TUN case distinguishes process traffic from a separately bound control socket; it does not exercise LTE or a public identity service. See [physical identity transport](physical-identity-transport.md).

Six runtime-lease/activation/record-compatibility cases raise the identity minimum to 72. They enforce exact conservative expiry, current login/receipt/activation scope, non-resurrection on renewal, late-result rollback and interrupted candidate rejection. AssignmentPermit is independently required to exceed 90% line coverage. Android native handoff is not accepted by these pure-core tests.

Two Android runtime-view cases require worker-only preparation, memory-only native reads, logout invalidation and refusal of an undeclared managed overlay. Cache/restart tests also verify the prepared view status. Emulator minimum for this stage: 74; full native handoff remains pending.

Four controller transaction cases require durable begin/commit, last-known-good rollback, stale activation rejection, interrupted candidate poisoning before recovery, and cancellation before executor admission. The encrypted journal remains the single activation authority. Emulator minimum: 78. These isolated controller tests do not authorize the real TUN after enrollment; native lifecycle integration remains a separate gate.

The [enrolled native VPN](enrolled-vpn.md) adds three controller cases for authenticated denial versus offline failure, retirement while the native owner lock is held, and safe rejection after a runtime view disappears or the journal becomes unreadable. Five external emulator cases run the real TLS/PKCE/DPoP controller flow and Go/TUN, including controller death, rollback, denial and frozen-host logout. The minimum is now 86 outcomes per API. A three-case OpenSSL fixture test verifies TLS trust, proof signature/method/replay, PKCE, key-bound policy and revoke. Fixture keys exist only in a temporary directory and are never uploaded. The test APK driver is not an external-browser UI acceptance result.

[Foreground provisioning retries](provisioning-retry.md) add five identity JVM methods (minimum77;22 required coverage classes) and two Android outcomes (minimum88 per API): a generation/cancellation admission race and first-policy202 followed by automatic receipt through the visible UI. No poll runs on a background timer or enables VPN.

[Health attribution](health-attribution.md) raises the required health JVM minimum to21. It tests frozen timeout stages, queued timeout and queued cancellation without mislabeling local capacity as a network failure. Cold-start physical attribution remains separate.

Support chat adds encrypted SQL, account fencing, 25 MiB files in 256 KiB chunks, real photo/video compression and cancellation checks. The minimum is 110 outcomes on every emulator API. API37 excludes only the crashing virtual `c2.goldfish.h264.decoder`; a mandatory selection test preserves the remaining codec order, and the same successful 1080p-to-720p H264/AAC compression assertions still run. Physical codec behavior requires separate device evidence. The composer cancellation
case starts a real export, suspends the return from startup and requires a handler
callback on the same worker before the UI cancels. Blocking that thread would
also block Media3's callbacks. The composer stays busy until the startup barrier
is released. The test then checks that no draft or send escaped cancellation,
the input is unchanged and temporary files are gone. A separate test cancels
a real export on its first progress notification. Test-fixture cleanup removes AtomicFile sidecars and preserves the original failure if cleanup also fails. A lost refresh response must resume its exact persisted operation through chat without a manual login or controller restart; a stale generation cannot admit that request. An obsolete boot or expired three-minute retry window still requires reauthentication before any chat request.

A publisher requiring a fresh authentication receipt must end provisioning with NEEDS_REAUTH. The TLS-authenticated API error409/reauthentication_required is distinct from an idempotency conflict; malformed JSON remains invalid. Identity minimum:80 actual JVM methods. Reauthentication must keep the same Keystore key, owner and server device, fence previous browser/activation results, survive interrupted protected-state replacement and reject account or device substitution. Fresh signed policy must retain the prior epoch and rollback floor even after an expired time anchor.


### Cancellable Android DNS (v23)

Health and activation checks use the current VPN DNS path through Android DnsResolver. Each query has a 2500ms deadline inside the 3000ms total check deadline; timeout, job cancellation and synchronous completion cancel the platform query. Numeric IPv4/IPv6 addresses bypass DNS. Four Android cases cover literals, positive/negative/empty callbacks, timeout and late callback, and three successive cancellations followed by a successful check in the same bounded worker pool. These cases run on API29/35/37 and a USB phone; the mandatory emulator minimum is 110. Incomplete checks retain distinct fixed outcome codes (cancelled, unavailable, deadline) and cannot become a successful baseline. No endpoint or exception text is recorded.


### System VPN revocation (v24)

The callback durably cancels intent and its OS marker, then posts retirement to main. The service remains alive for the bounded drain and records engineActive=false after confirmed owner exit; it does not call the default stopSelf implementation prematurely. A debug, emulator-only callback on a worker thread proves real native/TUN retirement, truthful durable Off across controller death and explicit reconnection. A second case freezes the old owner, revokes it, then submits a newer Connect while retirement is pending: the newer intent survives, and replacement waits for the old owner to exit. Both external cases are mandatory; each emulator minimum is110. They do not represent actual system permission removal: Android Settings Always-on/lockdown removal is also tested on a USB phone.


### Fatal engine failures and exit diagnostics (v25)

See [fatal recovery](fatal-recovery.md). Seven additional Android cases cover bounded/redacted exit metadata and visible on-demand UI. Four external cases require actual uncaught Java/Go faults, owner-death evidence, synthetic real-TUN recovery and persistent crash budgets/Stop precedence. All122 outcomes are mandatory on API29/35/37, retaining all prior110. Phone acceptance remains separate.

The test APK includes an independent UID/TUN fixture restricted to documentation-network addresses.
The competing VPN test transfers Android VPN authorization and waits for
the original engine to drain. The revocation cause must survive controller
death and the return of OS permission without an automatic connection.
The driver checks the visible home-screen explanation, taps Connect once,
requires a new owner and a fresh proxy response, then taps Disconnect once.
The final intent must carry a user stop and the engine must exit.
A separate API case tests recovery through an explicit command.
Preauthorization is confined to disposable Actions emulators. Physical
phones use the ordinary system VPN dialog. The test service is absent
from the client APK.

### Per-route evidence and OS lifecycle (v26)

See [route/lifecycle contract](route-lifecycle.md). Six recovery JVM methods, eight
Android metadata/UI cases and eight external actual-route/OS cases are mandatory.
Every API29/35/37 emulator requires138 passing outcomes, retaining the previous122.
Real package replacement, secure boot/unlock and ordinary Settings Always-on/
lockdown are exercised on disposable emulators. Physical credentials are never
changed to simulate locked boot. Xperia USB/Wi-Fi evidence remains separate.

Managed ongoing HTTPS health now follows every required HTTPS target from the
still-authorized signed policy for the actual running engine, including the
applying candidate. A missing/expired/wrong-engine managed view has no public
URL fallback. Pure checks cover multiple/optional/banner targets and bounds;
the actual controller test covers candidate, active and withdrawn views.
Unmanaged production and visibly synthetic emulator defaults stay explicit.
Native loopback tests additionally exercise the registered HTTP CONNECT and SOCKS5
clients, authenticated CONNECT, HTTP-over-SOCKS detour payloads, refused proxies
and bad authentication with a target counter proving no direct fallback. These
are not the complete VLESS/XHTTP/SSH/UDP interoperability matrix.

Diagnostic bind ownership: run41405230512 passed native/JVM and API29/37 but
API35 failed the existing wedgedWorkerCanBeTerminatedAndRebound at its10-second
replacement-bind wait. All120 connected cases ran;119 passed, including the new
namespace/vault/controller cleanup cases. Missing callback is the proven failure;
its exact framework cause was not recorded. The new harness waits for both Binder
death and the framework disconnect within the existing5-second total death bound,
uses a session-specific bind action and reports null/dead binding callbacks.
A real rejected-interface unbind regression requires an owned response afterward;
a stale/foreign unbind cannot kill the current debug session. Existing10-second
bind and5-second response limits, actual worker hang/death/rebound and foreign
message rejection remain. No rerun/skip or production-supervisor shortcut is used.
The new case is mandatory by exact method name; minimum160 Android outcomes.

Grant renewal requires two identity JVM cases and one actual Keystore Android
case (minimum94 identity,166 outcomes per API). They check durable old-operation
retention, exact same-identity replacement, new addressed reference, denial before
erasure/server acknowledgment, revoked local admission, stale operations, expiry,
main-thread rejection and byte-preserved SDK files. Confirmed registration never
uses grant renewal to silently enroll again. Compiled acceptance is pending.

Five additional Android cases require the real vault-to-provisioner flow and
RAM-only config localization: stable operation before fetch, independent signature,
no repeated fetch after restart, erasure before consumption, lost ACK retry,
keyless offline preparation, stale/cancelled proof rejection, local namespace/path
bounds, unchanged signed config/hash, coerced metadata and closed/expired material.
They use synthetic keys and do not claim actual native registration proof or the
controller/host process handoff. Those integration tests remain required.

Managed controller/host handoff adds five required Android cases (minimum171)
and one legacy capability migration JVM case (minimum95). Tests use actual bound
signatures, LoginJournal/OverlayVault and Keystore to prove namespace claim before
fetch, encrypted restart without refetch, private proof session fencing, erasure
before consumption, lost ACK/keyless offline recovery, late fetch logout and
signed wrong-address rejection with exact-operation retry. Native proof input is
injected only in these isolated controller cases; actual Cloud registration and
one-time process retirement after candidate commit require separate acceptance.

The active and candidate configuration can share an SDK namespace while naming
different pending grants. A current native owner finishes registration first;
without an owner the candidate is prepared first. Other pending references cannot
alternately discard one another. After durable registration both configurations
prepare the same keyless identity. An explicit controller case checks no second
fetch/consumption while the active proof is pending, and immediate candidate
preparation after that proof. Launch credential expiry and active policy expiry
are checked separately.

The first full managed controller source7a87a2b compiled and passed identity95,
but all three emulator APIs rejected its new signed policy before grant dispatch:
the low-level Kotlin Policy.capabilities still lacked overlay.credentials.v1.
The fix adds only that independently protected module discriminator and a required
real ES256 signature/key/device/expiry/unknown-feature/duplicate-capability JVM
case (policy minimum16). It does not relax signature, namespace, runtime material
or activation guards. Exact corrected Actions acceptance remains pending.

### Patched network runtime (v73)

The native engine is rebuilt with Go 1.26.11 and the synthetic Go-to-Kotlin
fixture uses Go 1.27.4 for [GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859).
Source and patch pins are unchanged; the engine lock invalidates the old AAR
cache. The full native/JVM/API29/35/37 gates and exact build manifest remain
mandatory before installing this candidate.

The candidate also pins the compatible kotlinx.serialization 1.13.0 in all four
consuming modules after mandatory dependency lint rejected 1.12.0. The strict
wire/canonical-hash and encrypted journal recovery suites remain mandatory.
The additive control device-discovery schema and exact public content digest
are synchronized with the control plane. Privacy/secret detection remains on.

The [journal memory correction](journal-memory-bounds.md) retains the byte cap
and v1 ciphertext format, with three additional required instrumentation cases.
The original oversized-input case must return its typed storage failure on API29,
and large/canonical/escaped inputs must pass without skipped checks. The external
direct-boot fixture also requires bounded fresh hierarchy acquisition; it never
retries PIN entry or relaxes locked-storage/VPN recovery checks.

## Bounded check-profile v2 component

The [closed profile contract](route-check-profiles-v2.md) retains legacy all-of
checks and adds source support for four-leaf all/any/quorum and sequential stages.
The common locked fixture has9 valid,37 invalid,6 malformed/raw and51 truth cases
plus a legacy hash golden. Each consuming codec and the actual native evaluator
must execute its applicable cases in Actions, with exact required outcome gates.
The control-plane core and PostgreSQL streams exercise addressed capabilities,
real publication and independent raw issued-program validation. Native ordinary
and race streams also require real two-hop checks, per-leaf failure attribution,
whole-plan substitution rejection, budget/cancellation and current-owner fences.

For a new install, check that enrollment advertises `route.check-plan.v2`.
For an upgrade, check that the capability proposal references the device's
current approved revision and that a repeated request has the same identity.
Before a handset trial, confirm capability approval, publish its signed profile
and exercise the configured checks on that handset.
[Android negotiation tests](https://github.com/nd4y/syn443-android/blob/bc8a6d4cf62d0b640c6444c18a86bffe5a3f6649/core/identity/src/test/kotlin/io/syn443/identity/CapabilityNegotiationTest.kt)

Exact Android source 5d5fc52577b4a9ac87bcec650b352515ff68d276 passed all eight
jobs in [Actions 44062289165](https://github.com/nd4y/syn443-android/actions/runs/44062289165).
Raw acceptance confirms 509 JVM outcomes (337 identity and 42 policy), 446 unique
outcomes per Android API 29/35/37 and 504 bridge tests in each ordinary/race
stream, including all 128 new profile outcomes and retained 53/31 gates. All
104 identity and four policy classes meet 90%. This is a source checkpoint;
its resulting-main and phone gates remain independent evidence.

## Durable adaptive admission candidate

The [counter-store design](durable-adaptive-budget.md) retains the existing hard
limits and adds seven exact JVM checkpoint roots and ten exact Android store
roots. They cover real isolated AtomicFile/sync/readback failures, ownership,
process/boot restoration, delayed delivery and an actual still-busy worker.
Eight asynchronous coordinator cases separately exercise stale context,
authority, lease and native ownership before any command or half-open retry is
created, plus strict host handoff and rejection framing. The per-API floor is
464 unique outcomes; the seven new checkpoint JVM roots raise the decision
floor from 8 to 15. The expected aggregate JVM count is 516. Exact required
names and complete source inventories are enforced, not inferred from a total.
Four budget/checkpoint classes join the independent 90% decision coverage gate;
existing identity, policy, RouteGraph, ordinary/race and lifecycle gates remain.
These are required source tests until exact-head Actions executes them. They
do not establish a common application-wide energy governor or battery results.

## Native adaptive owner transition candidate

The [recovery design](native-owner-recovery.md) adds three required JVM health
memory roots and six required Android coordinator/projection roots. The expected
aggregate is519 JVM and470 unique outcomes per API29/35/37; the source-bound
decision minimum becomes18. Existing516/464 outcomes and all prior required
names remain. RouteHealthMemory joins the independent90% coverage gate.

The tests must show immediate readiness retraction and recovery scheduling,
preserved negative cooldown/half-open debt and no new start while the actual old
worker is still busy. Missing/string Boolean reports, foreign/stale authority,
old receipts, repeated transitions and the original35-second retirement fence
are negative/boundary cases. Timeout and configure are not worker completion.
Synthetic reports do not establish a physical native scope transition, managed
route rollout, the original crash root cause, cellular or battery acceptance.

Exact corrected source 512e54e1f3f2002193cb9baafbd40e59f9c35638 passed all eight
jobs in [Actions 44102955347](https://github.com/nd4y/syn443-android/actions/runs/44102955347).
Independent raw evidence confirms 519 JVM and 470 outcomes per API 29/35/37, with
all 116 prior Kotlin test files unchanged. The three retained negatives that
caught the first candidate each pass on all three APIs. Main and phone acceptance
remain separate.

## Compatible negative history candidate

The [continuity design](negative-path-continuity.md) adds three JVM roots and six
Android roots. Expected totals become522 JVM and476 outcomes per API29/35/37,
with218 affected Android outcomes and a source-bound decision minimum21. The
existing RouteHealthMemory90% and all prior coverage/native gates remain.
The new roots must preserve absolute cooldown and half-open deadlines through
repeated compatible metadata changes, deny incompatible/expired/old-context
carry, require fresh native selection and retain shared start debt. Physical
token tests use synthetic observations, never real network identifiers. No
source fixture closes managed rollout, LTE, persistence or battery acceptance.

## Contextual negative history

AC45 was verified in [run 50640177433](https://github.com/nd4y/syn443-android/actions/runs/50640177433)
on revision `72a01578`. The JVM report includes three RouteHealthMemory
cases for the same path ID. After two failures on restricted cellular,
a new Wi-Fi context discards the quarantine, ignores stale completions
and waits for a fresh success before applying the path. Separate cases
change only the credential or only the port. An unchanged configuration
retains its authorization failure.

The API 29, 35 and 37 reports each contain the same seven checks for
controller continuity, stale reports and policy ownership across
AdaptivePathContinuityTest, ManagedAdaptiveRoutesTest and
AssignedPolicyRuntimeContinuityTest. They use synthetic network events.
Physical reconnection times and data service on a carrier belong to AC12.

The emulator suite also exercises one controller with an unchanged
policy across ordinary and restricted cellular to Wi-Fi. The same hop
becomes eligible before the old quarantine expires. Selection requires
a fresh Wi-Fi probe and its own receipt. Late cellular results or an
old receipt on a new request cannot confirm the route.

## Rejected policies and route-specific probes

For AC06 the enrolled VPN fixture serves a damaged signature, another
recipient, a stale revision, a missing capability and a foreign target
in an otherwise valid signed decision bundle. After each refusal a
separate test UID sends a fresh challenge through the original VPN.
The fixture checks the exact reply, engine process and activation
generation, and counts acknowledgement attempts before rejecting an
incorrect revision or envelope hash. The final valid revision must
activate a changed configuration and acknowledge it.

For AC57 the route lifecycle driver loads the [delivery fixture](../tools/testdata/route-check-delivery.json)
and terminates three synthetic targets on two local proxies. The proxy
allowlist is independent of the input. Two SSH banner checks use different addresses and
ports. A TCP check traverses a selector. A targeted ADB check must
recover the failed optional route with one additional connection to its
own target and none to the other two. This checks the Android payload
and ADB path. End-to-end delivery from the server editor remains separate.

### Packaged HTTP and VLESS chain

`PackagedProxyChainTest` calls the production JNI runtime from Android
instrumentation. Three loopback TCP listeners stand in for an HTTP CONNECT
entry, a VLESS exit and a server-first SSH banner. Each validates its part of
the exchange. A second case refuses CONNECT and checks that neither downstream
listener received a connection. Both cases must appear in each emulator report.
They also run independently on an enrolled phone with VPN off. They require no
provider credentials, VPN permission, configuration import or enrollment change.
The fixture covers the packaged dialer and diagnostics, without opening a TUN
or qualifying an external provider or XHTTP/TLS deployment.

### Packaged XHTTP over a real VPN interface

The lifecycle phase now requires 30 cases. In
`packagedXhttpCarriesSecondUidIpv6ThroughTun` an app with its own UID
sends an IPv6 request through Android's VPN. The rule matches only
that UID and destination. A loopback TLS listener terminates the HTTP/2
stream and verifies the VLESS TCP request, IPv6 address, port and unique
challenge. It returns an exact HTTP 204 and EOF. Two requests from the
VPN app itself reach the ordinary control proxy before and after the
second UID probes. The client checks the VPN network, engine process,
generation and network epoch throughout.

The same second UID sends four distinct AAAA queries to the virtual DNS
server. A loopback responder must receive exactly the first and last
queries and stay available until the VPN has stopped. For the other two
names the TLS server checks the XHTTP stream, VLESS UDP destination,
IPv6 address, port 53 and DNS request. One receives an exact reply.
For the other the fixture verifies a different UUID and withholds the
answer until the requester times out. Both names must stay off the
fallback resolver. This covers a silent upstream and the application's
routing decision. It does not measure a real provider's rejection policy.
All endpoints are local fixtures.

### DNS over SSH and XHTTP from a separate Android app

A second application sends four AAAA questions to the virtual IPv4 DNS
listener while the VPN is running. A controlled resolver must receive
only the first and last. With the expected SSH host key, a test peer accepts
one direct-tcpip channel and carries an HTTP/2 stream to a fixed TLS responder
inside the emulator. The responder verifies the VLESS UDP request, IPv6
destination and question before returning the synthetic AAAA answer.
The IPv6 destination and apparent TCP endpoint each have a passive listener
to detect direct dials. Neither accepts application traffic.

With a different host key, the loopback SSH peer must observe a signed
handshake followed by a disconnect before authentication. A DNS timeout
alone cannot qualify. Any retry before shutdown has the same restriction.
The test requires exactly one HTTP/2 request across both cases. The peer
checks the shutdown marker and exits successfully before its receipt counts.
The driver releases only its own ADB mapping and checks the original list.
The IPv6 application request above and the native test with a real IPv6
resolver cover separate parts of this path. Physical dual-stack access
and provider interoperability still need independent verification.

### Packaged VLESS and SSH

On APIs 29, 35 and 37 the Actions runner prepares a separate loopback SSH peer using
the same pinned SSH module as the engine. The device SDK must match the specific
job before and after the exchange. A missing matrix value or a different
supported image fails the check. A fresh instrumentation install
runs two independent JNI checks through a VLESS entry in the emulator.
The peer creates a temporary Ed25519 host key and a second unrelated public
pin. Only public test values and the loopback port cross ADB.

For the matching key, the runner accepts one synthetic password and exactly
one direct-tcpip channel. Its target is an assertion inside the server.
The server sends the expected SSH banner and never opens a target socket.
The device and host must report the same destination port. For the other
pin, the peer must have sent a signed handshake and observed a disconnect
before any authentication attempt. The app must report a completed dial
failure without a timeout or refusal cause. The VLESS entry checks the
declared SSH destination. Listeners at both apparent destinations must
remain untouched throughout both attempts.

The harness requires fresh, inactive controller state before and after the
trial. It checks the peer executable against the preparation digest and
requires the peer to exit successfully. No fixture is shipped in the app.
This proves an Android diagnostic path on the test image. Real-provider
interoperability, TUN forwarding and network handover have separate gates.

### Route attribution during a selector change

The native test covers a stable selector, a selector that changes during dial,
and one that returns to its original member before the report. Android also
consumes an incomplete report carrying an older path and verifies that it drops
that path while retaining a completed sibling. Missing attribution leaves the
check incomplete and cannot qualify a route. The test covers observations at
probe boundaries. For selector and URLTest groups, the engine also reports the
member used by the TCP dial. The integration test uses real proxy sockets and
stable stale snapshots for both selectors and URLTest. An unknown member leaves
the report without path attribution.

### Current route failure details

A third packaged test connects to a bound, non-listening loopback port. The JNI
report must identify TCP refusal without including the endpoint. Native tests
also check typed DNS errors, a real untrusted TLS handshake, certificate name
and validity errors, opaque errors and expired probe results. The Android
snapshot test checks the diagnostic against the failure's stage and scope.
Details expire with the sample and are discarded after a successful probe.
Selection and retry decisions continue to consume their existing verdicts.
Proxy authentication and provider expiry require separate evidence from the
corresponding protocol or provisioning layer.

### Opening the app after a policy expires

The enrollment test activates a signed policy, lets its permit expire with
the VPN off and polls from the visible login screen's controller path. A fresh
signed lease restores eligibility for the same device and key. The test checks
that an old generation cannot trigger the fetch, that a healthy permit stops
polling and that the VPN remains off. Foreground retries share the existing
provisioning budget and backoff. A manual refresh is available on the same
screen while a cached policy has no usable permit.

The explicit Connect tests also cover a device session refresh already in
progress and recovery after a lost refresh response. They hold the actual
session request, check that repeated taps keep one intent, and verify that the
ordinary retry replays the same request under the original device key. The VPN
stays off until a current signed permit is ready. Cancellation, initial device
provisioning, and a denied refresh each prevent the held request from starting VPN.

## NetBird direct recovery and emergency relay integration

The Go test overlay exercises the pinned SDK's initial direct-first timer
with a virtual clock. It requires the default eight seconds and both supported
limits (two and thirty). A replacement offer keeps the original timer and
only its latest address is admitted. Active ICE, cancellation and a confirmed
loss of the direct path have separate checks. Both regular and race runs must
include all six results. The test substitutes a local callback for opening
the relay. It measures the admission decision, not a radio handover.

The peer tests use a Go test overlay on the pinned SDK. They run its connection
classifier and reconnection guard under a virtual clock. With a usable relay,
an ICE-capable peer and no network changes, the guard gets three initial
attempts and then one callback per hour. Recovery of the physical network or
a new loss of the direct connection reopens the budget. Tests also cover an
offline interval, cancellation, an active ICE negotiation, established ICE,
forced relay and a remote peer with no ICE support. The APK embeds the
original scheduler.

A separate test overlay exercises both interface factories in the pinned
SDK. Linux ICE calls NewNet. Android calls NewNetWithDiscover. With an
explicit physical source and a direct lease, both must return the selected
host address and prefix. A callback error must reach the caller. The test
also checks the selected source without enumerating any host interfaces
in strict mode, after release and with no callback. Each factory and all
four cases must finish once in each of the ordinary and race reports.

These checks count opportunities to retry. The isolated bridge below verifies
the actual paths and payloads with an accelerated address-change monitor.

The native Actions job runs a separate Linux fixture against the same pinned
NetBird source and patch used by the AAR. The fixture starts the upstream
combined management, signal and authenticated WebSocket relay services on
loopback. A disposable SQLite account issues two single-use setup keys. Two SDK
peers own separate processes and use userspace WireGuard.

The SYN443 peer uses its emergency VLESS outbound. The test checks its reported
management, signal and relayed peer state, then sends a fresh nonce to each of
two overlay TCP listeners and checks their receipts and the VLESS ingress byte
count. The receiver publishes its own assigned name inside the disposable
fixture. The sender checks that name and address against the single active
peer. It queries both the SDK DNS adapter and the registered DNS router
with caching disabled. The A reply must identify that receiver. The
IPv4-only peer must have an empty successful AAAA reply. A further nonce
must reach the second listener using the address from the router's reply.

The test closes the VLESS entrance and its active connections before trying
a fresh request, while the same TLS-verified management RPC still succeeds.
It asks the router for the A record once more. A local peer map may still
return the exact address. A closed transport or an explicit refusal or
server error with no answers is also allowed after the cut. Neither is
evidence of a working connection. A timeout does not count. The instrumented
physical adapter must answer exactly one unrelated control lookup and
observe no other lookups through shutdown. The container has no external
network. This count covers that adapter, not every Android resolver.

The test container has only loopback, runs without Linux capabilities, and uses
temporary files for the local CA, registration keys and SQLite. Only named test
outcomes reach the public job log. This covers the emergency transport portion
of AC14.

The native job's `hosted-linux-netbird-emergency-timing` artifact records one
planned Linux loopback attempt (NFR-02 / ENG-07). With the expected receiver
and TLS VLESS ingress ready, the Go monotonic timer starts at the emergency
overlay adapter start request. The first fresh nonce echo ends the interval
when the expected relay and forwarded VLESS bytes corroborate delivery. The
complete test still has to prove the second endpoint, DNS and rejection
after the VLESS entrance closes. Then it must stop the first managed owner
and verify that no live registration receipt remains. A direct SDK restart
from the same directory, without a setup key, must recover the same identity
and deliver one new nonce while the VLESS ingress is still closed. Direct
describes the connection to the local services. The restarted client must
report P2P to the same receiver on both sides of the new delivery. This is
a loopback observation. The separate bridge checks an actual link cut,
fallback to relay and recovery of the direct path.
The timing checker requires all cases in this order from the hosted package.
No receipt, namespace or fingerprint is exported.

The report retains its one-sample denominator through setup failure, timeout
and interruption. A completed, qualified attempt reports its nearest-rank p95
and comparison to 30 seconds. Timing evidence is mandatory for a passing
fixture. The 30-second comparison is recorded while the Linux baseline is
established. The Android emergency target and the 15-second handover from a
usable physical network to fresh application traffic still need separate
measurements, including on the Xperia over Wi-Fi.

The same native job enables `SYN443_HOSTED_NETBIRD_DIRECT_TEST=1`. Its two
direct-mode peers run on separate control bridges and one shared direct bridge.
In [hosted run 46430609453](https://github.com/nd4y/syn443-android/actions/runs/46430609453/job/141889613596),
control-only peer addresses could not exchange UDP before or after the runner
detached peer B from the direct bridge. Management and signal stayed reachable.
Two fresh TCP nonce deliveries confirmed P2P first and then authenticated local
relay with unchanged processes, WireGuard public keys and overlay addresses.
The fixture accepts an exact owned remote endpoint whether the SDK learned it
through signaling as a host candidate or directly through an authenticated ICE
check as a peer-reflexive candidate. The local candidate must be a host and
the selected transport must report direct.

The return phase restores only B's original bridge membership and IPv4 address.
The direct fixture isolates host ICE on that bridge. The pinned combined
server defaults an empty STUN port list to port 3478. An explicit loopback
STUN target in each peer namespace prevents the management bridge from
supplying a reflected candidate. The fast scenario leaves it unanswered.
The default-schedule scenario has a responder in each peer namespace.
It returns a loopback address, so it cannot make either control bridge
usable for P2P. The
test rejects control addresses and server-reflexive local candidates even
if the SDK reports P2P. This exercise covers bridge loss and return.
NAT traversal with a reachable STUN service needs separate coverage.

The fast run sets B's SDK candidate poll interval to two seconds and keeps the
link detached for at least 14 seconds so the monitor can observe loss before
restoration. Both peers verify their owned direct UDP path and still-isolated
control paths. They observe active P2P and exchange one fresh TCP nonce while
the same processes, management, peer keys and overlay addresses remain in use.
The fixture exercises the SDK's automatic reoffer with a shortened poll
interval. Real NetBird Cloud assignments and physical Wi-Fi and LTE
acceptance remain open.

The native job then starts two new peers on fresh isolated control and
direct bridges from the same scratch image. Both reject any of the four
accelerated ICE settings, including an override with an empty value. The
pinned SDK uses five minutes between candidate checks and five seconds
for a gather. A silent STUN endpoint can spend that entire gather budget.
The local responders confirm a Binding Success before the test removes
the direct link. Their reflection is never used to satisfy the shared
bridge check. The second run keeps the direct bridge detached for at least
612 seconds, covering two monitor periods plus two gathers. It does not
assume that a particular timer caused the transition.

The receiver requires one delivery over P2P, the second over relay, a third
over relay after the hold and exactly four after restoring the same address.
The sender checks fresh relay samples on both sides of the third transfer.
The runner also checks process identity, the isolated networks and both
peer exit codes. It publishes only fixed stage names and monotonic elapsed
times. These durations include topology and polling overhead. They are
separate from the emergency VLESS timing sample and phone handover SLO.

The fast run still exercises VLESS. The long run does not repeat that
cycle or create a second registration for either running peer.
The local-profile sender starts in an empty namespace. It supplies the
actual shared interface through the callback format used on Android.
Only the receiver is preconfigured to exclude its control interface.
The first successful connection, relay fallback and restoration must
all yield a live receipt for the same locally enrolled identity. A receipt
must disappear on each retirement. A then reconnects through VLESS and
again directly, using only the original local registration evidence. The
test requires two keyless receipts, no physical ICE discovery by the
VLESS owner and a fresh interface discovery by its direct successor.
B checks the deliveries and the original peer independently. The public
job emits only fixed milestones and a final outcome after both peers exit.
This does not test the Android permission dialog or a provider account.

NetBird reports and page requests require the current running owner and an
applied physical path. The lifecycle suite exercises live page admission
during link loss, missing interface and lookup failure, then after the
native acknowledgement. The fixture has no external peer. A separate
report test uses a completed diagnostics page and an open proxy path to
verify that Stop, owner replacement and generation or network changes
discard every section in the status response.

## Late network results and registration receipts

The ordinary and race-enabled native jobs require separate TCP, connected
UDP and packet outcomes for a nested manual selector. Switch the selected
member from B to A before delegation and back to B before A fails. Only
A's history for the failed transport may change. Check the observer, the
other transport and the choice visible before another active test.

During a manual NetBird peer check, block four calls, retire the owner or
its lease, then release one call. Its result must cancel the job without
renewing the page cursor, recording a new RTT or starting a fifth probe.
Late completions and deadline callbacks must leave the final report intact.

After a confirmed peer registration, lose the response to the erasure
receipt and let the existing supervisor retry the same operation. Exercise
cold recovery, a due policy refresh, unavailable policy delivery, provider
throttling, authorization loss and logout. Restart with an unconfirmed
receipt and a successful policy refresh before the throttle interval ends.
The first retry still waits a full minute. It cannot fetch another
key, repeat registration or extend the VPN permit.

## NetBird split DNS and live assignments

Both direct and VLESS sessions require an explicit assigned DNS zone inside
the embedded SDK. A missing zone must return REFUSED for A and AAAA. With no
usable overlay network, the private upstream path must fail without using a
system resolver. Catch-all servers cannot substitute for a withdrawn zone.
The same restriction applies to external CNAME expansion, the management
cache and the host fallback for dynamic routes. Bootstrap and direct ICE can
still resolve their own infrastructure names.

The SDK tests use the dedicated `syn443_dns_guard` build tag in the disposable
module. Both ordinary and race-enabled reports require seven package-bound
roots and six named mode cases. The handler test replaces the address of a
running local record, withdraws it, removes the zone and reassigns the name
to an upstream reached through the test netstack. The hosted checks also
ask the actual SDK and the normal DNS router about an unassigned private
name. The only allowed physical question is the separate positive control.

The embedded legacy dynamic route path resolves exact names against a
completed SDK assignment and the same WireGuard netstack. Its A and AAAA
queries exclude the management cache, recursive route handlers and root
fallbacks. A withdrawn zone or two NXDOMAIN answers retire the assigned
prefixes even with KeepRoute. Temporary failures preserve the previous
prefixes. The direct and proxy cases also replace an assignment while a
lookup is pending, then replace the session. These are isolated SDK tests.

After interrupted local registration, the hosted test routes numeric TCP and
UDP destinations through the real router. The same address must hit an
explicit reject until the peer DNS reply supplies the domain. After that
reply each challenge needs exactly one echo from the other peer and a
matching selector decision. The test uses in-memory ingress. It does not
exercise Android TUN, a managed policy, a cellular transition or withdrawal
of an address already known to the local router.

Managed DNS validation runs on static, adaptive and both restricted graphs.
An explicit traffic or DNS name can reach NetBird through any member of a
nested group. Before any overlapping public lookup, all query types for that
name must have coverage through the exact SDK transport or a numeric resolver
whose every possible exit is that overlay. A resolver bootstrap name inside
the protected scope fails validation. The five HeldOverlayRenderTest cases
also check that the renderer preserves signed order and configuration hashes.

The managed emergency fixture sends TCP and UDP to the same numerical
destination on both sides of a TUN DNS exchange. Before the lookup it must
select the explicit /32. An SDK control lookup must leave that decision
unchanged. After an assigned A reply and an empty AAAA response, a new pair
of challenges must select the earlier domain rule and retain the actual IP.
Reject the sender's own address. Each challenge has its own port, decision
and receiver counter. Nothing can be delivered after VLESS closes or during
keyless restart. Closing the old router must retire its address binding.
The local router fixture applies the Android VPN override only on Android.

Only the managed NetBird SDK DNS transport and numeric DNS resolvers
whose entire detour ends at that same peer publish these routing hints.
The bridge derives ownership from decoded, typed outbound options. A
selector or URL test qualifies only if every possible member ends at that
peer. Mixed groups, proxies with a mesh prefix and local imports keep their
own DNS behavior. Six real transport constructors cover UDP, TCP, TLS,
HTTPS, QUIC and HTTP/3. The 4 additional module and 6 bridge cases require
both the normal and race results. Each runtime has a fresh map of owners.

Before handing a managed graph to the bridge, the client checks every
outbound tag against the same UTF-8 limit and whitespace rules as the
issuer. It preserves the exact bytes of nonblank tags, including spaces
at the edges. Four emulator checks cover unrelated blank tags, selection
defaults, typed detours and direct wrappers. A wrapper can require private
coverage without providing a verified resolver owner.

The table belongs to a single live owner and is shared by its aliases.
It accepts one complete A or AAAA response with a bounded CNAME chain, and
keeps the minimum TTL. Unknown IPs retain the normal policy lookup. An
expired or withdrawn address stays blocked until a fresh assignment for
that address arrives or the runtime ends. A new DNS generation, interface
reset or owner retirement invalidates outstanding work. The bounded table
rejects overflow and retains existing entries to prevent unintended fallback.
The 13 module tests cover the table and real transport boundary under both
standard and race builds.

After the two SDK-routed deliveries, the receiver exposes six resolvers on
its userspace interface. Each transport runs the same sequence behind two
nested selectors. TCP, UDP, TLS, HTTPS, QUIC and HTTP/3 each receive three
identical A queries. Every positive answer has a TTL. An empty successful
answer in between must prevent TCP and UDP from falling back to the /32.
After renewal each transport must deliver a new pair of challenges to its
own two listeners. All 18 queries are counted on the receiving peer. The
physical DNS control count must stay fixed.

For numeric resolvers reached exclusively through a managed peer, DoQ
and HTTP/3 use a 1200-byte QUIC Initial. The 1280-byte IP tunnel must
also carry the IP and UDP headers. The receiving peer checks the first
datagram and rejects any larger client datagram. Other paths retain the
library defaults. Cancelling a managed DoQ request interrupts its stream
without closing the shared connection or changing certificate checks.

Four encrypted listeners share a disposable identity. Its private key
stays inside the receiving process. Only this fixture trusts its public
certificate. After closing the VLESS entry, the six questions must yield
no successful answers, no fourth delivery and no physical fallback. Raw
network records remain in the isolated container. The report requires all
six named subtests in order before accepting the emergency timing sample.
This measures DNS carried inside the overlay. Physical network overlap,
live handover, provider trust and application cache survival still need
acceptance on Android.

The limit on operator rules is 128. A possible final drop is separate from
that budget only for the precise unsupported network of the final transport.
Three held-overlay cases exercise full capacity, invalid extra rules and the
last name whose lookup still needs protection.

The NetBird transport owns freshness. The sing-box DNS client bypasses
both the shared and per-transport cache on wire exchanges and address
lookups for that transport alone. An existing physical answer, a 300-second
record, a negative record and a retired owner cannot mask changes in the
current assignment. The normal cache remains enabled for other transports.
This does not flush DNS entries in separate applications or prove which
outbound subsequent numeric connections select.

## Interrupted NetBird registration

### Reviewing a local reimport

The stopped controller checks the local namespace and bounded registration
records before preview and again before installation. It only inspects the
metadata of the SDK configuration file. A prior dispatch or an older registered
manifest without a controller receipt permits keyless recovery only. The user
reviews that action separately, even when the file digest stays unchanged.
The private recovery hint must match the earlier keys. The SDK must complete
a live start before Android can record a confirmed peer.

The local route phase checks a changed, missing or malformed record, legacy
receipts and review replacement. The native suites check mutually exclusive
projected fields, missing material, a failed live start and a lost marker.
Neither the mark nor the reviewed document proves that a provider accepted a
request. The hosted tests do not establish availability on a physical phone.

### Dispatch and retry

Exercise setup admission at the real management client call site with an
in-memory RPC stub. Server-key failure must still allow the first dispatch.
A canceled response, reconnection or concurrent request cannot submit a second
setup. Denial or cancellation during journal admission prevents the first
call. Ordinary login can still reach management.

The native suites require both local and managed identities to retain a
private attempt record through restart. Exercise malformed records, changed
keys, storage failure, a lost reply, keyless retry after a transient outage,
and a separate terminal rejection. Both isolated SDK fixtures compare the
on-disk admission with the live identity. The controller test reopens an
incomplete attempt and requires erasure without another fetch or premature
acknowledgement. Device tests keep an unconfirmed registration warning
separate from ordinary login rejection and stale or unavailable reports.

### Interrupted sender process

Two fresh scratch containers exercise managed and local interruption
separately on loopback. Two Go overlays are confined to the hosted test
binary. The first
blocks return from the real embedded Start after management and signal are
connected. The other returns a boolean indicating whether setup material
was absent in the replacement SDK.

Before terminating the blocked child, the parent requires an attempt record,
no completed start, and two distinct peer assignments in the disposable
provider database. Each single-use credential must have been used once.
The parent waits for a forced process exit, then reopens the same directory
through the standard registry with the old managed controller plan. The recovered
session must be keyless, deliver one fresh P2P challenge and preserve both
assignments, public keys, addresses and usage counts. A successful response
requires a new live proof. The same interruption is not injected into the
emergency start timer or the direct bridge scenario.

The local import container opens the same SDK directory with only the
recovery binding after its original process exits. It checks P2P, the exact
IP of the sender, live registration and the local namespace. Both the SDK and
the resolver must identify the receiving peer. The only physical DNS lookup
is a positive control. A fresh TCP challenge and one UDP round trip go to
the resolved address. The UDP check compares both socket ports, both peer
addresses and an unpredictable payload. After shutdown the receipt must
be gone while the provider assignments and use counts stay unchanged.

The managed report requires three ordered stages and the local report
requires six. Each includes its own parent and package and must come from
a successful process. The two reports cannot substitute for one another.
Only fixed stage and failure labels leave the fixture. These runs exercise
the interval between SDK acceptance and local commit. They do not prove
a lost network response, process recovery on a physical phone or cloud
provider cleanup.

## Account and document picker ownership

The account recreation test holds a late read through cancellation and waits for
the old job to finish before checking that only the replacement can grant access.
The picker test binds each dialog to the digest of its own generated public key.
It delivers a late cancellation from the retired dialog while its replacement is
waiting, then checks that closing the new dialog retires its key.

For these two cases the outer JUnit rule covers setup through disposal. A paired
failure from the expected test inventory can report one known stage, error class
category and stack location category. The host rejects ambiguous headers and
unknown combinations. Screen text, key digests, document URIs and exception
messages stay out of the evidence and XML.

## Registered device-session refresh diagnostics

Registered device-session refreshes add closed local evidence to the explicit
diagnostic archive. The event distinguishes an expired interrupted replay, a
local precondition, an observed terminal HTTP refusal, an indeterminate failure,
and a session rotation after durable commit. A DPoP nonce challenge supplies
no refusal evidence. These records follow the existing encrypted same-boot
retention and archive export grant. The local projection exposes only phase,
outcome, optional reason and the archive's local event timing, with no device,
account, request or correlation identifiers. Diagnostic window counters
exclude these rows.

## Known-policy startup on Wi-Fi

The normal enrolled emulator suite measures three starts for each Android API in the
matrix. A validated Wi-Fi underlay, a previously committed signed policy and a
working assigned HTTP proxy establish the fixture. Before each timed Connect,
the controller must report Off and the native engine must have stopped.

The host monotonic clock starts immediately before Connect. After the client
reports Online with the known revision, a process running as the application UID
sends a fresh challenge through the assigned proxy. Timing ends when the process
returns the complete matching HTTP 204 headers. Probe traffic alone cannot
complete a sample. Repeating a late or failed measurement in place is prohibited.

Each Actions artifact `android-known-start-<api>-evidence` contains the three
planned outcomes and their nearest-rank p95. At the 10,000 ms boundary a sample
passes. An unfinished suite preserves missing or interrupted attempts and an
unknown p95. These measurements describe the controlled Wi-Fi proxy and emulator
API in that artifact. Physical startup, transport handover, cold discovery and
emergency overlay have separate acceptance criteria.

The enrolled Wi-Fi failover case sends traffic as the application UID. The
primary first serves a request, then returns HTTP 503 for the same assigned
destination. Its path check also fails. The client independently measures and
selects the signed reserve. The application receives HTTP 204 through that
reserve while a destination outside the selector rule still receives HTTP 503
through the original primary. The case checks the existing engine process,
policy activation and enrollment throughout. These observations cover the
assigned internal route on Wi-Fi.

## WireGuard during proxy group startup

The host runs the patched URLTest group in both ordinary and race modes.
`TestURLTestConcurrentStartupAndRetirement` releases a first packet and
initialization from one barrier. It requires one probe and a registered
ticker, then races a further packet and startup with cancellation. The
probe must stop, its callback must be unregistered and late touches must
leave the group retired. The bridge separately runs
`TestWireGuardEndpointUsesVerifiedURLTestDatagramPath` with a real
WireGuard endpoint and a verified datagram selection.

## Acquiring an existing local trial

The identity job must report 56 named outcomes across the witness, delivery
decoder, authenticated transport, intent, one-shot admission and device
review. Fourteen review tests cover body and proof substitution, session
replacement, exclusive expiry, rounding of HTTP Date at issue time, pause
interruption and loss of foreground ownership. Tests advance a monotonic
clock and exercise real ephemeral signatures. Three scope tests cover the
lifetime of a child request within one login operation. Six more tests bind
confirmation to the successful delivery callback. They require a new
review and a new delivery under fresh proof, the same original witness,
the exact permit hash and a conservative time bound across challenges.
A failed or concurrent attempt cannot reopen the confirmation.

Each emulator must report 198 outcomes for this group. Six cover the startup publication, the
original restore deadline and network selection before claiming a return.
Twenty cover
the separate offer reply, its retained owner, a second foreground pipe,
a declined start and the confirmed editor flow. The identity suite also
requires three independent launch discovery outcomes. The next 22 cases check shared
budget spacing, ownership, the final restoration deadline, the read-only
status channel and the lifetime of the progress screen. A positive route
check alone must never pass the restoration test. Twenty exercise
controller snapshots, protected storage ownership, one-use delivery and
the boundary after losing the controller process. Twenty-five more cover
worker ownership and disposal, exact release receipts, manual resumption,
loss of a temporary owner during sampling and fresh restore measurements. Four check the installed
bootstrap, nine check a foreground editor review and its one-use permission,
three cover the login worker and six check the active tunnel receipt. The
next fourteen cover trusted time, the original VPN intent and bounded
handoff between two workers. The comparison clock is sampled after the
administrator session check, including when that check took time. Four check the private IPC channel. Seven
exercise visible screen actions, stale callbacks, cancellation and rendering.
Four more exercise the explicit trial dialog. The admin must still be
looking at the same live review and both time bounds must be valid.
The checks cover large text, keyboard navigation, window focus,
cancellation and competing publication. After scrolling by touch the
test uses Android Tab events to reach the enabled button in the focused
dialog. One Enter must confirm only the trial. No production service
offers a switch until
it can own the transition and recovery.

Five tests exercise a real foreground pipe, including concurrent closure
and loss of the writer. Four bind the handoff to the session, anchor,
descriptor and service floor. Ten compare fresh controller observations
around authorization reads. They include separate loss of the trial and
of the ordinary VPN, plus a changed network while reading the assignment.

Seven tests reopen the original authorization without a trial process.
They cover Stop, reauthentication, a replaced assignment, a changed
activation, a stale report and the remaining lease. Six project the
retained time bounds, including after the trial has expired and across
the last permitted millisecond of recovery. No test creates a new lease.

Four tests bind the second visit to the original review. Four more pin
the dispatch receipt, generation, activation, applied network and lease.
Five exercise one-use worker transfers and another five check verified
byte copies, including cancellation during use. Four reproject both
absolute cutoffs. The lifecycle gate additionally requires four repeated
reviews with a signed synthetic permit and an isolated journal. A failed
or discarded review must not create a durable claim.
Three identity tests in the operation suite require the exact negotiated
capability or a safe return to ordinary editing. A new session with the same identifiers must
never revive a closed operation. Test fixtures use synthetic accounts and
a controlled runtime. These checks do not contact a deployed service or
replace an active VPN.

### Failover timing

The AC10 driver logs the time of the observed 503, first and fourth
completed reserve responses, measured selection and the final 204 through
the TUN. They share the original monotonic fault start. The log contains
only stage labels, numbers and a bounded status. Missing timestamps or
a race between observations do not make a phase duration measurable.
The existing end-to-end XML value and success requirements stay in force.

## Recovery priority and trial admission

On each emulator, require ten named tests for report admission, queued
and running mandatory checks, simultaneous timer deadlines, late replies,
worker failure and service shutdown. A blocked upload must remain pending
without an attempt or acknowledgement. Policy refresh must stay available.
Six additional tests exercise trial admission, signed service verification,
identity changes, exclusive deadlines and the time and restart budget
for rolling back. Replacing a named test with an unrelated success fails
the hosted evidence checks, even when totals match.

The same gate requires 24 more outcomes on every emulator. Thirteen cover
the single-use service handle, including client death, cancellation while a
worker starts and concurrent retirement. Ten connect a verified trial session
to an isolated Binder and check signature verification, expiry, lease changes,
detachment and buffer cleanup. The remaining test holds the first persistent
budget write, checks that no attempt was spent, and exercises failed storage.
These tests do not switch a physical device to a trial policy.

Immediately before the lifecycle tests, the disposable emulator runs
TrialEngineHostTest alone. Its 90-second trial_host phase must account for
four methods. Only this invocation receives the syn443CiTrialHost marker.
The first three use silent socket pairs. Invalid requests must close
descriptors without consuming a host. The next test holds a remote Binder
and a descriptor open while it attempts a duplicate start and two lease
changes. It checks for the same process and identity lock before the
original deadline, then for Binder death, EOF and identity release.
A third test joins the confirmed session, one-use delivery and a real
remote start. It waits for the process to release its identity before the
restore claim, then rejects a second claim from an older read. Its initial
owner, management failure and baseline check results are synthetic.
The test requires no active VPN. It proves neither successful packet
delivery nor the reason Android assigned to the process death.

The fourth test keeps one Android VPN interface and three successive
processes. Only the debug APK includes a private, same-UID fixture service.
The release APK must have the single TunnelService declaration. The debug
manifest check requires the exact additional service without an intent filter
or an exported entry point. The fixture refuses to take over another VPN.

Each process receives a duplicate of the same descriptor. An application-only
/32 targets one documentation address. Two independent loopback proxy ports
are chosen before signing. With each owner READY, a fresh TCP challenge must
return from the expected listener in order A, B, A. The test verifies the
network and interface throughout, checks Binder death, PID disappearance and
identity release before rebinding and rejects a second restore claim. The
management loss is injected.

After the third delivery, verify the baseline envelope again and derive
both required HTTPS checks from that signed plan. The production probe
runs on sockets bound to the retained VPN. Both CONNECT requests must
reach the restored port. The listener terminates TLS with a test-only
identity, checks the exact paths and responds with two HTTP 204 results.
Only this probe trusts the fixture certificate. Only the test name maps
to the synthetic /32. There is no external DNS or live control request.

The same current owner must present fresh evidence once. A successful
batch restores the session, closes the journal and rejects replay. A
separate session with missing evidence must remain UNVERIFIED. The test
does not exercise publication from the live editor or real network loss.

Both native streams also require 14 trial runtime checks. They use the
same signed candidate shape as the Android renderer, construct an SDK
instance without opening a device TUN, and revoke its lease before start.
The Linux timer test runs two disposable copies of its own test binary.
One child sleeps and the other stops itself. The parent must observe
the correct exit signal at the boot-time deadline in both cases. A test
timeout cannot count as success. These checks do not claim device sleep
or baseline restoration on a phone.

For a candidate path, both native jobs require 42 named trial service outcomes
from the bridge. They include a real loopback TLS request through HTTP CONNECT
and through SOCKS5 plus CONNECT. The fixtures refuse the test CA under system
trust, withhold direct fallback, interrupt a partial response and move the
boot clock to the deadline while TLS is in progress. No HTTP request may
reach the server after expiry. A successful response must leave the baseline
outbound unchanged and release the temporary worker before another check starts.

A running temporary VPN gets one separate proof. The test starts a real
two-hop chain and requires the final adapter registered on that exact box.
It rejects another instance with an identical tag, a stale network, an
expired clock and a second attempt. Only the authenticated TLS path can
return a descriptor. A refused hop cannot trigger a direct request. The
read and cancellation code share one socket close and wait for its result.

Each emulator must report all 53 preflight outcomes. Three check live
platform observations during the prepaid handoff, including a one-second
boundary, stale owners, mid-read Stop and two simulated 510 ms controller
queue waits. Two check a bounded
increase in clock uncertainty and rejection of an earlier cutoff.
Fourteen cover the
separate live request and Binder handoff, including real signed receipts,
cancellation, exhausted deadlines, network changes and replacement owners. Four exercise the
running host contract, including an expired start, owner loss, a late reply
and cancellation before native retirement. This covers the host boundary.
It does not establish that the controller switched the device.

The standalone SSH scenario runs between two clean installs. On API 37
the launcher checks the designated Actions emulator, package and UID before
granting local network access to this single test target. The target checks
its own UID and permission before dialing the emulator host. Failure labels
distinguish the VLESS header, socket options, connect, marker and response
without reporting addresses, keys or payload. Other API levels and the TUN
fixture keep their existing setup.

In the packaged SSH check, a valid exchange drains the server response before
the runtime closes. A refused pin still closes the client first. Both
directions must transfer SSH identification, payload and EOF before the same
14-second deadline. Only a fixed set of stage names is available on error.
For the standalone negative case the host tracks read EOF separately from
a reset or broken pipe. It retains ownership of the TCP socket while the
SSH library retires. A successful response requires a complete exchange
and both half-closes. Actions also exercises the host with the race
detector. Neither the tunnel test nor the client pin policy is relaxed.

An unpaired device rejection remains fatal. The host can attach one bounded
category from its own receipt or exit status. Only a late read failure on the
refused exchange allows up to 500 ms for that observation, within the original
70-second deadline. Both terminal streams require EOF and have a 16-byte
limit each. No peer output is included in diagnostics. A pass_unpaired label
means the host alone completed its checks.

The loopback peer keeps the start of the first signed write separate from
its complete success. A concurrent read is provisional until that write
returns. Deterministic barriers cover the order, short writes and errors.
EOF before the first write, a reset or an invalid disconnect still fails the
attempt. Both half-closes and the original deadline remain mandatory.

The standalone rejected upload carries bounded records from the emulator
to its loopback peer. Android emits a terminal record only after reading
the real local client's EOF. The peer validates the disconnect and sends
its TCP FIN. Android drains the raw download through real EOF before
half-closing the TCP upload. The peer must observe physical EOF with no
trailing bytes. This keeps the two FINs ordered across the emulator.
A reset, missing record, timeout or extra dial still fails the check.
Neither the accepted exchange nor the TUN fixture uses these records.
The upload FIN for a rejected pin follows both completed relays and need
not wait for Android runtime teardown. Android still requires the completed
runtime and its exact failure report before continuing. A standalone success
requires an empty diagnostic stream through EOF under the original receipt
deadline. The runner never prints peer bytes.

## Lost session reply during chat

The emulator drops a refresh response after the synthetic server rotates the
session. With a valid assigned policy, a worker must retry the original body
and operation ID inside the original replay window. The other three required
outcomes exercise expiry without a second request, throttling and cancellation
during a delayed refresh. These tests use the real login journal and controller.
They do not test issuer availability or schedule a physical background job.

The handover contention test also starts a report before two mandatory check
dispatches. It follows cancelled peer work and a late upload completion across
network epochs. Virtual time and explicit queues make the ordering repeatable.

## NetBird and Wi-Fi route overlap

Managed DNS checks include a numeric IPv4 resolver as a single host when
a configured lookup can reach it over NetBird. A mixed selector can trigger
a warning even if its default uses a different transport. It still cannot
establish private DNS coverage. The check follows DNS rules, the default
resolver, named bootstrap dependencies, routes and probes. A numeric
upstream or an idle proxy does not trigger a bootstrap lookup. The entire
graph is still checked for invalid dependencies.

A DNS detour dials the resolver independently of the ordinary route to
its address. A direct or reject rule covering the subnet leaves that one
resolver host visible. For ordinary traffic, an earlier explicit drop
shields only the protocols and addresses it covers. Six held-overlay
cases and one route case exercise these boundaries on each emulator.
They also cover the held, direct and restricted branches without changing
the signed DNS settings or the order of ordinary routes.

The DNS check evaluates both first-match orders. It checks every private
name and suffix on its original SSIDs. Before enabling home TLS verification
it also checks the rules that remain when Wi-Fi exceptions are removed.
Private names still need a guaranteed NetBird resolver during this interval.
A physical fallback or a possible public interception prevents switching to
TLS. SSID-only profiles keep their original ordering. The UI explains the
conflict and rechecks the current selection when the profile changes.
The nine additional local route tests run on all three emulator versions.

For NB-07, Android checks the declared NetBird IPv4 destinations against the
selected Wi-Fi interface after a successful render and admission, before
the controller can establish the tunnel for the plan. Link changes while
binding or running repeat the comparison even on the same network handle.
The main status can show a positive overlap warning before native readiness.
The owner, generation, configuration and observed link must all remain
current. Losing the link, stopping, replacing the owner or receiving a stale
network epoch invalidates that observation. The application reads only a
boolean. Detailed link information keeps its existing readiness requirement.

The handset needs no LAN probe or name lookup. The comparison never changes
routing, VPN activation, home identification or policy order. A warning does
not authorize a direct path. When diagnostics are expanded the warning still
appears only once.

An explicit prefix can point at NetBird directly or through a selector.
Both local and managed configurations use the validated graph, including
nested selectors. A reachable NetBird member counts even when a manual
choice currently uses another path. Three local import tests cover a
changed selection, a nested selector and a group with no NetBird member.
Earlier unconditional CIDR routes can cover all or part of a later prefix.
A conditional route through another outbound cannot exclude every app and
port. The warning indicates possible overlap. Absence of a warning cannot
certify disjoint routes. Nested AND and OR rules can combine explicit
address ranges. Overlap within one child counts once in an AND. An IPv6
range contributes no IPv4 addresses. A mesh AND can limit traffic to a
port, domain or domain suffix in a separate child. The warning uses the
intersection of its explicit CIDRs. Each OR branch still needs explicit
ranges. The comparison never resolves names. Each condition accepts up
to 32 distinct ports and 64 distinct names per domain field. The limit
of 4096 values covers these conditions and all projected prefixes.
Unsupported groups are skipped as a whole. Dynamic SDK routes, inverted
predicates and local IPv6 conflicts remain outside this comparison.

The emulator gate requires NetBirdWifiRoutesTest and the Wi-Fi warning
cases in PhysicalLinkDetailsTest. They cover priority, adjacent subnets,
the prefix limit, stale epochs, rendering parity and redaction. A synthetic
mask change from /25 to /24 and back uses one physical handle. An earlier
direct /32 shields only the covered destination. The UI tests cover
revocation, missed polls, a changed generation and the legacy fallback.
Physical Wi-Fi with overlapping assignments is a separate check.

## SSH host pins and scheduled recovery

AC08 and PROTO-01 require the private catalogue, JVM parser and Android
configuration to agree on one to sixteen SSH host keys. Each entry may
contain up to 8192 UTF-8 bytes before trimming. The tests cover empty
entries, extra lines, a final CRLF, NUL, type errors and the byte and
entry limits. Multiline private keys remain valid. The SSH engine still
parses the actual keys before connecting.

For AC12 the race job also checks an ordinary scheduled scan without
forcing a probe. A fresh sample must stay cached. Once the primary
expires, exactly one new request must confirm it with HTTP 204. This
test provides no physical handover timing.

## Transport matrix and NetBird views

AC21 reports the sender's view of its VPN on the first DNS timeout. The
two bits in each of `bgBefore` and `bgAfter` indicate unrelated datagrams and
questions from an earlier phase, respectively, before and during the sample
call. No names, addresses or challenge values are exported. The fixture
keeps its original deadline and sends each question only once.

The Native mesh checks workflow exercises the native build before a full
Android run on test/mesh-route-* branches. It runs the same pinned setup,
ordinary and race suites as the native build in CI. It uses no deployment
credentials and publishes no binaries. Full pull request CI still requires
the separate hosted NetBird, APK and emulator jobs.

The SOCKS5 carrier test sends QUIC for the VLESS XHTTP/3 exit over an
authenticated UDP association. The exit carries a separate DNS question to
an IPv6 UDP listener. The test requires the AAAA answer, then checks two
independent failures. A wrong SOCKS password must stop traffic before the
HTTP/3 listener. A wrong VLESS identifier must stop it before the resolver.
The Android path validator checks this combination for UDP and TLS DNS. The
race-enabled case also runs SOCKS receive and send together during QUIC.
The native adapter snapshots the latest datagram destination under the same
lock for both receive and send. It releases the lock before socket I/O.

The native transport matrix requires 246 Go run/pass pairs in each of the
ordinary and race streams. Thirty-one cover local routing. They include two real
binary rule sets served over loopback HTTPS through nested VLESS exits.
The test compares TUN decisions with bytes received and independent hop
counts, then repeats the checks with a warm cache, a changed source URL
and a return to the original cache. It uses no public rule service.

Four cases cover the userspace WireGuard endpoint, its inbound guard,
the datagram capability of the carrier and an authenticated peer exchange.
The latter uses two ephemeral identities and a local VLESS server with a
distinct loopback source address. The peer exchanges TCP and UDP payloads,
then initiates independent flows back to the same ports on the client.
Both must reach the real guard after decryption without reaching the local
listeners. The original sockets must still exchange new payloads afterwards.
Neither a failed peer dial nor a handshake alone satisfies these assertions.

A fifth case uses an IPv6 DNS server inside the remote WireGuard
network stack. An independent resolver handles a control outside the
private suffix. The same private AAAA question must arrive three times
from the encrypted peer, producing an address, NXDOMAIN and a new address.
Each response must carry the original transaction ID. Every exchange
checks the URLTest UDP selection and the VLESS source on the outer socket.
The physical resolver count must remain at one. This is native loopback
coverage. It does not exercise Android TUN or a radio handover.

Six of the local results bind observed replies to the flow that selected
the path. Loopback VLESS servers delay their first echo across a live group
switch. The TCP case includes a second VLESS hop and URLTest. The UDP case
uses the actual packet router. Both require no reply record at decision
time and compare the old and new replies with independent connection counts.
The in-memory TUN metadata in these tests supplies a synthetic UID. The
other four results cover missing, competing and duplicate choices, isolation
between network epochs and protocols, multiplexing and concurrent readback.

On the Android emulator the separate test APK sends traffic through a real
TUN. TCP uses a direct exit. UDP starts on the first member of a manual
selector at position zero. The same controller operation as the UI selects
member offset one (exit position two) without stopping the VPN. Both live
group selections must change. The old digest must fail to undo the change.
Both offline and active selections require the same intent generation
that supplied the reviewed snapshot. Reopening the same profile cannot
revive an old tap or display an old result. A new review can still choose
a member while the VPN is off.
The runner waits for proof of that switch before allowing the other UID
to send a datagram. The runner must see a fresh
transport-specific reply path with those exact exit positions before
reporting success. Group decisions alone cannot prove the path. UI tests
also check that a refreshed snapshot removes unsupported observations.
Labels for observed nodes are joined only inside the unlocked local UI.
They start hidden and must be hidden again when the dialog is reopened.

Five of the local results cover the imported XHTTP options described in
[the wire matrix](xhttp-wire-matrix.md#imported-xhttp-options). They require
an observed h2 uplink in each successful and denied attempt. A parser-only
test or an echo over an unrelated path cannot satisfy this check.

The Android app UID and the test APK UID differ. On the final return to the
first SOCKS5 exit, `secondUidAccountsConcurrentTcpUdpAcrossBothSwitches`
checks IPv6 UDP from the test UID. The selected relay must observe the exact
address, port and two distinct payloads with the IPv6 address type. Between
those exchanges a datagram to the port reserved for the app UID must receive
no answer and reach neither relay. The original TCP and IPv4 UDP accounting
and the 25-second deadline still apply. The test imports an unmanaged
profile. It does not prove signed delivery or send an allowed packet from
the app UID to the reserved port.

A separate account-enrolled AVD scenario exercises an IPv6 TCP socket
after autonomous failover. Only signed revision 2 adds the reserve and
the IPv6 destination to the same explicit selector rule. After measuring
the original IPv4 recovery interval, a second UID must open one socket
with the TUN IPv6 source address. The selected reserve must receive the
exact IPv6 CONNECT and fresh request and write the response. The peer
checks the entire response, EOF and the same VPN within eight seconds.
The measured reserve, process, account, device binding, committed revision
and activation report for the signed envelope must agree before and after the exchange.
A stale or repeated request, a different port, an IPv4 receipt and a
failure to send cannot certify it. This covers signed IPv6 TCP in an
emulator, independently of the UDP test and carrier availability.
The immutable test assignment lasts 20 minutes in this scenario, covering
the combined deadlines for activation, recovery and subsequent rejection
trials. The measured interval and individual deadlines are unchanged.

The local IPv4-only import has a different contract. The second UID must
observe the default IPv6 unreachable route where Android exposes route types
(API 33+). On every tested API, unbound IPv6 UDP connect calls before and
after successful IPv4 UDP and DNS traffic must report host or network
unreachable. These lookups send no application bytes. An old nonce receipt
without both checks is refused. On API 29 the absence of an IPv6-capable
underlay could also explain the connect error. This test does not measure
a physical underlay.

The mixed DNS test counts requests at each simulated transport. It keeps
a single runtime for the transition from a known SSID to an unfamiliar one.
A public control must change resolvers. The final resolver and the
outbound-specific resolver must also answer their own controls. With the
NetBird SDK offline, the internal suffix and its apex must reach none of
them. The test asks A and AAAA questions both with and without outbound
context. A new network identity must preserve this isolation. This is a
pre-start test. Live SDK delivery requires separate evidence.

Twenty outcomes use actual IPv6 loopback endpoints behind IPv4 proxies.
SSH must forward TCP to the exact IPv6 destination. A rejected host key
must stop before password authentication and a denied forwarding request
must stop before connecting to the target. An IPv6-only DNS server answers
one AAAA query through a TLS-protected HTTP CONNECT tunnel over TCP and,
in a separate run, via a SOCKS5 UDP association carrying a full IPv6
destination header. Each path is also exercised with rejected credentials.
The resolver must then receive no queries, even at shutdown. These tests
run in isolation and do not require external addresses or accounts.

Seven of those outcomes require SSH as the IPv4 entry for an h2 XHTTP
exit. The registered VLESS transport carries a UDP or TCP DNS request
to an IPv6-only resolver. The fixture checks the exact SSH forwarding
target, a nonempty HTTP/2 uplink and a single AAAA answer. Rejection
of the SSH host key must precede password authentication. With an
invalid VLESS identity the uplink must be visible but the resolver
must receive no request. The final counts include shutdown.

Four more cover a UDP-capable VLESS/TLS entry carrying an XHTTP/h3
exit. Only the entry can use the expected loopback source address. The
positive case requires one TCP ingress, bidirectional QUIC on a stable
port, one AAAA query at an IPv6-only UDP resolver and the matching answer.
A rejected entry must produce zero h3 packets. A rejected exit must show
h3 traffic with zero DNS requests. Counts include connection shutdown.

The matrix also covers XHTTP client/server modes on h2 and h3,
blocked UDP, IPv6 TCP and UDP payloads over VLESS and loopback AAAA lookups.
The DNS transports are UDP, TCP, TLS, HTTPS, QUIC and HTTP/3. Each runs inside
VLESS/XHTTP stream-one over h2 through an authenticated HTTP CONNECT entry
and separately over h3 through an observed UDP socket with a stable port.
Both paths reject a wrong VLESS UUID. The h2 chain also rejects bad entry
credentials. The h3 test requires bidirectional outer UDP traffic before a
DNS question reaches the resolver. Question counts are checked again after
shutdown to catch late retries.

SSH cases cover password authentication, a four-hop key route, server pins,
invalid settings, TCP forwarding and explicit UDP refusal. The private
catalogue builds an HTTP CONNECT → SOCKS → SSH → VLESS/XHTTP path from
four ordered profiles with no preconfigured detours. A TCP echo verifies
the h2 stream-one exit. A wrong SSH host key must prevent password
submission and the XHTTP connection. With a wrong VLESS UUID, SSH
authenticates and forwards to XHTTP but the echo target receives no
connection. Each listener counts accepted connections through shutdown.

DNS over SSH
uses TCP, TLS and HTTPS. An invalid SSH pin prevents the resolver handshake.
An untrusted resolver certificate permits a ClientHello but no DNS question.
The outer links use IPv4 loopback. Provider and physical carrier acceptance
require separate evidence.
The patched race suite must also observe a cancelled split download releasing
the server while it is still waiting for its first upload. A rejected upload
must never keep a peer handler alive after the download is cancelled.

`TransportPathsTest` checks preflight before Android opens an engine.
An autonomous URLTest requires a TCP-capable path through every member,
including direct aliases. An IPv6 literal in the URL host requires dual-stack
support on every exit, even without a separate route check. IPv6 text in
the query string does not change the dial target. Native admission repeats
this check before starting the SDK.

`IPv4OnlyFinalTest` checks the runtime IPv6 drop after higher-priority rules.
The guard applies only when every reachable default exit is IPv4-only. It
does not change signed policy bytes, remove working IPv6 paths from mixed
groups or establish reachability on a physical network.

At dial time a selected SOCKS4 or SOCKS4a hop refuses IPv6 locally. This
decision applies to the destination of that specific hop. SOCKS4 keeps
ordered IPv4 answers from the managed resolver. SOCKS4a still forwards
names for remote resolution. The wire tests require zero connections to
the proxy and the target on refusal, positive payloads through both IPv4
variants and SOCKS5 IPv6, and a SOCKS4a remote name. A local refusal must
leave URL test history intact and cannot complete a failed route probe.
A real dial error with the same message must still count as a failure.

Every selectable branch is visited. Route depth counts proxy hops separately
from selector nesting. A TCP entry can carry a VLESS datagram inside h2.
HTTP/3 requires a UDP entry. The SSH adapter accepts only pinned servers and
inline credentials. The server key is never learned from a connection.
The patched SSH race suite requires cancellation of a stalled handshake
and verifies that closing a previous session cannot clear its replacement.

Local DNS import checks first-match ownership for NetBird names. Android
cases cover exact names, suffixes with and without the apex, list overlap,
unrelated label boundaries, overlapping Wi-Fi scopes, catch-all and opaque
rules, 64 SSIDs and 2,048-entry lists. The protected rule may precede the
provider lists. A conflict rejects the document without rewriting the order.

The managed restart tests distinguish a failed attempt from a successful
Start that lost its controller handoff. The ordinary and race Go streams
must each include six managed start cases. They cover a still-valid grant,
a concurrent stop, changed keys, incomplete or foreign markers, lost storage
and a late result after timeout. Android cases exercise the private marker,
Keystore erasure and acknowledgement after live proof. Keep physical
confirmation of the same provider peer separate from these fixtures.

Direct NetBird permits a 2 to 30 second `direct_ice_timeout_seconds` setting.
Omission preserves eight seconds. This setting belongs to one direct lease.
It cannot enable a direct fallback from a VLESS underlay.
Existing mixed-family private CIDR rules stay pinned to the overlay even
when it is offline. Its IPv4-only adapter refuses IPv6 destinations and
selects an A record from mixed UDP answers without a public fallback.
Peer ICE types,
relay counts and bounded diagnostic continuations distinguish partial
observations from complete checks. No peer address enters hosted fixtures
from a device. Real Cloud, private routes and mobile handover require
separate operator acceptance.

### Local management boundary

The ordinary release test on API 35 checks both command providers for
Binder caller validation and checks that the engine registers only TUN.
This source check cannot observe listeners at runtime. The installed release
must deny a foreign UID and reject shell writes during a local read grant.
Each emulator must also run the transport configuration test that rejects
inbound listeners and external controller settings on both address families.
Only a TUN inbound may appear in the rendered configuration. The enrolled
VPN scenario separately verifies locked policy writes and unchanged state.

### Instrumentation timeouts

An interruption of the main instrumentation phase can include host receipt
intervals for the active method and up to three classes with the largest
total time in completed methods. Values include transport and scheduling
delay. A method active at the deadline need not have caused the timeout.
The driver requires consistent timestamps and the expected test identities
before it prints these intervals. Incomplete phases still fail and do not
contribute successful test results.

### DNS baseline for the network acknowledgement test

The independent test UID sends two DNS queries on separate sockets within
one provider call. It checks the VPN before, between and after the queries.
Both replies must be correct, only one upstream exchange is allowed and
the owner, generation and network epoch must stay fixed. A failed first
query ends the sample. There is no retry, warm-up or deadline extension.
Distinct assertion lines identify the failed phase in sanitized CI output.
The post-handover query still needs a fresh answer before the old TTL ends.

### Explicit DNS dependencies

Android validates declared resolver dependencies before import, assignment
and rendering. A DNS transport may use a proxy whose own first hop needs
resolution. Such a loop is rejected even when only the second member of a
selector or URL test group is cyclic. DNS and outbound tags are separate.
An explicit resolver overrides the route default. An IP address or a
hostname handed to a remote carrier adds no local lookup. This check
does not infer a bootstrap dependency from the default destination for
application DNS queries. It does not add a resolver or contact the network.

### First cellular response after a TLS retry

A successful mandatory HTTPS 204 after the first socket reported EOF
can leave one existing handover check available. The next ordinary tick
may use it from five seconds up to, but excluding, ten seconds after
the first dispatch. The first observation must have reached the same
owner within five seconds. Tests require the same single signed target,
assignment, generation and network epoch, plus both the health backoff
and the shared thirty-second transport limit. The successful response
alone never requests a different proxy or replays an application request.

The network selection suite checks all pairs of transports with the
same handle and link properties. A transport change needs a fresh
native acknowledgement. Metering and validation changes alone still
invalidate the observation while preserving the physical path.

### Recovery after two closed TLS handshakes

The current mandatory internet check distinguishes two observed TLS EOFs
from a single EOF after a family timeout. The distinction expires with the
measurement and is omitted from passive snapshots.

A previously healthy path can request an earlier HTTPS confirmation after
a matching reserve comparison. Admission is limited to a single signed
HTTPS target and the acknowledged network owner. The failed batch remains
visible. IPC freshness includes time asleep. The handler counts time awake
from dispatch, allowing up to two seconds for delivery and four seconds
for comparison. This applies on Wi-Fi handover and after a previously
healthy path on either Wi-Fi or cellular loses both handshakes. The native
owner may acknowledge admission after setting its comparison deadline.
A first cellular handover keeps its original allowance. No confirmation
can borrow a callback from another path or from a different type of
check. Across a capability update on the same physical cellular path,
only the protected deadline can follow an ordinary confirmation. A late
comparison also fences the periodic tick. Only the first fresh,
positive reply for the same batch, policy, network and pending callback can
move that callback earlier. Four full seconds plus one millisecond for
rounding remain after receipt. The five-second probe gap and independent
health backoff still apply. Missing, negative or stale replies preserve the
original deadline. No additional request or timer is allocated. A Wi-Fi handover cannot schedule a competing early confirmation.
If the check would run at or after the ordinary tick it creates no extra
wake. On cellular, dispatch four to five seconds after probe start can
leave the ten-second tick blocked by the delivery allowance. A matching
positive reply may release only an existing tick before that deadline,
with the same comparison window, gap, backoff and 30-second confirmation
limit. The prior 204 must still be recent for that exact owner and target
at dispatch. The earlier deadline belongs solely to the controller tick.
Even after admission, a capability update or a changed assignment cannot
release the general probe deadline. A missing or late reply leaves the
original fence intact. Only a fresh passing batch restores Online. A confirmation
does not restart the VPN or replay application data.

A passive stream hint must leave all four seconds for the native check
inside its 45-second window. A late hint cannot consume the attempt, even
when a background scan owns the pending result. An explicit request is
independent of that passive deadline. The current internet sample exposes
reserveAdmission only for an explicit paired-EOF comparison. Accepted or
declined is the native decision, not a switch or a successful HTTPS check.
A missing, stale or mismatched reply leaves the decision unknown. Neither
the receipt nor its correlation key is included in passive exports.

If the cellular owner has already spent its comparison allowance, a paired
EOF after a recent success on that same target can use an existing controller
tick for one ordinary confirmation. No new timer or native request is created.
The minimum spacing, health backoff and 30-second rate limit still apply.
An admitted comparison retains its full delivery and execution window even
if the cellular Binder call throws. These paths require physical testing
before attributing a recovery to a specific cause.

For a new cellular path, a timeout while waiting for the first required
HTTPS 204 response can use one existing tick after the minimum five-second
gap and before the normal ten-second probe. It must also claim the unused
handover allowance. The owner and signed target must match before and after
the observation and at dispatch. A previous success, a changed target, an
admitted comparison, missing authority or a spent allowance disqualifies
that path. There is no retry of user traffic or relaxation of TLS checks.

[API 37 run 50535216029](https://github.com/nd4y/syn443-android/actions/runs/50535216029)
uploaded its report before cancellation at 90 minutes. The larger job
budget allows cleanup. The instrumentation and network deadlines are unchanged.

### AC19 diagnostic exports

In [main run 50585817338](https://github.com/nd4y/syn443-android/actions/runs/50585817338)
all 11 DiagnosticProjectionTest methods passed on each of API 29, 35 and 37.
The same class passed on a physical API 34 handset with build 202. The test
injects synthetic markers into nested objects, URL paths, service names and
crash details. It checks the ordinary logs response and reads every entry of
the generated diagnostic ZIP. No user logs or credentials enter the fixtures.
Remote delivery and permission to collect data require separate checks.

### TCP requirements for route checks

Every current route check opens a TCP stream. Admission checks every reachable
exit for a plan, including optional checks, V2 profiles and direct wrappers.
The native runner repeats the check before dispatch. The payload protocol is
independent of the carrier. A TCP probe on VLESS over HTTP/3 can use a UDP
hop, but a datagram-only exit cannot serve that probe. The native ordinary
and race reports must contain the three TCP and two address-family tests.
These checks cover configuration errors only. They do not measure live DNS
or establish any transport's availability during a mobile handover.

### Returning to a primary after TLS failures

After a verified TCP reserve has taken over, expiry of the initial 30 seconds
used to put the previous primary's old latency back into contention. The
selector now prefers a fresh reserve for at most one further scan interval.
During that interval a new scheduled scan can reinstate the primary by
observing a complete HTTP 204 response to one GET on the original target.
Both the reserve and primary confirmation require the exact request path,
valid framing, no body and a clean end of the response before the deadline.
An ordinary latency measurement can still use HEAD.
A scan queued before the cooldown ended, a different target, a cancelled
request and HTTP 200 cannot supply that confirmation. The last usable path
remains eligible. Network changes discard the confirmation state.

The race report must include the success and network reset cases in
`TestURLTestReserveTCPStatus` together with a HEAD-only endpoint, an
unexpected body byte, invalid framing, a missing EOF, interim responses
and an escaped request target.

AC12 still requires independent physical measurements. The build 202
single-device rapid sequence recovered after 20 switches, but the longer
campaign stopped during its first return to Wi-Fi after repeated TLS EOF.
That failed series supplies no p95 and does not establish the cause of the EOF.

## Delayed physical interface

A callback may select a physical network before Android can return its
interface index. Retry the same interface lookup with the existing backoff
on both validated and initially unvalidated networks. An absent live read,
a different transport or handle, a portal or a loss of validation blocks
the start. Only callbacks can select a new path. A successful interface
lookup still requires normal policy, VPN and health checks.

The recovery tests cover the capability decision on Wi-Fi and cellular.
The emulator exercises a delayed interface before and during bind, the
unchanged restart budget and policy expiry during the wait. These fixtures
do not determine why a particular emulator lost connectivity after reboot.

## Registration and local sign-out

Each Android image must provide the six instrumentation outcomes in
`DEVICE_UNLINK_REQUIRED`. Exercise a confirmed device revoke, a lost reply,
a new owner arriving with an older cleanup request still pending, and a
returning owner. Signing out removes local keys. Only a successful revoke
response proves server registration withdrawal. An acknowledgement for a
later owner cleanup request does not attest to the outcome for a specific
peer. Neither result confirms that a provider disabled a proxy or that the
broker removed a NetBird peer. Keep these observations in app memory for the
current generation. Do not infer prior registration from an empty session
after restart, or expose the result via the debugging interface.

## Diagnostic archive and explicit route selection

The Android JVM suite checks the signed archive offer against current authority,
the exact reviewed ZIP, the binary header and the original acceptance window.
The shared Android vector contains one synthetic health component. Its exact ZIP
and manifest must also pass the server verifier. The empty framing vector alone
cannot pass the content check. An unknown nested field must be rejected even
when the sender recomputes all hashes. Tests model the data formats only.
No automatic collection or remote archive request is enabled by these checks.
The ordinary offline bundle remains a different format. An actual upload still
requires a current independently established authority, foreground review,
authenticated transport and a matching receipt.

The decision comparator may receive an explicitly eligible direct path.
The managed adaptive proxy catalogue only admits one to four proxy hops.
Test both boundaries independently. A fast static direct probe must never
replace the required evidence for an unavailable chain.

## Instrumentation time budgets

The login controller and operation route share a 600-second process.
Run the four editor and trial UI classes in their own 420-second process.
The phase grew from 29 to 41 cases. An API 37 run reached 40 completions
at 300 seconds with only 3.367 seconds observed on the final case.
This adjustment keeps approximately the original time per case within
the same ten-phase limit.
Both must emit exactly the expected methods without retries or skips.
Require the union of all ten disjoint result sets, including every source
method in its own class. An incomplete phase fails the run. Actual device
deadlines do not change.

## In-app support archive review

The device must have a current online assignment and an authenticated session.
Use the support screen on a validated, unmetered Wi-Fi route. A foreground
lookup requests the device's current authority before reading a signed offer.
A disabled endpoint or expired authority cannot grant permission. The preview
button prepares versions.json and health.json in memory, alongside a manifest.
Verify the displayed values, byte count and SHA-256 against the canonical ZIP.
Only a separate confirmation may submit that same artifact. The operator
cannot use a command to start collection or to bypass either action.

Exercise cancellation before collection, after preview, and on each dispatch
edge. Also replace the physical network, owner, policy and login. Any such
change invalidates the review. Check that an interrupted upload with no receipt
is never reported as successful or silently retried. Verify exact JSON and
binary limits, nonce challenge handling, authorization refresh, and receipt
binding in the identity JVM suite. Require each named transport, HTTP, owner and
screen test to have a real passing outcome. Hosted tests use synthetic data.
No rollout of remote collection or production operator grants is implied.

## Measured route order

Exercise an ordinary chain and an adaptive path independently. The route
card and manual lookup must show the same entry-to-exit order for a fresh
successful check. A selector identifies a choice and is never a proxy hop.
An adaptive commit by itself cannot prove which socket another check used.
For a selector reaching an adaptive group, require the dialled connection
to match that exact selection and the current owner. Require every adjacent
pair to be a declared selector edge. Exercise a sibling with the same terminal,
a skipped selector and duplicate or decreasing native selection tokens on
a recheck of the identical path. Only a newer selection can confirm a new
dial for that group under the same owner. Only the ordered
profile IDs may reach the UI. An older selection, changed group, additional
proxy wrapper, unverified measurement or ambiguous dial must withhold this
attribution. The check outcome and routing decisions remain independent.
The exit node and a country confirmed by an HTTPS check are separate facts.

## Managed replies and process recovery

The native path gate requires 66 ordered results in each Go stream.
Two of them cover the managed response observer. The real router receives
a pipe with TUN metadata and reaches a controlled echo server through SOCKS
and HTTP CONNECT. The server holds its first response during a selection
change. The retired connection must still deliver its data without earning
a response for the replacement. The test repeats this with the same hops,
checks the 60-second boundary and invalidates the network. A second test
covers competing callbacks, failed bindings, saturation and cancellation.
The pipe supplies synthetic TUN input. Physical connectivity needs separate
evidence.

The Android matrix requires the managed controller and route details to
withdraw old observations when the active policy, choice or scope changes.
One credential sequence advances from pending to a version conflict.
Another loses the engine after a setup attempt and reaches expiration.
Both preserve the original device identity. A separate Compose scenario
opens the resource panel twice. One tap requests a measurement, both visits
show the same result and a timeout fails the test without another request.

### Confirmed managed subscription expiry

The ordinary JVM policy and identity suites cover signature purpose, key and
device binding, precise clock bounds, duplicate headers, nonce challenges
and independent policy delivery. Actions also runs
`:core:policy:subscriptionExpiryInteropTest` against a freshly signed Go
specimen under the operation fixture directory. The enrollment OpenAPI
document is checked byte for byte before running the producer.

Each emulator verifies the protected journal and replacement behavior, the
real controller with a local synthetic policy service, the lower clock bound
after permit retirement, and the account screen after a delayed reply and
at double font size. The evidence checker requires all 16 named outcomes
across the three suites. A test from another class cannot replace a missing
result. No real device, provider response or administrative session is
included in these tests.

## DNS ownership when a selected outbound changes

The Android native job requires 19 named outcomes in both the ordinary
and race-enabled runs. The patched DNS tests cover independent and shared
caches, disabled expiry, a pending answer crossing a selector change and a
network reset between route acquisition and dispatch. A retired address
check cannot fall through to a different resolver. An elapsed caller
deadline remains a deadline. An unused sibling stops affecting a cold
selection once the first member is known. Bootstrap and default detours
are checked separately from literal and direct servers.

The group test checks the first usable member, loss of a route and a
return to a previous member between questions. TCP and UDP are independent.
The bridge test uses two loopback CONNECT listeners, one DoH endpoint and
a separate UDP resolver. It counts questions and connections across
unchanged, switched and restored selections, including a round trip
between queries. A lookup on the unrelated server must stay cached.
These checks do not measure carrier recovery or battery use.

The device inventory test invokes the semantic click for exact lookup
after checking the selected owner. It asserts the exact access and search
requests before and after the late result, including that changing the
operator generation discards both the error and the stale receipt.

### First telemetry report during tunnel startup

The first foreground report waits for a completed mandatory probe on the
current engine and physical network and a terminal policy state. A completed
DNS or TLS failure also allows reporting. This gate keeps the initial probe
from consuming the first attempt without a network send. An existing attempt
keeps the original retry spacing and quota, and the stopped worker retains
its separate schedule. The Android regression checks the first admission and
both retry thresholds against a real local queue of 32 events. The emulator
pressure and rollback scenarios still exercise the actual HTTPS exchange.

The narrow invitation test validates the expiry and confirms that removing
the screen releases the composition exactly once. It then invokes the retired
application callback and requires that it cannot copy the invitation again.

### Cancellation during short video export

A cancelled owner waits for Media3 to release the early encoder when the
video lasts up to five seconds. The drain targets twelve seconds from export
startup, with a minimum remaining wait of 1.5 seconds. After that, a stalled
encoder is cancelled once. The longer wait only applies before positive
progress. Neither a late completion nor a codec error delivers an attachment
to the cancelled owner. The tests verify terminal callbacks beyond the old
deadline, unchanged input bytes and removal of private temporary files.
