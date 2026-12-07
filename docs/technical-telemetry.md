# Technical telemetry pilot

After an enrolled user receives a verified policy from a telemetry-enabled
server, the account screen can offer a local opt-in. The consent starts at
the current event sequence. It does not transmit earlier events. Account
logout and opt-out cancel delivery and erase the local queue.

The pilot maps VPN states and selected failure codes to a fixed technical
schema. It does not transmit raw logs, hostnames, addresses, profile names
or credentials. On the identity worker it copies eligible events into an
encrypted, scoped queue of at most 128 entries in a 64 KiB encrypted frame.
Crash and unexpected exit events have the highest retention priority. Network
changes, policy events and VPN permission loss follow. When the queue is full,
it drops the oldest event at the lowest priority, or rejects the incoming
event if the queue holds only higher-priority events. It keeps the surviving
events in capture order.

Before accepting a new sample, the queue drops entries older than seven days
and entries more than five minutes ahead of trusted time. It counts those two
causes and capacity losses separately. The same encrypted write saves the
sample cursor and counts so collection can resume after process death or a
failed preference write without counting the same loss again. Older v1 frames
load with zero counts and no saved sample cursor. The counts stay in the local
queue and are erased on opt-out or logout. Event IDs survive retries.
Only a committed acknowledgement with the exact submitted IDs in order
removes the prefix. An empty success or mismatching acknowledgement leaves
the queue intact.

While the VPN is active, ordinary batches use a five-minute interval on
validated unmetered Wi-Fi. A full queue batch (32 events), an unexpected
native service disconnect, a policy rollback or a recorded loss of VPN
consent can request earlier delivery during the existing supervisor tick.
Attempts stay at least one minute apart. An unacknowledged batch with the
same first event retains its five-minute retry interval across process restarts.
A quota response (HTTP 429) or a busy upload service (HTTP 503) may supply
one decimal Retry-After delay from 1 to 3600 seconds. The controller retains
the unacknowledged batch and stores that deadline with the local consent. An
urgent event and a restarted worker observe the same deadline. A fresh opt-in
starts a new queue. Other account and policy requests keep their own schedules.

The controller records a lost service connection without guessing whether
the process suffered a Java or native crash. The DPoP proof covers the exact bounded batch
and the current device session. Stop or a change of physical route cancels
in-flight work. Delivery failure does not affect route health or VPN intent.

This pilot does not provide full probe metrics, compressed delivery, the
shared traffic budget, analysis or operator
dashboards. Device/server end-to-end acceptance remains separate.

The hosted enrolled rollback scenario enables telemetry for its disposable
test identity. The fixture verifies the actual authenticated request body,
acknowledges its event IDs in order and measures the interval until it sees
the rollback. The emulator must retain its enrollment and return online
through the previous managed route.

## Delivery with the VPN switched off

Opting in schedules one periodic WorkManager request for that local consent.
Android may defer the 15-minute interval. The job runs inside the identity
controller on validated unmetered Wi-Fi. An empty queue and lifecycle ring
require no network. For pending data the controller verifies the existing
device, renews its session if necessary and reads the signed policy and
current telemetry capability before attempting a batch. It never starts the
VPN. An observed change in the stopped VPN generation, consent, physical
network or account cancels the operation. A fresh opt-in receives a separate
schedule. A stopped WorkManager request closes its own transport.

## Managed adaptive reselection

Build 128 records a managed adaptive route change after the native engine
acknowledges replacing its existing selection. Initial selection, the reserve
probe and its commit request produce no reselection event. A duplicate
acknowledgement cannot create another event. The local event retains the
current VPN phase and reason. With telemetry enabled, the encrypted queue
carries the policy revision, numeric algorithm ID 3 and the observed network
mode. The event carries no route, address, group or peer identifier.

## Review a signed diagnostics request

The Diagnostics screen requests a device-scoped technical-counters window
only when the user chooses to check. An authenticated policy GET carries the
diagnostics opt-in header on the selected validated Wi-Fi route. The
controller reads the separate compact JWS against the current committed
assignment and the signed policy in the response. This does not update
configuration, ownership, the policy content hash or VPN state.

The screen shows the category, time remaining and control service. A separate
button records consent in the controller's memory. The current device session,
boot, policy permit and trusted time must still match at acceptance. The
controller binds the review to the screen's private Binder. Closing the
screen, loss of its process, or revoking consent cancels that request.
An expired or stale record cannot block a new review. Source tests use synthetic signatures.

After consent the controller counts up to 4096 new events in seven fixed
categories from its existing typed lifecycle and engine journal entry points.
The count contains no event detail, timestamps, identifiers or destinations.
The screen displays a local snapshot on request. Counts live in RAM and are
discarded on revoke, owner loss, login/assignment replacement or expiry.
The per-event check uses volatile session and permit fences. It does not
reopen the login journal, contact the server or add network probes.

**Prepare to send** ends collection and freezes the seven displayed values.
The user can review the exact counts and recipient, then confirm sending
separately. The transfer uses the selected validated unmetered Wi-Fi underlay
and the current endpoint, session and assignment. Leaving the foreground
closes the live send fence and cancels that request. The app reports delivery
only after verifying the acknowledgment for the window and the exact bytes
sent. A lost reply leaves delivery unconfirmed. There is no background
delivery queue or automatic retry after an ambiguous outcome.
Live device-to-Control Plane delivery and support readback remain to be tested.

### Scoped policy-renewal priority

Only an active routine telemetry upload publishes an optional transport owner.
When ordinary automatic policy refresh is due, the same current login, unchanged
fetch clock, non-applying assignment and active intent must still match before
that owner is withdrawn. Manual, not-due, stale-generation and stopped-intent
calls do not obtain this priority.

Owner removal and transport withdrawal are atomic under the controller fence.
The captured unique scope is canceled in a fresh main-loop turn, outside both
controller monitors. This only closes the existing raw socket and cancels its
future; it does not join a worker, wait for an acknowledgment or retry on main.
The existing identity command retains its slot until actual exit. Later ticks
may admit renewal; withdrawal never fabricates free capacity or a second batch.

Stopped telemetry credential rotation and policy verification are not optional
upload owners and cannot be withdrawn by this path. A lost upload acknowledgment
retains the original encrypted queue and charged retry attempt; cancellation
does not acknowledge data, retire credentials or penalize a proxy. Payload and
telemetry projections remain unchanged.

New active technical telemetry work is also deferred at its actual admission gate
while the current prepared assignment view is `applying`, including batches with
urgent events. This check runs before
collection, cadence updates or charging an upload attempt. The encrypted batch
and retry budget remain intact; ordinary maintenance may send it after the local
assignment leaves that phase. It does not change signed activation deadlines,
credential renewal, stopped delivery, or activation acknowledgments.

An upload already holding the identity actor prevents `beginAssignment` from
being admitted, so it cannot overlap a successfully persisted new apply window.
This exclusion protects `finishAssignment` from a new upload admitted after that
window starts; it does not cancel an existing upload or reserve the actor against
every other maintenance operation. A normal signed-policy regression verifies
routine and urgent deferral through the public maintenance entry and one
acknowledged batch after commit in each case, without a charge or queue change
during application.

The guard uses only the currently published, owner-bound RAM view. It does not
infer an applying phase when that view is absent or stale during process startup,
and adds no disk read or new startup reservation for that case.

This bounded ARC-06 slice adds no worker, periodic timer, wakeup alarm, permission
or route-cap change. It is not the common socket/byte/CPU governor for every
diagnostic, SDK and recovery job. Source regression uses controlled local TLS
and an explicit owner-drain latch; physical, energy and natural-Doze acceptance
remain separate from exact hosted Android outcomes.
