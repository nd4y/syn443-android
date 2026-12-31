# Observing recovery from an Android local trial

AC31 remains open. `LocalTrialRestoreCheck` is a JVM component in
`core/recovery`. It answers one question after the trial has ended. Did the
restored ordinary VPN owner pass a fresh batch of required local health checks
before the original restoration deadline? The panel may still be unreachable.

## From review to a single restoration

The controller must pass a separately reviewed trial and independent current
authority to the verifier. The verification key comes from the POLICY trust
set. A CONFIG approval, another device, a replaced grant, a different baseline
or a late signature cannot authorize the trial. The verifier also checks the
exact compiled candidate bytes.

LocalTrialSession connects the verifier, LocalTrialLifecycle and the encrypted
LocalTrialJournal. A worker takes one conservative clock sample and maps both
signed cutoffs to elapsed time on this boot. Every later step consumes that
original window. Each dispatch requires a fresh check of the user intent,
current owner and ordinary baseline. The candidate additionally requires its
own authority, explicit local consent and a successful route preflight.

1. Before retiring the current host, write and read back CANDIDATE_CLAIMED.
   Keep the ordinary policy intact. Fence pending work and wait for confirmed
   host exit and identity release. Verify candidate bytes again at handoff.
2. On management loss, cancellation, network change or timeout, discard the
   candidate. An earlier successful check does not extend the trial. Before
   returning to the baseline, fence the trial owner and consume RESTORE_CLAIMED.
3. Report restoration only after a fresh required health batch. Close the
   exact expected journal phase, so a stale callback cannot close another
   consumer's restore claim. Track the cause of trial termination separately
   from errors during restoration.
4. After process loss on the same boot, only CANDIDATE_CLAIMED may lead to a
   restoration. An unknown dispatch outcome never permits a candidate replay.
   A newer boot, revoked authority, changed intent or expired reserve denies it.

The journal stores one bounded encrypted record in noBackupFilesDir. It rotates
a dedicated Android Keystore key on each transition. A missing or damaged frame
after initialization, ambiguous key rotation or stale ciphertext blocks the
operation. Keep CLOSED until a distinct non-overlapping authorization arrives.
Deleting all application data and Keystore entries together is outside this
local continuity guarantee. No key material or engine configuration is stored
in the record.

## Inputs and ownership

The controller must first fence the candidate, waits for confirmed exit and
native identity release, and separately authorizes the exact ordinary baseline.
The [ordinary dispatch receipt](native-dispatch-owner.md) describes the existing
owner boundary. Create one observation per actual restoration dispatch.

- Supply the new dispatch receipt as `owner`. Use object identity throughout.
  A matching generation number, process ID, configuration hash, pre-trial owner
  or earlier successful sample cannot identify that dispatch.
- Supply the original boot, network epoch and dispatch time. All observations
  use elapsed milliseconds including suspend. `restoreDeadlineMs` is the
  original exclusive `restoreUntilMs` mapped conservatively to this boot,
  shortened for any stricter applicable limit. The caller must already have
  verified the signed local trial, binding and trusted clock as described in
  Control Plane `docs/local-trial-contract.md`. The 240-second upper bound is
  only a sanity check. Never compute a new cutoff by adding time at dispatch.
- Supply the number of required checks from the independently verified ordinary
  baseline. At each observation supply the exact current owner, or null if
  ownership, intent, signed baseline, account, key, authority or network
  validation has been lost. The caller serializes those checks with delivery.

## Observations

1. Deliver the restored host's READY with its own receipt. Only the first
   matching READY can obtain a fresh batch receipt. Use that receipt solely
   to correlate the next local batch for the restored path.
2. Run the existing required checks through that owner. Preserve their original
   order, TLS verification, targets and timeouts. Deliver the complete positional
   results as a private boolean array, or null for cancellation, missing
   measurements, deadline or other incomplete work. No retries may splice
   results from different batches.
3. Pump `abandonIfInvalid` while waiting, including at the exclusive cutoff.
   A true return means this observation just ended without confirmation.
   Call `cancel` on Stop, logout, revocation, policy replacement or owner loss.
   Discard all in-memory state across process death or reboot. No method
   extends the trial, restarts a candidate or schedules an alarm.
4. Treat `STALE` as a foreign or already consumed callback. `UNVERIFIED` means
   the observation was inconclusive. `FAILED` records an actual failed check.
   Only `PASSED` records that this single complete local batch succeeded.
   Recheck current ownership and authority before consuming the result.

The result carries no claim about management reachability, server publication
or policy activation. It cannot grant permission to start an engine or replace
the signed policy. The component accepts no token, configuration, credential,
endpoint or wall clock. The session owns its lifecycle and persistence.

## Receiving a retained trial

An active screen can create a v2 device statement from its confirmed baseline,
current signed service descriptor and independently reviewed intent. Reopen
the installed descriptor with the exact trust anchor and floor at both clock
bounds. A missing, changed or interrupted installation cannot be repaired
by a trial read.

The identity client sends the same canonical statement to the witness,
review and delivery endpoints. Each POST requires its own DPoP proof. A nonce challenge
requires a new proof over unchanged bytes. The receipt is bound to the exact
enrolled session and expires with the earliest applicable authority. Recheck
ownership and time before dispatch, on receipt and after the consumer returns.
The client verifies the independent trial, POLICY signature, candidate bytes
and a restore reserve strictly above 48 seconds. The candidate is borrowed
only for the callback and cleared even on cancellation.

A single-device preview identifies the administrator, proposal, reviewed
recipient and original request. The controller must keep the administrator
session family from preview time. The device checks its own enrollment,
key, service installation and committed signed baseline. The administrator
POST uses a separate proof with fresh MFA and admits one request. A lost
reply cannot be retried automatically by this client.

The device then fetches the compact review. It builds its expected trial
from the local intent and commitments before a single delivery attempt.
Admission and review remain in memory. Server timestamps use milliseconds
while HTTP Date has second precision. If the timestamp falls inside the
trusted interval, the worker can wait for up to one second plus a drift
rounding tick. It checks the original deadlines and ownership at each
step and waits for issuance only after verifying the signature. A frozen
clock, late reply or lost foreground invalidates the operation.

Successful delivery alone cannot start, publish or acknowledge a candidate.

## Controller ownership

The editor keeps the reviewed document, revision, owner and deadline together.
An initial configuration or replay cannot grant an operation. Closing the
screen or consuming the one allowed admission prevents another attempt.
A new login must start a new review even for the same administrator.

The device worker accepts an operation only while idle. It rechecks the
installed discovery record, device session and the exact committed activation
report before lending its proof key. A request may write only while it owns
the child transport. A normal HTTP return closes that child. The parent
operation must still be live when the result reaches the caller.

The service captures the current dispatch and applied network, a committed
assignment and a complete successful batch of real response checks for the
same path. It rejects a pending change, offline-only authority or a different
lease. Storage and link checks run outside the HTTP write guard. Reusing the
same generation after an owner has been retired cannot revive its receipt.

## Management-path verification before a trial

The controller requires a fresh, one-use observation of a signed service
descriptor before it may confirm a trial. The dispatch and reply must refer
to the same owner, attempt, candidate and network. The request is an anonymous
GET with a fixed origin, no redirects, no cookies and no request body.
The verifier checks the signed active assignment, matching last good state,
restart capacity and time left for restoration. It repeats these checks when
ownership changes. Saving the journal consumes part of the available time.

The native bridge can make one anonymous HTTPS request for the service
descriptor. It reserves the same slot as ordinary and assigned checks on an
already started, static managed runtime. It accepts a candidate of at most
262144 bytes and verifies the digest before constructing any outbound.
It permits a single chain of one to four HTTP, SOCKS5, TCP VLESS or
password-authenticated SSH hops with pinned SSH host keys. Both configurations
must use the same local resolver and IPv4 preference. Conditional routes,
alternative egress, additional resolvers and unsupported transports fail
closed. A refusal never retries through the ordinary default route.

The exchange uses the exact service URL supplied by the trusted controller.
It accepts one TLS response with a bounded JOSE body, no authorization or
cookies, and no redirect. A new lease, network change, cancellation, owner
loss or elapsed boot deadline invalidates the response. A failed or blocked
close keeps the reservation until host retirement. These restrictions apply
to the preflight alone and leave existing VPN routing unchanged.

The native response is untrusted until the controller verifies the signature
and the exact installed service identity. Engine API 8 introduced a private Binder
handle to the existing VPN process. The service rechecks the signed baseline,
the live dispatch receipt, the same validated network and the same lease.
The worker may wait up to one second for the first durable budget read.
Three checks can share the same spacing limit. The worker can wait up to
seven seconds for the read-only preview to allow a start. It checks the
owner and original deadline on every wake and the assignment again before
the one durable reservation. It cannot retry a refusal or extend the request.
The native start also expires within one second of the reservation.

A single successful read consumes the reply. Cancellation, client death or a
stale owner discards it. A blocked exchange and its cancellation must both
finish before the engine can admit another check. If native retirement is
uncertain, the reservation lasts until the process exits. Only an emulator
fixture can substitute a transport. A service proof permits the local review
to proceed to confirmation. It cannot authorize a trial on its own, start a
replacement VPN or publish a policy.

## Checking the proposed route

The administrative worker waits at most 2.5 seconds for the login operation
to start and at most 50 seconds in total. The original, possibly shorter
review and token deadlines still apply. The login worker must release the
borrowed identity before a successful result can return. No ticket, proof
key or proposed configuration crosses the administrative mailbox.

The controller compares the committed device and VPN journals. It checks
the current Android VPN permission, the original Connect generation and
the boot marker around blocking reads. The stable intent digest includes
the account context and activation but excludes the current network and
retry counters. The current network and dispatch still have to match for
every effect. Only one handle to a document review can request a witness.
An uncertain result requires a fresh review.

All observed clock intervals must overlap when projected to one elapsed
time. The largest upper bound limits the available time. The review and
delivery requests keep the same verified journal snapshot within each
exchange. The identity module passes its independently verified binding
into the delivery callback. The callback runs the native service check on
the proposed route while the ordinary VPN stays active. It closes the
review without claiming the trial journal or granting confirmation.

## Checking from the phone

A fresh configuration preview for the enrolled phone can show a check
button. The existing VPN has to be healthy on its current network. The
client asks for the exact check-only version set in an authenticated
configuration protocol request. An older installation can omit the
capability. A portal-only administrator, a different recipient and a first
assignment continue through the ordinary editor.

One tap opens a single foreground pipe. Only the editor commitments cross
the private request boundary. The controller reads the current device,
its administration session and the VPN again on the worker.

A check-only reply is one byte. When the installation separately declares
the confirmed mode, the review reply can include two elapsed deadlines.
No route material is included. Only the same live Binder, review, operator
and device may consume the pending offer. A distinct confirmation opens
a second one-use pipe and repeats service eligibility and local authority
checks. The review control cannot submit the confirmation or publish an
edit. Losing the foreground closes both pipes. An accepted handoff is a
request to the service, never a successful connection or proof of recovery.

A confirmed visit can observe the service stage over a same-UID read. The
read requires the original Binder, generation, unlocked phone and active
session. It carries a closed integer code and no route, token or account.
Only the prefix of this visit before the earlier of review expiry and the
restoration cutoff can display progress. It grants no launch or publication
rights. Stop, background and focus loss continue to retire the foreground.

Candidate proof, the return attempt and the mandatory HTTPS checks of the
restored policy are separate stages. A late observation cannot override a
terminal outcome. After recording the native owner, the service checks
identity, intent, lease, the original deadline and one-second freshness
again before dispatching a restored engine. A verified return records the
required probes only. Normal health checks still determine online state.

## A hard stop in the engine process

The native trial constructor accepts the original candidate bytes, their
verified digest and one absolute boot-time deadline. It admits the same
static route shapes as the path check. It builds the TUN and DNS policy
internally and refuses caller-provided engine settings. The Android caller
must authenticate the permit and the device before invoking this boundary.

The constructor checks the dedicated engine process name. A process used
for ordinary connections cannot host a trial. A process reserved for a
trial cannot be reused even when startup fails. Before constructing the
SDK, the engine must arm a process-local kernel timer for the original
deadline, at most 120 seconds away. No renewal is allowed. Revocation is
terminal. The packet guard also checks the lease around I/O and checks
the clock around calls to the platform service.

The timer uses absolute CLOCK_BOOTTIME. Time spent asleep counts against
the deadline. It does not wake the device. A process that is suspended
can receive the signal when the kernel next runs. This mechanism neither
starts a baseline nor proves recovery. The controller must see retirement,
validate its journal and check the restored connection independently.

## Reading the baseline after engine retirement

The login worker can verify an ordinary assignment after its previous
engine exits. It checks the current login generation, binding, activation
receipt, granted VPN permission and the original Connect on both sides
of the durable assignment read. A changed publication, including one
with identical contents, invalidates the read. The returned snapshot
contains only a ticket, public commitments, deadlines and a checkpoint.
It contains no account secret, route document, engine handle or callback.

The ordinary assignment must remain valid beyond the full recovery
deadline. The time check requires overlap between the assignment, the
durable bounds and any current confirmation. It projects the retained
bounds using the same drift allowance as the original clock and keeps
the largest upper bound. An expired trial may still permit rollback.
An invalid ordinary assignment cannot. A snapshot alone cannot start a
tunnel or replace a missing claim, independent owner check or traffic
probe. The controller must revalidate at every handoff.

## Checking authority during the transition

The review hands the service four hashes. They bind the device session,
anchor, descriptor and service floor without retaining the login payload.
On a worker, read the current assignment and match its activation and
login incarnation. Verify the retained bootstrap against the device key,
time bounds and the descriptor on disk. A separate pipe carries the
foreground veto. Closing the writer, sending data or passing the deadline
retires the reader. Keeping that pipe open cannot authorize a start.

Read the controller before and after the protected reads. Compare owner
receipts by reference. A changed receipt cannot stand in for the one that
ran the check. A new network epoch or a closed foreground can cancel the
trial while preserving an independently checked ordinary assignment.
Stop, a new Connect or lost assignment authority bars both paths. Cold
recovery has no foreground grant and may only restore the ordinary VPN.

These checks prepare a new observation for one state transition. They do
not write a trial claim or release an engine on their own. An installation without an explicit launch
capability can offer checks only.

## Verifying the running path

Engine API 10 adds a separate check after the temporary engine reports
READY. The request names the same controller Binder, network observation,
session and candidate digest. It contains no configuration bytes or tag.
The temporary host never grants ordinary management access.

The native check binds the fixed final tag from the rendering to the
concrete default outbound on that engine. It makes a single HTTPS request
through this adapter. The ordinary preflight cannot use the running handle
and a running handle cannot construct a candidate. Cancellation spends
the attempt. Network changes, lease expiry and uncertain retirement
cannot produce a successful proof. The host returns untrusted bytes.
The controller must still verify the signed service descriptor and run
the ordinary recovery checks before reporting a successful restoration.

## Starting a separate engine

API 9 appends a private one-way startTrial call. The same application
UID must supply a valid descriptor, a fresh session, the current interface,
positive generation and network epoch, the compiled candidate and its
lowercase SHA-256 digest. The engine accepts at most 262,144 candidate
bytes. It checks the elapsed deadline and the digest before claiming the
process. Bad input closes the descriptor. Duplicate starts leave the
first process owner in place. The engine clears the received buffer on
rejection, after construction and on worker failure.

Once admitted, the temporary host takes the ordinary engine identity lock
and keeps it until retirement. Its lease can be revoked. A different
physical network requires a return to the controller. No renewal,
ordinary route selection or nested preview is enabled for this session.
The controller remains responsible for authorization, journal readback
and retiring the previous owner before this call.

## Verification still required

`LocalTrialRestoreCheckTest` covers stale and replayed callbacks, owner identity,
cancellation, boot and epoch changes, absent READY, clock regression, the
exclusive deadline, incomplete batches and failed checks. The hosted gates also require a Go-issued compact, shared contract vectors,
lifecycle tests and isolated emulator Keystore and session tests. Reopening
objects exercises durable state without killing a real host process.
During TESTING the approved owner gets one fresh, signed service request.
Only the engine already running the candidate may service it. The controller
checks the actual host, session, platform Binder, network epoch, boot, lease,
candidate digest, live underlay and the remaining restart budget. The
ordinary host and its preflight reply cannot supply this proof.

During the one-second prepaid handoff, the worker can take both platform
observations directly from the path captured by the controller. It checks
the live engine and reads the durable intent before and after each point.
A missing or inconsistent point returns to the ordinary controller for a
fresh observation. The protected session, device key, signed assignment
and trust checks still run. Neither a slow read nor a queued callback can
extend the start deadline. The
controller rechecks the signed response after the transport returns and
clears the response buffer on all paths. A missing proof triggers recovery.
A successful proof records management reachability only. Restoration still
needs its own READY and the mandatory checks on the baseline.

## Ownership across the two engine exits

A controller identity belongs to one generation of the Android service.
The worker checks the durable Connect intent before and after each bounded
main-thread observation. A missing, late or retired observation cannot
authorize an engine. The reviewed foreground pipe remains a separate veto.
The worker consumes the offer before the fresh preflight and checks the
admin operation until the claim is committed. The service validates the actual original host, grant,
baseline and immutable bytes again before writing the candidate claim.

Only a confirmed exit and released identity allow the worker to prepare
one transfer to a new receipt. The transfer expires at the earlier of
the original deadline and one second after the last worker observation.
A wrong owner or an exception consumes the handoff. The byte array is
cleared even if the sender fails. Lack of a reply is an uncertain dispatch.

On cold recovery an unreadable journal, an ambiguous owner, an already
claimed restore or a lost baseline blocks the attempt. Only a fresh or
closed journal is empty. An unchanged candidate claim can yield a session
waiting for retirement. Reading that session starts no network activity,
closes no record and supplies no candidate bytes.

## Service handoff and recovery

The VPN controller reserves a single operation before the confirmed handoff.
It checks the same ordinary dispatch, active policy, generation and network.
The native dispatcher must fence that receipt, confirm process exit and
release the identity lock. A lost callback or a null owner in a worker
snapshot is never proof of exit. Only then can another host take the TUN.
The time limit and the budget for two starts are checked again before the
temporary dispatch. The candidate does not become an ordinary ready VPN.

A foreground loss, deadline, path change or failed signed check retires
the temporary engine. A previous receipt cannot release a new owner. A
serial worker controls journal claims, and pending deliveries close on
cancellation. A disappearing owner during a read can keep independently
verified baseline authority only. It cannot provide temporary authority
or a positive observation for a retired host.

The ordinary restore waits for a physical path and a restart slot. One
durable restore claim precedes the new bind. On READY the service runs
the exact ordered mandatory HTTPS checks on the restored path, with no
synthetic responses. A different receipt, policy, path, lease or stale
response prevents a pass. A fully checked restore gives control back to
normal VPN probes, which must establish health independently.

A running check reserves up to four milliseconds from its UTC allowance
for the normal increase in clock uncertainty. The elapsed deadline and
the original signature bounds still apply at every handoff.

After process loss, an unresolved record blocks ordinary auto-start.
The worker waits for the first local assignment publication or the end
of startup recovery before it reads the ordinary permit. Only an unspent
candidate record can wait. A different boot, expired deadline, changed
generation or changed record prevents that read. Publication alone cannot
authorize a dispatch.

The previous policy can be tried once. The service waits for the selected
physical network and the live system read to agree. A validated path can
proceed immediately. A restricted network that never validates must stay
unchanged and free of a captive portal for three seconds within the same
epoch. This wait never extends the original deadline. A full baseline
probe batch on the restored path remains mandatory.

When manual resumption is required, the worker can retire the exact
blocked claim only after the refusal has been saved. A changed record
remains untouched. This never starts a VPN.

The installation owner still needs to enable the complete server path.
The editor requires a separate explicit confirmation to start the trial.
These component checks do not prove a live handoff, process recovery
or radio transitions on a physical device.
