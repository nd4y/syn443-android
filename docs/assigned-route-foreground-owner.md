# Private foreground assigned-route owner

This source stage joins the existing signed device transport and private native
owner behind explicit Check, Run and Send calls. It does not expose a UI, Provider
method or production command admission. LOG-07 remains partial.

The later [resident attachment stage](assigned-route-resident-owner.md) supplies
these dependencies from the actual existing controller. Its own hosted and UI
limitations are tracked separately from this original private Capture stage.

`AssignedRouteDiagnosticCapture` accepts only a captured session, owned verified
active publication, ready engine and revocable authority fence. It copies the
publication and binds the engine configuration hash. Each effect and readback
rechecks the exact policy/profile, device/key, session, runtime generation,
network epoch, activation, boot, conservative trusted time and foreground pipe.
A backward clock or replacement with identical engine JSON invalidates the
capture through its required identity fence. No code refreshes login, selects a
network, starts a service, restarts an engine or changes ordinary route health.

The future admitted caller must obtain these dependencies from the existing
worker-only `LoginController.captureAssignedRouteDiagnostic`/protected assignment
and ready `LifecycleAccess` ownership, without substituting a staged policy. It
must supply the original physical-route AuthProtocol and a memory-only current
session/assignment fence. This slice deliberately does not widen either current
capture API: a production integration still has to establish that joined proof.
Only the resumed screen may hold the pipe writer. The opaque Run choice and
Preview identities express separate private calls, not proof of user gestures.

Construction, polling and reopening do not fetch or run anything. Check fetches
one offer. Run accepts only that owner's first choice and commits a durable
tombstone before native preparation/start. The existing native lease remains at
most 30 seconds. A completed exact-profile result may outlive that execution
lease only within the original command/session/policy/foreground window. The
request has an independent bounded lifetime of at most 15 minutes. Deadline
equality denies execution, preview, send and receipt readback.

`AssignedRouteAttemptJournal` stores only hashes and retention times, encrypted
with the controller's fixed Android Keystore AES-GCM key in noBackupFilesDir.
Atomic write and exact readback precede any native effect. A failed acknowledgement
or cancellation after writing still consumes the attempt. The same subject and
command cannot be revived by a different request digest or re-signed permit.
Rows live through issuedAt plus the maximum original command TTL (900 seconds),
including when a permit shortens its own expiry. Pruning uses only the trusted
lower bound and rejects a lower-time rollback. There are at most 32 rows; a full
journal denies a new attempt instead of evicting one. Corruption, lost keys and
interrupted existing namespaces fail closed. It is not a pending-work queue or
a journal of results. Clearing app data/re-enrollment is outside this journal's
lifetime; server device/grant/command replay controls remain independent.

One shared worker slot covers fetch, journal, native preparation/readback and
send. Cancellation revokes the owner immediately but does not free that slot
until the blocked operation's actual finally. Native cancellation is scoped to
its handle; late handles are closed. No unrelated runtime is rebound or stopped.
Full signed leaf order/count and the existing `RouteCheckPlans.diagnostic`
validation are required before creating an immutable ordinal-only submission.
No names, targets or local sample timestamps enter its seven-field wire body.

Send accepts only the exact retained Preview. A transport-uncertain response
never appears stored; a later explicit retry uses the same frozen Submission,
without another run, recapture or automatic retry. The core transport still
checks its exact body proof, session, original signed deadline and six-field
receipt. Foreground/owner/session/policy/boot loss clears local outputs and
suppresses late receipts. An expired or closed request cannot resume a Send;
the consumed tombstone stays until its conservative retention boundary.

Ten `AssignedRouteDiagnosticRequestTest` and five `AssignedRouteAttemptJournalTest`
Android source roots are mandatory by exact class/method identity. They cover
explicit actions, unchanged ordinary health, cancellation while journal/native/
HTTP work is blocked, late publication, current authority loss, exact result
projection, native-versus-permit deadlines, immutable explicit retry, encrypted
reopening/tamper/key loss, uncertain commit, bounded capacity, trusted-time
rollback and concurrent owners. A lightweight evidence-checker regression
rejects missing, renamed, duplicated and foreign roots.

Hosted Kotlin/APK compilation and execution on the required emulator matrix
remain pending for this exact source. These tests use real ephemeral POLICY
signatures and AuthProtocol with a synthetic existing-engine stub. They do not
prove a production LoginController-to-native-to-server flow, visible consent,
server persistence/audit, cross-process kill/restart, Keystore hardware behavior
or physical device acceptance. No local Android/Go build, ADB, network, push or
production operation was performed.
