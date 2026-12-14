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

## Management-path verification before a trial

The controller requires a fresh, one-use observation of a signed service
descriptor before it may confirm a trial. The dispatch and reply must refer
to the same owner, attempt, candidate and network. The request is an anonymous
GET with a fixed origin, no redirects, no cookies and no request body.
The verifier checks the signed active assignment, matching last good state,
restart capacity and time left for restoration. It repeats these checks when
ownership changes. Saving the journal consumes part of the available time.

Only the isolated emulator can construct a transport reply today. The signed
descriptor identifies the service. A production transport still needs to
prove it contacted that service over the candidate path and closed the
test resources. Until then this protocol cannot authorize a live trial.

## Verification still required

`LocalTrialRestoreCheckTest` covers stale and replayed callbacks, owner identity,
cancellation, boot and epoch changes, absent READY, clock regression, the
exclusive deadline, incomplete batches and failed checks. The hosted gates also require a Go-issued compact, shared contract vectors,
lifecycle tests and isolated emulator Keystore and session tests. Reopening
objects exercises durable state without killing a real host process.
Production delivery, foreground review, candidate management-path proof,
native host dispatch, independent deadline enforcement and loss of panel
access on a physical phone still require integration and acceptance.
