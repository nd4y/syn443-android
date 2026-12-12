# Observing recovery from an Android local trial

AC31 remains open. `LocalTrialRestoreCheck` is a JVM component in
`core/recovery`. It answers one question after the trial has ended. Did the
restored ordinary VPN owner pass a fresh batch of required local health checks
before the original restoration deadline? The panel may still be unreachable.

## Inputs and ownership

The future controller first fences the candidate, waits for confirmed exit and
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
endpoint or wall clock. It has no runtime caller or persistence.

## Verification still required

`LocalTrialRestoreCheckTest` covers stale and replayed callbacks, owner identity,
cancellation, boot and epoch changes, absent READY, clock regression, the
exclusive deadline, incomplete batches and failed checks. Hosted JVM execution
is pending. The controller, protected journal, candidate management-path proof,
native dispatch, deadline enforcement, ordinary rollback and a physical
loss-of-panel experiment still require integration and independent acceptance.
