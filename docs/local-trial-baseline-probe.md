# Private native baseline readiness adapter

This source stage composes trial/reservation parent
`656cc4b6e40c7b041ab06fe7ddeb40e35ebaa5a1` with the private assigned-route
capability from pending PR281, exact
`5a16cf1ae3a03a78d158df7af8f64fe78341c9e5`. That dependency was not accepted
when this stage was prepared. This is baseline readiness, not candidate readiness,
an installed experiment, or evidence of restored TUN.

`TunnelService.localTrialBaselineProbe` is an internal worker-only capture with
no production caller. It requires the existing ready engine, original intent,
physical network, epoch, exact committed assigned ticket/envelope and ordinary
lease. It consumes a foreground pipe read descriptor and returns no capability
when the current service/owner is missing. It never binds or starts a service.
The caller must still supply the real current own-device/admin/trial context and
keep the sole pipe writer on the consenting foreground screen. An alive Binder
alone is not foreground or signed authority.

`LocalTrialBaselineProbe` resolves one required whole named profile from the exact
ordinary signed baseline. It rejects altered `Verified` objects, missing/ambiguous
profiles, dynamic selectors/adaptive configurations, and overlays. No endpoint,
check leaf or alternate configuration is accepted from the caller. Preparation
uses the actual `IEngineHost.prepareAssignedRouteCheck` capability. Explicit start
is one attempt, including native busy/refusal, with no automatic retry. The fixed
BOOTTIME deadline is at most30seconds and never beyond the original trial or
ordinary lease. The existing native shared runner preserves its own limits.

Current session/assignment/boot, intent, native/physical owner, foreground and
deadline are rechecked before effects and after readback. Binder/pipe loss,
close, drift and late callbacks revoke only this request. Delayed creation must
close its late handle. Only a completed exact full profile becomes the typed
baseline PASSED/FAILED/UNKNOWN result; running partial samples are suppressed.
Results never enter route health, selection, activation or publication callbacks.
There is no replacement reservation charge, ordinary journal update, lease
renewal, TUN creation/retirement, policy adoption, or supervisor installation.

## Hosted evidence

Ten exact `LocalTrialBaselineProbeTest` roots are additive to the existing emulator
gate on API29/35/37. They use ephemeral real POLICY/trial signatures, real Binder
and foreground pipes, and a fake native request capability for deterministic
late-create/read/start/cancellation cases. Four Python tests validate exact named
outcomes, source inventory, no production caller/effects and unchanged old gates.
Existing assigned-route native Go and Android host-owner tests remain mandatory.
None of these source fixtures claims a joined actual Android native/TUN experiment.
No local Kotlin/Go/Android execution, device use or network request is performed.

## Next safe takeover stage

1. Supply authenticated current own-device trial authority, retained candidate
   bytes and exact foreground consent. Validate/compile bytes separately without
   writing ordinary assigned state. A baseline profile proof cannot establish the
   candidate's management path; that proof requires its own defined typed path.
2. Add a closed owner mode at `TunnelService.reconcile`, `startConnectedEngine`
   and `policyTick`. Ordinary mode must retain its existing AssignmentPermit
   checks. A trial mode needs its own fixed signed deadline and captured original
   generation; it must never borrow or renew through an ordinary hash/lease.
3. Join the durable reservation decision to the one native owner and every
   ordinary/recovery start admission. Preserve outage/Stop priority; the current
   reservation metadata alone does not provide global exclusion. Commit the
   guarded dispatch charge before effect, never precharge unused capacity.
4. Retire the baseline through existing lease revocation, confirmed PID/identity
   lock release and `completeRetirement`; only then start candidate on the same
   owned TUN. Route READY/FAILED and private checks to the typed trial owner, not
   ordinary activation/health/rollback. Deadline, Stop and cancellation must
   immediately revoke native authority even with a blocked worker.
5. Retire candidate before restoration, require fresh exact ordinary baseline
   authority at dispatch, and preserve the original intent/generation. Process
   death abandons trial and unused holds only after old owner exit, keeps charged
   history and never retries candidate. Actual owned-TUN, blocked-start, death,
   Stop/Always-on and restoration hosted tests are still required.

The general testable trial requirement remains open. No acceptance status is
raised by this baseline-only adapter.
