# Private assigned route diagnostic bridge

This source stage connects one verified portable route permit to the existing
private EngineHost capability. It has no UI, provider method, command-fetch API,
automatic invocation or remote result sender. It does not complete LOG-07.

The worker-only `LoginController.captureAssignedRouteDiagnostic` captures the
current registered login fence and exact committed `AssignedPolicyRuntime`
object. A staged candidate, assignment replacement, session rewrite, logout or
cancelled login cannot inherit this authority even when the engine JSON matches.
The capture reads the protected journal off main and Binder. Subsequent authority
checks use its revocable in-memory fence and the original trusted clock window.

`LifecycleAccess` and `TunnelService` only capture an already attached, ready
runtime. The adapter binds generation, network epoch, activation, engine token,
configuration hash and exact static profile through `resolveAssignedRoute`.
Current VPN intent is read on the worker before each effect and after readback;
no StateStore/lifecycle lock is held across Binder or native calls. There is no
service start, rebind, policy refresh or engine restart path. Native host scope
invalidation and its shared bounded runner remain the final execution guards.

`AssignedRouteDiagnosticOwner` owns one immutable authority, one foreground pipe,
one Binder owner and one native request. `prepare` does not start probes. Only its
own opaque `startToken` can request a single start, and the authority can be
claimed once. The token establishes an explicit private call, not a user gesture.
The future foreground coordinator must create/hold the only pipe writer on a
resumed screen, require actual explicit consent and deduplicate the signed command
before creating this owner, retaining the exact offer identity and first choice
within its session. The claim bit belongs to one captured authority, not a global
command-ID registry. Recapturing an authority is not a replay admission API.

The original BOOTTIME deadline is at most 30 seconds and no later than the managed
lease. Its future conservative TrustedTime window must remain strictly before
signed expiry, including drift. Status never extends it. Foreground/owner loss
cancels only this request. Cancellation while create/start/readback is pending
discards late results and closes late handles. The AIDL cancel is already oneway.

All native statuses pass the existing independent closed projection. Running
partial samples are suppressed; completed samples remain local, private, copied
on read and invalidated with their owner. No route health, selector, failover,
ordinary callback, public status or persistent journal receives the result.
The future CP result contract requires a separate explicit Send and only ordinal
outcome/code rows: local profile/leaf names and monotonic timestamps must be
removed by that later contract, not uploaded from this local projection.

Eleven named emulator-source roots cover exact start ownership, immutable completed
readback and unchanged route health; foreground/Binder loss; cancellation during
blocked preparation and start; same-config session/policy invalidation; Stop and
network scope changes around readback; staged assignment denial; strict drift,
deadline equality and backward clocks; malformed native data; old-owner isolation;
main-thread denial and an actual ready-only adapter with no running host. The
existing `LoginJournalTest.diagnosticCounterFenceStopsAtAssignmentRewriteAndAccountRetirement`,
`RouteCheckPlanTest` reference tests and ten `AssignedRouteHostOwnerTest` roots
remain relevant independent guards.

These are required source gates, not executed evidence. Hosted compilation and
API emulator execution, a real foreground user flow, production command admission,
remote result delivery and physical acceptance remain unverified. No local
Android/Go build, device, network or production operation was performed.
