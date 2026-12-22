# Bounded managed route search status

This source-stage M4 slice adds read-only progress to each configured managed
adaptive row in the existing `routeHealth.routes` response. It does not create
route evidence, select paths, authorize traffic, change activation or introduce
an admission budget. At most16 configured groups receive the closed additive
object `search: {state: ...}`. It contains no graph/path/profile IDs, native
scope, receipt, endpoint or proxy credentials. Existing route fields retain
their existing meaning.

| State | Meaning |
| --- | --- |
| `WAITING_CONTEXT` | The current native/policy/route context is unavailable or retired. |
| `SEARCHING` | A bounded owned group check or its selection acknowledgement is pending. |
| `BUDGET_WAIT` | Existing admission limits deferred another check. Continuation remains possible. |
| `SEARCH_INCOMPLETE` | No fresh confirmed selection is available in this projection; coverage is incomplete. |
| `VERIFIED` | A selected native acknowledgement was received and existing route evidence is still `WORKING` in the current live scope. |

`VERIFIED` requires both the coordinator's selected acknowledgement and the
unchanged `RouteEvidence.classify` result. The existing120000ms freshness
boundary, future-sample rejection, scope, desired state and owner readiness
still apply. A verified-but-uncommitted receipt or cached plan cannot produce
that state. Network/native scope changes and retirement remove the projection;
ordinary reset/owner/invalidate clears its RAM state. Failure of one group does
not erase another group's fresh confirmed selection.

The coordinator publishes prepared enum values without initiating diagnostic
I/O. Reading status or recomposing the UI does not call admission or dispatch
commands. The production snapshot clock remains `SystemClock.elapsedRealtime()`;
an internal `readAt` seam exists only for deterministic boundary tests and is
not exposed by the Provider/UI API.

The first slice deliberately does not emit `COMPLETE_NO_CANDIDATE`. Exhausting
one static metadata frontier, skipping a cooling candidate, reaching a64-slot
CPU quantum or consuming a probe budget cannot establish that no usable route
exists. Full negative coverage and all four network-mode
classification remain separate M4 work. The existing independently bounded
selection, quarantine and RAM probe-ledger semantics are unchanged.

The first version required ten Android tests in Actions, six coordinator simulations
and four snapshot/presentation cases. They cover selected acknowledgement,
budget continuation, CPU/exhaustion uncertainty,16 groups, independent failure,
scope/lease/clock retirement, exact TTL boundaries and side-effect-free UI.
All ten cases passed in
[Actions44019011044](https://github.com/nd4y/syn443-android/actions/runs/44019011044)
on exact bdbb7f4ffbed2d0f00265e52ba99a5e62206ed7a, within437 actual outcomes
per API29/35/37 and all8 mandatory jobs. This source result does not establish
managed-chain physical behavior, LTE, battery or full autonomous routing. This
historical result covers version 91 / `0.9.63-route-search-status`; version90 delivery and
its earlier evidence remain separate. No device changes are part of source
preparation.

## Stability of a usable route

The route screen can show that a verified route still works but has been
unstable. It reads the existing adaptive path history only after the native
engine confirms selection for that exact attempt. The current selection must
still have a fresh successful check in the same configuration, VPN instance
and network. Starting a new check never counts as a successful sample.

The assessment uses up to five attributable checks from the last ten minutes.

| Quality | Evidence |
| --- | --- |
| `DEGRADED` | Three failures in the retained window triggered degradation. The path has since passed a check, but recovery is incomplete. |
| `STEADY` | All five attributable checks in the current window succeeded. |
| `INSUFFICIENT` | Neither conclusion is supported, including when no history is available. |

Three consecutive successes or expiry of the degradation mark clear the
warning. Clearing the warning does not make an incomplete window steady.
The sample count ages on read using the original measurement times.
The read-only CLI also accepts older schema v1 reports with three or four
steady samples. It displays the reported count and makes no routing decision.
An authorized reset for this path clears only its advisory history. Its fresh
successful check remains usable, with zero samples for stability. Replacing
the owner or losing fresh route evidence removes the assessment from view.

The optional local ADB read `routes-stability-status` exposes the same assessment
under the existing diagnostics grant. The original `routes-status` response
is unchanged. The assessment never schedules a probe or grants readiness.
It is absent from support archives and telemetry.

## End-to-end application probe duration

An active route with a single HTTP or SSH banner check can show p50 and p95
for its recent successful checks. Each observation measures an application
probe through the concrete path. A managed adaptive path contributes its
native probe duration once the engine confirms selection. Repeated delivery
of the same receipt counts once.

The route details show the sample count alongside both nearest-rank percentiles.
The window uses up to 20 samples from the last 15 minutes and requires at least
two. A changed path starts a new window. A failed or incomplete measurement,
loss of the owner, or a configuration change clears the affected history.
A stale latest measurement hides the distribution. The client reuses scheduled
or manually requested probes and keeps these samples in process memory.
