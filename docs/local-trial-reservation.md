# Isolated local-trial replacement reservation

This source component extends the [standalone supervisor](local-trial-components.md).
It is uninstalled: no Login, TunnelService, engine, ordinary recovery, provider or
UI caller is added. EDIT-03/EDIT-11 remain partial and AC31 remains planned.

`LocalTrialReservationStore` uses the existing controller-owned StateStore lock
and AtomicFile. It writes one optional, closed, bounded metadata namespace only
after explicit admission. Construction and absent-state cleanup do not create a
file. StateStore, Checkpoint, ordinary admission and their persisted schema are
unchanged. No policy, configuration, key, device identifier or token is copied.
The hold stores an opaque process/owner, boot, intent generation, fixed monotonic
restore cutoff, local clock sample, dispatch phase and exact recovery checkpoint.

The supervisor first commits its spent trial ID in the separate encrypted
journal, then reserves two available replacement starts. This is not a transaction
across the two files: failure between them may spend the ID without admitting an
effect. It never makes the ID reusable. A hold does not append either future
start to the rolling history. Immediately before candidate or restore dispatch,
the exact owner and current checkpoint are checked and one existing
`Recovery.heavyAdmission` charge is committed/read back in the same AtomicFile
write as its phase. Repeated guards for that dispatch do not charge twice.
Unknown writes fail closed; an admitted but interrupted dispatch is conservatively
charged and never refunded. Filesystem commit cannot be atomic with a native call.

Pre-dispatch candidate admission still requires `plan.canStart`, including two
available observed slots. After its first charge, repeated guards use ongoing
exact plan/owner authority, not that two-unspent-slots predicate. Restore uses
fresh ordinary baseline authority and the original fixed cutoff. A success
callback without an admitted guard cannot report a started/restored engine.
Stop, exact deadline, boot/clock regression, excessive wall/monotonic drift,
intent change, malformed metadata and any outside checkpoint change deny new
dispatch. Authority callbacks execute outside StateStore's lock. The injected
executor must invoke final guards on the owning worker, outside engine/Binder
locks, and must not retire the baseline or dispatch a replacement during prepare.

Release occurs only after outstanding preparation/retirement/restoration has
exited. It removes unspent hold metadata, preserving actual charges, baseline,
intent and unrelated state. Frozen cleanup retains the supervisor slot. An
unknown release blocks the next reservation. A different process/boot can
explicitly abandon metadata only after the supplied owner-exit proof and a fresh
exact metadata comparison. It cannot borrow a ticket, restart the trial or refund
charged history. Existing journal startup separately abandons the consumed ID.
This is local crash/replay resistance, not external anti-rollback protection.

Global exclusion is deliberately still open. Ordinary recovery does not inspect
the optional hold and retains priority. Its checkpoint mutation invalidates the
trial before another charge; the component cannot overspend the shared rolling
limit. The future runtime must serialize all actual replacement owners without
delaying outage recovery. No reservation promises capacity for unknown failures.

## Required hosted evidence

The existing exact identity/emulator gate retains all old roots and adds three
`LocalTrialSupervisorTest` cases and six `LocalTrialReservationStoreTest` cases.
The supervisor now has eleven exact roots; Admission retains six and Journal five,
for 27 component roots. Existing JVM class coverage remains at least 90 percent.
The additional Python negative gate rejects every missing/substituted new
supervisor/store root and forbids installation from another production file.

JVM tests separate reservation from dispatch, ongoing from start authority,
outside drift, uncertain release and dishonest success callbacks. Android tests
use actual StateStore/AtomicFile in disposable directories: no-write ordinary
construction, unused release, one charge per dispatch, ordinary priority, clock
and malformed-state rejection, process/boot abandonment, simultaneous owners,
stale release and main-thread denial. They use reflection only for StateStore's
private constructor and the already-validated numeric storage operation; this
isolates budget persistence and is not proof of signed admission or a runtime
caller. No production test factory or key/policy storage override is introduced.

GitHub Actions compilation/execution, global owner integration, typed native
deadline/retirement, actual restoration and physical acceptance remain required.
No local Android build or device experiment establishes them in this source stage.
