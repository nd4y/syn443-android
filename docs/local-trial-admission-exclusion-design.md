# Pending-dispatch ownership before shared admission

Source review of exact parent `247e832c17d69a1ef90f7fc6d34f3d5decf7db3d`
found no complete shared pending-start owner. This stage adds one negative
supervisor fixture and its mandatory hosted gate. It does not implement durable
mutual exclusion or change production recovery. All ordinary paths are unchanged.

## Existing source and the missing proof

`StateStore.adjustCheckpoint` (76-80) serializes ordinary checkpoint updates.
The only production ordinary `Recovery.heavyAdmission` call is in
`TunnelService.reconcile` (1056-1060). `LocalTrialReservationStore` writes its
separate metadata hold and candidate/restoration charges under the same store
lock (reserve40-57, charge90-103), but ordinary admission does not consult it.
Outside checkpoint drift invalidates the ticket; it cannot retract a Boolean
guard that already returned. The existing AtomicFile test
`outsideOrdinaryChargesInvalidateTrialWithoutOverspendOrRefund` proves that
limited property, not exclusion of an in-flight start.

The trial supervisor invokes the final guard in `Prepared.start` (111-120).
The executor may still own queued or blocked work after that guard succeeds and
before a native process exists. `TunnelService.ownerReleased` (1330-1334) proves
only that the native identity lock is currently free. It says nothing about an
untransferred pending start on an app worker. A timer has the same limitation.

`HostFence.reserveStart` (57-65) does reserve one STARTING slot before an ordinary
bind. Its timeouts emit termination effects, never free the slot. However the
service calls it only at `TunnelService`1077, after the durable charge; its token
is not carried by a trial reservation. `HostFence.confirmedExit` (109-115)
accepts a trusted external proof. It cannot infer that a separate trial worker
has aborted. Existing eleven HostFence roots already cover busy/start/stop,
timeout, stale callbacks and confirmed release; this stage does not duplicate them.

Concrete unsafe interleaving:

1. Trial commits candidate charge; its guard returns true; dispatch is pending.
2. Ordinary recovery revokes the durable hold and observes no native PID/lock.
3. Clearing the hold and admitting ordinary work creates another pending start.
4. The old trial worker resumes with the previously returned guard result.

Durable revocation is necessary but not quiescence. Waiting for `Lease.release`
without an installed bounded executor/drain can instead block indefinitely.
Neither workaround is installed here; no synthetic exit/success is introduced.

## Minimum next real integration

One shared pending-start claim must be reserved before a guarded charge and
carried through bind, dispatch and abort/exit. It needs the existing original
intent generation and HostFence/native-session owner, not another VPN or device
identity. Its current claim must be checked at the actual `startConnectedEngine`
dispatch (1289-1318), so a stale Boolean cannot stand in for owned permission.
Trial acquisition must also exclude a pending ordinary start when two rolling
slots happen to remain; capacity alone does not exclude that race.

The current HostFence cannot reserve a replacement while its baseline token is
RUNNING. The missing handoff claim must be distinct from that live-host token:
retain the old owner, revoke/abort the pending claimant when necessary, and
transfer to a new STARTING token only after confirmed old exit. Do not relax
HostFence's IDLE-only admission or call confirmedExit on an un-aborted claimant.
The ordinary `connectionFor` session check already rejects a late bind callback;
the future trial executor must participate in that same owned dispatch path.

All claims and durable budget decisions need one fixed lock order. Disk and
external authority reads must not occur under HostFence/engine locks; native
construction, cancellation and completion must not block the store/actor.
An uncertain write-before-effect keeps the charge, never refunds an unknown
start. Only an executor's explicit dispatch-abort acknowledgment, or actual
transferred host exit plus identity release, can retire that claim.

Stop remains the existing desired-off/new-generation transition and cannot wait
behind trial. Outage recovery may revoke optional trial authority, but must obtain
the real pending-start abort/exit acknowledgment before replacement. Keep the
existing 15-second start and 3-second host-stop watchdog behavior; expiry alone
does not authorize release. On controller death a new process must confirm old
native ownership has exited and abandon trial without retry/refund. Boot, clock,
malformed metadata and stale release must fail closed without creating authority.

The ordinary no-hold admission/checkpoint outcomes must remain equivalent. Shared
owner integration must jointly test ordinary/trial races before/after charge,
blocked bind/start, Stop at each boundary, unknown abort, process/boot recovery
and stale completion. Candidate policy/native takeover is a subsequent separate
requirement; this design never marks a candidate active.

## Evidence boundary

`LocalTrialPendingDispatchTest.admittedPendingStartSurvivesStopAndExpiryUntilExplicitExecutorAbort`
uses a genuine synthetic signed trial and the actual existing supervisor with
a deliberately paused fake executor. It proves that an admitted STARTING request
keeps its reservation after Stop, signed expiry and a late READY callback until
explicit executor abort, and rejects replacement and duplicate cleanup meanwhile.
It is mandatory in the existing identity hosted gate; three Python tests reject
missing/renamed/duplicate evidence and preserve old gates. The existing Companion
coverage floor remains90percent and is not addressed or reduced by this stage.
No local JVM/build/device/network execution is performed. Bounded shared native
admission, real TUN takeover/restoration and full recovery remain open.
