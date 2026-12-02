# Standalone local-trial admission and recovery components

This source stage follows the [verification-only contract](local-trial-contract.md).
It installs no caller, endpoint, Compose control, runtime configuration override or
ordinary-policy hook. EDIT-03/EDIT-11 remain partial and AC31 remains planned.
GitHub Actions must compile and run the component cases before source acceptance.

`LocalTrialAdmission` requires the actual current ordinary `AssignmentPermit`,
`LoginIntent`, `AssignmentState` and `TrustedTime`, plus the already verified
trial and exact compiled candidate bytes. The supplied current admin binding,
foreground/physical/native-owner observations and budget capacity need a future
truthful controller/issuer adapter. They cannot be inferred from a UI admin flag.
No new key, role, trial grant or native permission is minted here.

Admission requires a committed current baseline with active=desired=lastGood and
no staged candidate, exact device/key/service/hash/revision/epoch/floor binding,
ready foreground validated Wi-Fi, 30 seconds of stability and three successful
checks, and capacity for two native starts. The no-overlay first slice rejects
NetBird/credential state. Byte/hash/shape checks do not replace the existing engine
compiler/validator. No compiled candidate bytes are retained or exposed by Plan.

The conservative trusted upper bound, including oscillator drift at each future
time, maps the original signed deadlines to fixed monotonic deadlines. Admission
requires at least 30 seconds left to start/check the trial and 35 seconds reserved
to restore (existing 3-second stop, 15-second start, 12-second checks and 5-second
scheduling allowance). Shorter but cryptographically valid permits are rejected
before effects. The separate [reservation component](local-trial-reservation.md)
atomically holds metadata and records each admitted dispatch in the existing
recovery checkpoint. Global exclusion remains a future runtime responsibility:
ordinary checkpoint changes invalidate its captured hold. The supervisor keeps
its own slot until owned work has really exited.

`LocalTrialPlan.authorizeBaseline` deliberately does not require a live trial
after `trialUntilMs`. It requires a fresh exact ordinary baseline permit, current
original intent and future ordinary/account authority through the original restore
cutoff. Foreground/admin trial consent is unnecessary for ordinary restoration.
Changed policy/session/key/floor or user Stop cannot borrow the historical baseline.
Restoration cannot start with an insufficient remaining reserve and its authority
is revocable at the final dispatch fence. Neither check renews a signed cutoff.

`LocalTrialSupervisor` uses only an injected FIFO serial executor, current snapshot
supplier, journal, reservation port and closed executor. It creates no thread, timer, coroutine scope,
socket, service or background task. Preparation must return an owned handle even
after cancellation, or throw before resources/effects. A delayed preparation keeps
the slot; stale handles are retired without starting. Candidate retirement must
complete before baseline restoration can start. The restoration handle is installed
before scheduling start; cancellation keeps the slot until actual exit. A frozen
cleanup remains busy/unverified rather than permitting overlapping engines. A
future host must pump `tick`, enforce the native hard deadline and bounded process
retirement; this component alone cannot enforce packet expiry.

Explicit completion and failure both return to the baseline. Stop, device revoke,
new ordinary policy and process death have distinct no-restore outcomes. Network
or foreground loss can restore only under a newly checked ordinary baseline
authority; an unavailable Wi-Fi produces an unverified/non-restored result. A new
request cannot be cleared by a stale callback. Missing/corrupt storage or unknown
write outcome never admits a candidate or claims successful restoration.

`LocalTrialJournal` is an independent no-backup AtomicFile/AES-GCM namespace and
AAD/key alias using the existing app storage pattern. Its bounded binary frame
contains only metadata and at most 16 consumed IDs. No raw configuration, policy
envelope, setup key, session token or private signing key is duplicated. The spent
ID is committed/read back before preparation. Live IDs and unresolved owners are
never evicted to make space; clock/boot regressions, stale CAS, missing keys/files
and invalid transitions fail closed. Startup abandons all interrupted phases and
never resumes a candidate. Storage is process-local crash/replay resistance, not
external anti-rollback proof. It never reads/writes the ordinary policy journal,
activation report, VPN intent, local configuration or server publication.

## Required hosted evidence

The existing identity/emulator evidence gate additionally requires all six
`LocalTrialAdmissionTest`, eleven `LocalTrialSupervisorTest`, five actual
AndroidKeyStore/AtomicFile `LocalTrialJournalTest` and six actual StateStore
`LocalTrialReservationStoreTest` roots. Source inventories and
every exact outcome must agree; skipped/duplicate/failed cases remain rejected by
the existing gate. JaCoCo must show at least 90% line coverage for Admission, Plan,
BaselineAuthority and Supervisor/Run/Companion. A test queues adjacent terminal
priorities in both orders and checks the confirmed retired outcome. Prior floors and required roots
are unchanged. `test_local_trial_components.py` checks missing/renamed/extra roots,
wrong modes, low/missing coverage and additive gate preservation.

The emulator store tests use only guarded disposable namespaces and temporary
synthetic metadata. JVM tests sign synthetic ordinary/trial documents in RAM and
use deterministic delayed callbacks without sleeps or external networks.

Still required: real current-authority/own-device compiler+issuance transport,
durable external one-shot/current epoch validation, a typed installed runtime
adapter with native deadline/cleanup/budget integration, candidate management-path
proof before critical network changes, foreground UX and actual TUN restoration
tests. The ordinary physical identity route bypasses VPN and cannot prove the
candidate's path. No physical Xperia/LTE or end-to-end local experiment is claimed.
