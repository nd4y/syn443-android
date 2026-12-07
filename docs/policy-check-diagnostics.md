# Activation check diagnostics

An activation deadline alone cannot identify which required check failed.
`status.policyChecks` exposes the last controller-fenced activation batch in RAM.
It retains at most eight positional rows with `index`, fixed `outcome`, `stage`
and `failure` enums. It never retains the check name, target, address, exception
message, certificate or response. A mismatch can be `FAIL` without an exception.
Checks that never started have a null stage and no inherited network failure.
`WORKER_REJECTED` and `WORKER_START_TIMEOUT` distinguish rejected admission
from a queued check that could not start within its budget. Both remain
`UNAVAILABLE`. The worker start marker and cancellation use the same lock.

`lastBatch` includes the observation's monotonic time, intent generation, network
epoch and activation generation. `current` requires the same scope, an active
engine, a nonnegative age of at most30 seconds and no intervening native owner
retirement. Stop, replacement and clock reversal cannot relabel historical
evidence as current. Controller death clears the RAM sample. Reads return copies
and do not schedule probes, change configuration, relax activation, clear failed
snapshot quarantine, extend authorization or reset restart limits.

Only the existing fenced result callback records a batch. Cancelled/stale owner
callbacks still fail their original identity checks before recording. Collection
adds no worker, socket, timer or persistent log. Same-UID access works through
the existing provider; shell access remains debug-only. A diagnostic collection
that already captures `status` includes this bounded snapshot.

Actions must run two required health JVM cases and three Android cases on each
API29/35/37. They cover mixed DNS failure/success/mismatch, cancellation and
deadline attribution, bounded positional output, defensive copies, invalid
input, owner/intent/network/activation changes, stopped engines and stale clocks.
The emulator activation driver captures this snapshot alongside existing worker
counts when setup reports unavailability or a scenario fails. The offline
scenario still requires a verified committed baseline before disconnecting.
Physical reproduction of a failed activation remains required; this feature
does not itself prove a route or diagnose an earlier unsampled failure.

## Optional local activation observation

The existing local operator grant also permits the optional read-only
`policy-activation-status` operation. Shell UID, unlocked-device and grant
expiry checks are unchanged. It accepts no argument or extras. Existing
`auth-status`, ordinary status, archived diagnostics, telemetry and remote
schemas are unchanged; older operators may ignore the optional operation.

The unavailable response contains exactly `schemaVersion: 1` and
`availability: "unavailable"`. A current response adds only `phase` and
`activationState`, and may include `timeoutMs` and `remainingMs`. `phase` is
the actual worker-verified journal phase, never the authentication phase:
`idle`, `prepared`, `applying`, `committed`, `degraded`, `released`,
`rolled_back` or `rejected`.

| activationState | Allowed phase | Relative timing fields |
| --- | --- | --- |
| `prepared_candidate` | `prepared` | `timeoutMs`; no remaining time |
| `applying_current` | `applying` | `timeoutMs`; `remainingMs` from 1 through timeout |
| `applying_expired` | `applying` | `timeoutMs`; `remainingMs` exactly 0 |
| `applying_other_boot` | `applying` | `timeoutMs`; no remaining time |
| `no_pending_activation` | Any non-pending phase | Neither field |
| `unknown` | `prepared` or `applying` | Neither field |

`timeoutMs` is an integer from 30,000 through 120,000 in 1,000ms steps,
derived only from an already verified signed candidate. Remaining time is
an integer bounded by that timeout. Exact expiry is expired. Unknown clocks,
reversed time, inconsistent windows and missing metadata do not invent a
deadline. Unknown phases or changed owners produce the unavailable response.
Reads return fresh closed objects without revisions, hashes, identities,
names, addresses, boot numbers or absolute clocks.

`availability: "current"` means the exact current published owner was observed;
it is not an execution permit or proof that activation checks passed. The
same-boot window describes only the signed apply timer. In particular, an
already expired `applying` transaction can retain `candidateValidated: true`
while its runtime permit is unavailable. This observation distinguishes that
state from a fresh prepared candidate without changing either flag, any
admission, ACK, rollback, quarantine or authorization deadline. No read starts
a probe, worker, policy refresh or native engine.
