# NetBird diagnostic lifecycle

Connection to management and signal does not establish peer or private-route
health. An empty roster, stale evidence and an unavailable SDK read must remain
distinct from successful probes.

The local diagnostic cache has its own single publisher at the existing
five-second observation interval. It reads only the exact outbound's local job
state. A stalled SDK roster reader cannot prevent publication of completed,
cancelled or unavailable diagnostic work. Host control reads atomics; it performs
neither an SDK call nor a local diagnostic-state lock.

Explicit checks first publish `preparing`. The SDK roster stage has a local
maximum of ten seconds. A timeout publishes `unavailable` without inventing probe
results. The single admission slot stays occupied until that SDK call actually
returns; timeout never creates another uninterruptible reader. Cancellation and
network-generation changes still fence late snapshots and probes. This deadline
does not restart a VPN, rotate an identity, change relay preference or grant any
network access.

Five native regression cases cover cached progress while the SDK is blocked,
exact outbound ownership, cancellation during a local read, a roster timeout
without replacement workers or late success, and cancellation before a roster
returns. They run with the existing full/race native suites in Actions. These
source changes still require a successful complete matrix and affected physical
acceptance.

A bounded physical test of v35 with the SQL resource catalog reached direct
Cloud management and signal, then failed to observe a fresh terminal diagnostic
within its deadline. Its initial roster was empty. That observation does not
identify the physical cause: command admission, a network-generation change and
an SDK stall remain hypotheses. Intermediate diagnostic snapshots were not
retained by that test driver; the missing evidence is not reconstructed. The
device was restored and its one owned Cloud key/peer automatically retired with
independent baseline checks. The cache dependency described here is a separately
verified source-level risk, not a claim that the physical incident is resolved.

## Cancel a peer check

While a roster lookup or peer check runs, Android shows an action to cancel that job.
The debug CLI exposes the same action as `netbird-cancel --job-id <id>`.
Read `netbird.diagnostics.job_id` from `netbird-status` for the current job.
A pending response acknowledges dispatch. Read the diagnostic state again for the
terminal result. A new job has a fresh ID even on the same network. Older reports
without a job ID still show results. Cancellation signals the local context and
the worker releases its admission slot after it exits.


The two-minute diagnostic deadline begins before the SDK roster is read. Each
peer gets at most 12 seconds inside that same deadline. A late SDK reply carries
no positive reachability or RTT. At the overall deadline the UI receives a
partial report with the completed results and the remaining peers unprobed.
The report stays unchanged if a blocked SDK call returns later. Another batch
can start after all original workers have exited.

A peer result belongs to one diagnostic job and its original VPN instance.
When that instance is replaced or diagnostic access expires during a probe,
the returning worker discards both replies and failures. The cancelled job
cannot advance the cursor into a new peer batch. The worker slot stays
occupied until outstanding SDK calls have returned.

## UI cancellation deadline

The peer screen sends the cancellation on an IO worker and shows the request
state beside the button. A positive pending receipt means dispatch succeeded.
Only the current diagnostic snapshot can report that the check was cancelled.

An independent timer shows an unconfirmed state after two seconds. It does
not start another call. One process-wide slot stays occupied until the actual
provider transaction returns, even when the screen is reopened. Concurrent taps
cannot dispatch the same call again. Late receipts do not override a timeout.
A different job, VPN generation or network epoch invalidates the old receipt.

The Compose test holds an artificial provider call across the two-second
boundary, replaces the job and network, and checks rejection, queued and
cancelled states. It does not establish a device latency bound under concurrent
diagnostics, telemetry, search and handover.

### Network epoch of cached reports (AC16, NB-06)

A network change can keep the same NetBird outbound. On native interface
notification the host retires the cached peer page, its fallback connection
header and the job page before the outbound cancels the old job. Both samplers
capture an epoch before reading and recheck it when publishing. Reports
collected across a change or during overlapping updates are discarded. No
report lock is held while reading the SDK or cancelling the job.

The interface notification also clears both page numbers, their request
receipts and the continuation cursor. This reset applies even if the old
and new rosters both fit in the first window. After resampling, the first
16 peers and the first 16 results of a new job must be visible without any
selection from the old network.

The next scheduled poll may show the previous job as stale history. Its job ID
cannot cancel work in the new network. Only a fresh connection sample can
start the new 30-second control stability interval, even if the entire change
happened between two polls. Sampling cadence, worker counts and retry policy
are unchanged. The native boundary is the interface notification. Delivery on
a physical network switch and live provider roster coverage remain open.
