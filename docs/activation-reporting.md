# Report the outcome of managed activation

The encrypted assignment journal records the final commit, degraded commit or
rollback for the exact signed envelope. The existing supervisor tick can send
this observation through the device's authenticated physical transport while VPN
intent is On. Reports contain policy revision, envelope hash, activation
generation, result and selected journal revision. They carry no probe targets,
logs or traffic.

The worker rechecks the current login, signature, time window and durable journal
receipt before dispatch. This reporting path adds no timer, session refresh,
restart or enrollment. Delivery failures do not change the login or VPN state.
An unacknowledged observation has a bounded retry interval. An older server
without the endpoint and a server rejecting a superseded publication end
delivery for that exact envelope. Server retries use a fresh DPoP proof.

Preparing a candidate and receiving a renewal for unchanged execution produce
no new activation report. A subsequent complete successful owned Internet check
may record a new observation for the exact current renewed envelope. It captures
the receipt before dispatch and rejects old results even when config, checks and
activation generation are unchanged. Synthetic health does not create this report.
The worker rechecks the native owner, Stop/network generation, current permission
and signed time before preparation and again at durable commit. Expired, revoked,
stale, applying or rolled-back state cannot acquire a confirmation. Only the
optional report field changes; no native restart, new probe, lease or activation
generation is created. Duplicate or stale observations are quiet and do not affect
VPN availability. Existing bounded delivery runs on a later supervisor tick.
The stored report remains optional, so an older journal is still readable.
Report construction cannot prevent the actual commit or safety rollback.

Two required JVM cases and one required controller case per emulator API cover
the journal boundary, stale or renewed envelopes, bound request body, older
servers, Off, failure isolation and a subsequent rollback report. All builds
and tests run in GitHub Actions. The complete Android-to-panel path still needs
physical acceptance.

Four additional mandatory identity cases and four Android cases cover
renewal observation, stale receipts, current authority, duplicate/degraded state,
durable owner loss, late expiry, prepared permit checks without boot/Binder reads
and existing delivery. Three Python evidence tests
protect these exact names and the actual success-branch connection. Existing
coverage and aggregate floors remain unchanged. Their runtime execution is a
hosted gate; source checks alone do not prove physical acknowledgement.

The existing enrolled native TUN and rollback scenarios also wait for the exact
signed decision over the emulator's loopback TLS transport. The fixture checks
the current envelope hash, session, nonce, ES256 proof and request-body digest.
