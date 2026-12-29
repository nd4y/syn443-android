# Device runtime observations

## Consent

A device sends a basic runtime report only with technical telemetry enabled
on the phone and permission from the policy service. The account screen
explains that administrators see VPN state, application version and a broad
network category. Turning telemetry off cancels both transports, withdraws
any selection permission and clears pending data. Logout erases the queue
key. Site history, endpoint addresses, names, credentials and traffic content
are excluded from the runtime report.

**Выбор маршрута** is a second, independent choice. It starts off even for
an existing participant. The signed policy response must advertise one
`X-SYN443-Telemetry: 1` and one `X-SYN443-Runtime-Observation: 2` header.
Unknown, missing or repeated advertisements never grant this capability.
The account screen first displays the three additional fields. Confirmation
requires a current session and a same-UID action bound to the displayed
enrollment, policy and current consent. Revocation cancels the optional
upload without clearing basic telemetry. A stored choice remains revocable
even if the service no longer advertises the feature.

## Capture

The supervisor uses the existing identity worker and a captured physical
network. There are no extra checks, timers or wake locks. A cached Online
label and an engine without a current policy cannot establish an online
sample. Connecting maps to `starting`, BlockedByPolicy to `blocked` and
unfamiliar phases to `unknown`. The app continues to show an engine
shutdown as pending until it is observed.

Version 1 retains its original nine fields and byte encoding. Version 2
adds only `selectedRoute`. An active, assigned policy must match the signed
publication. The current controller, tunnel, engine, physical network, epoch,
activation and completed native check must still agree. The check must have
succeeded after consent became effective. A changed or conflicting result
cannot stand in for the original measurement. If several selectors qualify,
use the latest measurement and break ties in configuration order.

The two zero-based indices refer to the issued projection used by the
server. A node outside that projection does not occupy a position. Reject
ambiguous identities, unrecognized membership, duplicate fields and aliases.
The chosen member comes from the measured path. A configured default,
an independent URLTest result, an imported local profile and a pending
failover cannot supply a choice. The observation time uses the trusted
lower bound at the check. The trusted upper bound must still put it under
60 seconds old. Missing evidence yields version 1. Losing the owner or
withdrawing consent after sampling stops the version 2 attempt. Recheck
immediately before writing its body, including a nonce retry.

## Transport and storage

`POST /v1/device/runtime` uses the existing DPoP session, body hash and
nonce handling. The request fits in 1024 bytes. Only an empty HTTP 204
acknowledges it. Conflicts and rate limits defer retries for five minutes.
A server without runtime support incurs a one-hour backoff. Reporting errors
do not change the VPN or login state.

The controller reserves at most one attempt per 60 seconds on an unmetered
network and one per 300 seconds on a metered network. Before dispatch it
commits the cursor and next deadline using the trusted upper time bound.
A later attempt must reach that deadline with the new lower bound. The
budget survives reboot, restart, a lost reply and changes to consent.
The RAM timer avoids unnecessary reads. Each authority, device and device
key has its own queue.

An AES-GCM AtomicFile in no-backup storage holds at most 4096 encrypted
bytes. Android Keystore protects the key. A version 1 retry retains the
exact pending body and sample time. A changed fact or a sample at least
90 seconds old reserves a fresh sequence. The sequence is the larger of
the previous cursor plus one and the trusted sample time. A version 2
measurement expires before the shortest possible retry and loses its
owner on restart. Only its cursor and budget reach disk. The original
queue format remains readable after an app rollback.

## Administrator view and acceptance

The server keeps one runtime row per device. The client summary expires
180 seconds after the earlier of sample and receipt. The optional selector
has a separate deadline at most 60 seconds after the earlier of measurement
and receipt. The mobile card matches the issued revision and displays
one-based positions with the measurement time. This describes a checked
path at one instant. Individual traffic flows can take other routes.
Suspension and metering can make both summaries stale. The last activation
receipt is independent. A final Off report is not guaranteed.

Actions requires the runtime wire, queue and cancellation cases on the JVM
and all three Android API levels. The pinned control plane produces the
projection fixture, Kotlin generates a request and Go accepts the original
bytes and rejects a different group member. The identity classes have a
90% line coverage gate. Physical device reporting, readback and energy
measurements need independent evidence. For rollback, install the previous
verified APK with the same signer. The feature leaves device identity,
assignment, VPN intent and Stop handling unchanged.
