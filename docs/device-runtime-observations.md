# Device runtime observations

The optional sender uses the existing technical-telemetry consent and the
identity worker. The notice lists VPN state, application version and coarse
network type, and explains the administrator's view. Disabling consent cancels
both telemetry transports and removes the pending observation. Logout erases
the queue key. No site, endpoint, profile name, user identity or traffic content
is part of this report.

The existing supervisor may submit one observation per60 seconds on an
unmetered physical network and per300 seconds on a metered network. There is
no additional timer, wake lock or network probe. The current native handshake,
controller generation and worker-verified active policy determine the report.
A cached Online string or an unbound engine cannot become positive evidence.
Transport uses one captured physical network and refuses substitution or loss.
Stop, consent withdrawal, session changes and retirement fence late results.

While VPN operation is requested, the controller's `Connecting` phase is
reported as `starting` and `BlockedByPolicy` as `blocked`. The phone shows
working or partially working only when the current engine has confirmed
readiness. A pending stop can therefore show that the engine is still
stopping. If a phase is unfamiliar or evidence is missing, the home screen
shows that it is checking the VPN state. The last server observation retains
its own timestamp when reporting is paused.

A no-backup Keystore/AES-GCM AtomicFile holds one pending body and its per-key
monotonic cursor and next-attempt deadline, in at most4096 encrypted bytes. Retries retain the exact
body and sample time; a different state or a sample at least90 seconds old
reserves a newer sequence before dispatch. The sequence is the larger of the
previous cursor plus one and the conservative server-time sample. It is an
ordering token, not a count or a phone-clock reading. A new proof cannot make
an old sample fresh. Receipt loss leaves the queue intact. Acknowledgment
clears only its exact pending report. Consent withdrawal keeps the cursor and
budget. Attempt deadlines are committed before any dispatch, using the trusted
upper time bound plus the interval; a retry requires the new lower bound to
reach that deadline. Controller death, reboot, clock uncertainty, a lost reply
or toggling consent cannot buy additional radio work. Failure backoffs are
durable too. The RAM elapsed timer is only a cheap admission hint. A new
authority/device/key scope starts its own queue; login never reuses another
scope's pending body or RAM delay.

`POST /v1/device/runtime` uses the existing DPoP session, body hash and nonce
retry. The version 1 body has nine fields and the limit is 1024 bytes.
An empty 204 acknowledges it. An older server backs off for an hour.
Sequence conflicts and rate limits back off for five minutes.
The server keeps one SQL row per device. Its console separately attributes
the report to the client and expires freshness at the earlier of sample and
receipt plus180 seconds. Thus metered or suspended clients can become stale;
there is no guarantee of a final Off report or continuous background delivery.
The activation receipt remains a historical record and is never rewritten.

## Measured selector member

A verified policy response can advertise the singleton headers
`X-SYN443-Telemetry: 1` and `X-SYN443-Runtime-Observation: 2`.
With current user consent, the app can include one confirmed member of the
fixed managed Wi-Fi selector. The native probe must have completed through the
selected member within 60 seconds. Its intent, physical network, activation,
engine and signed configuration must still match the running VPN.

Version 2 adds `selectedRoute` with `selectorIndex`, `memberIndex` and
`observedAtMs`. The indices follow the filtered order of the signed policy's
console outbounds. The measurement describes that selector at the observed
time. It carries no proxy name, endpoint, probe destination or traffic record.

An absent capability, unavailable proof or ambiguous projection uses version 1.
The sensitive section stays in the live attempt. The stored queue retains the
sequence and retry deadline, and the transport rechecks consent and proof
before sending or retrying with a DPoP nonce.

Actions requires the identity wire and queue cases, the Android selector proof
cases and the three-API lifecycle matrix.
The cross-repository check uses protected Control Plane
`2dc3dd7c4324c63eed0f453d9eff2c8bcedb0f7f`. It projects the
Go fixture in Kotlin, then gives the actual Kotlin request bytes to the Go
decoder. The fixture and request live only inside the runner's owned temp
directory. The reports contain named outcomes and the source commit.
The runtime core has an independently checked90% line gate. Actual SQL and
browser cases belong to the shared server contract. Exact-source CI, upgrade,
queue/cancellation and private Xperia USB/Wi-Fi report/readback acceptance
remain pending until recorded; cellular and energy acceptance remain open.

Rollback installs the prior verified APK with the same private development
signer. The additive queue can remain unused. Device key, assignment format,
binding, Stop and policy authority are unchanged by this reporting feature.
