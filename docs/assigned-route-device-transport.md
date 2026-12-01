# Assigned route device transport

Status: source prepared; exact-head hosted JVM and TLS tests are pending. This
slice does not activate a diagnostic, add a provider/UI caller or complete LOG-07.
It builds on Android 273e485 and the closed Control wire at 673be63.

The public device OpenAPI and reference schema are copied without byte changes
from Control Plane
[`63d9f432`](https://github.com/nd4y/syn443-control-plane/commit/63d9f43200c1e235638fa11f6eadff6bbd5fd992).
Their exact SHA-256 values are pinned in `contracts/lock.json`.
The existing contract check also compares Android's fixed offer/result paths,
1024-byte document and 4096-byte offer bounds, closed command/result/receipt
fields, 1..4 check count and 2048-byte permit bound with those documents.
Focused Python negatives reject wrong hashes, paths, fields and bounds, including
semantic changes with a recomputed lock digest. The scanner exception for the
verified public OpenAPI digest is restricted to its exact lock path, field and
value; negative cases reject applicability outside that one scope.
This is static contract parity. Kotlin execution, Control Plane Go/schema evidence
and joined device delivery remain separate hosted acceptance stages.

AuthProtocol uses the existing enrolled device access token, proof key, nonce,
IdentityScope and bounded HTTP path. Explicit offer polling sends exactly `{}`
to POST `/v1/device/support-route-diagnostic/offer`. Only that path admits an empty
204 response; a 200 response is bounded to 4096 bytes and contains exactly command
and permit. VerifiedAssignedRouteDiagnosticPermit verifies the POLICY root,
purpose, canonical command digest, current device/key and complete trusted time
interval. It grants neither probe execution nor user consent.

The future foreground owner must independently validate current signed policy,
the exact static profile/count/order, completed native projection, session and
foreground ownership. It retains the first explicit choice and same immutable
submission. The supplied dispatch fence is mandatory at post-signing transport
entry, both actual TLS writes, nonce retry and successful readback. This low-level
slice cannot establish that a real screen is resumed or a user clicked Send.

SupportRouteDiagnosticSubmission freezes seven fields: schemaVersion, action,
commandId, requestHash, permitHash, outcome and ordinal checks. Checks carry only
outcome/code from the closed server vocabulary; count is 1..4 and matches the
signed-profile count supplied by the owner. TRUE/FALSE aggregate requires at least
one matching check. It does not infer a profile expression from individual checks.
No name, address, interface, local timestamp or engine request ID enters the body.

POST `/v1/device/support-route-diagnostic/result` binds SHA256 of those exact bytes
in the DPoP request proof. Result and receipt bounds remain 1024 bytes. The six-field
receipt must match action, commandId, requestHash and exact raw result hash;
acceptedAtMs must be within the original signed interval and no later than the
trusted current upper bound. Permit expiry equality denies every dispatch and
readback. Reboot, clock rollback, session replacement and cancelled scopes fail
closed. Neither a successful receipt nor a retry extends that original interval.

Only the existing one DPoP nonce retry is automatic. A transport error returns
uncertainty; a caller may explicitly retry the same retained submission while its
original session, permit and owner remain current. This slice does not persist a
queue, refresh a session, recapture checks, suppress replay across fresh offers or
report a lost reply as stored. Transient body/parsed reply buffers are cleared.

The identity evidence gate requires all 11 named methods in
SupportRouteDiagnosticTransportTest and the additional BoundedHttpTest method
supportRouteDiagnosticFenceStopsBothPathsAtBothActualTlsWriteBoundaries. They use
the existing raw shared command vectors and ephemeral JVM-generated keys. Tests
cover malformed/foreign offers, closed outcomes, immutable bytes, nonce/manual
retry, correlated receipts, revoked owner, session/boot/time change, cancellation
and HTTP refusal. The TLS root verifies zero body writes after revocation at each
write boundary on both fixed paths. Two Python gate tests reject missing/foreign
outcomes and renamed/duplicate/unannotated source methods.

No local Kotlin/Android/Go test, server, device, enrollment or deployment was run.
Hosted compilation/coverage, actual Android foreground orchestration and joined
durable server delivery remain separate acceptance boundaries.
