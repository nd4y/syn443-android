# Local-trial verification-only mirror

This EDIT-03/11 source slice mirrors the closed Control Plane trial contract;
it does not implement a local VPN experiment. It adds no API, permission, key
issuance/storage, UI, engine invocation, policy activation, provisioning journal,
Keycloak configuration, publication or rollout. AC31 remains open.

The schema and36 synthetic vectors are byte-identical to CP commit
`a5b290d57273d7f046f1216b5df7c78b465f31b5`, also present unchanged in the public
producer pin `515931e8da6486bcd6bc55c50066b7456bd55ef0`. Their SHA-256 digests are
respectively `87ceefb0155ddd78647e6a4ca4b75a6015632bef5f4c59d0aaa5462c826a1211`
and `f7067b3382d74bacedb528e8bfb9b1386b93c7460ac5aa3127cbf222f32fef0e`.
The lock and independent Python check reject changed bytes, hash domains or
missing corpus cases. These are test resources, with no new APK runtime asset.

`VerifiedLocalTrialPermit` reuses unchanged `Policy.signedDocument` for
canonical JSON/base64url and real ES256 verification with exact
`syn443-local-trial+jws` purpose. Audience is `syn443-local-trial`, scope/action
`configuration.local-trial.v1`, and the only completion is `restore_baseline`.
An ordinary policy, configuration preview, support permit or different action
cannot substitute. The new verifier alone additionally prevalidates all1..8
supplied SPKI roots, including unused roots: canonical bounded base64, exact
P-256 parameters and on-curve finite point. It changes no shared helper or
trust configuration and uses only standard JVM primitives.

The current binding is an independently obtained immutable caller value with
no serializer or wire decoder. It binds exact own device/key/service, opaque
authorization, epoch/floor, baseline signed policy revision/envelope/content
hashes, compiled candidate hash and proposal hash. Actual current grant,
baseline provenance, foreground consent and controller/native ownership must
be established by the future caller; this data class cannot establish them.
Baseline/candidate engine content uses existing lowercase64-hex SHA-256;
envelope/proposal/binding/trial hashes retain canonical43-character base64url.
The compiled-byte check stores no bytes and proves only bounded UTF-8/hash
conformance, never compilation, reachability or permission to run those bytes.

Document/JWS/candidate caps are2048/4096/262144 bytes. The signed absolute
creation-to-trial cutoff is a whole30..120 seconds, followed by a whole10..120
second restore reserve. Neither verification nor a later `current` check
recalculates these deadlines. The entire conservative trusted window must be
inside the signature/trial interval. Current test authority must extend
strictly past the trial cutoff; independently current ordinary baseline lease
and device/account authority must both extend strictly past the restoration
cutoff. Equality and either invalid trusted bound fail closed. Reserve time is
not permission to keep running the candidate or revive a revoked baseline.

All verification errors have the fixed `invalid_local_trial` message. Formatting
does not expose binding data. Shape-only internal decoder results remain
untrusted and cannot become an ordinary `AssignmentPermit`. There are no app
call sites or effects; runtime fencing, single use, cancellation/recovery and
actual rollback remain later slices.

## Required hosted evidence

Six `LocalTrialPermitTest` roots check exact byte hashes and all36 shared Go
model outcomes, canonical/purpose/signature separation, full current bindings,
both trusted bounds, fixed reserve, every supplied root, exact candidate byte
and hash domains, malformed/null/duplicate/type and hard byte boundaries.
JaCoCo must cover each of `VerifiedLocalTrialPermit`, its companion and
`LocalTrialBinding` at least90%; no prior gate/floor is reduced.

A seventh required root,
`LocalTrialGoInteropTest.verifiesActualGoTrialSignatureAndRejectsExactCandidateAndTimeSubstitution`,
requires a real Go-produced JWS in the existing hosted conformance owner. That
lane retains the original operation, measurement and status specimens, their
exact `70d64d9fa91885af776a829f18c6826bc4f59f43` pin, checkout and commands.
Trial alone uses a separate `trial-source` checkout at the new public pin above
within the same owner. Both use the same original bounded extraction logic.
The trial tree's two contract files are compared before running and one
test-only Go producer is injected there. Existing CP fixture helpers generate
its P-256 key in RAM and the Go verifier checks the model before emission. Its
closed output contains only the synthetic trial/JWS, public SPKI, public hashes
and clock metadata; no private key or real credentials are written or uploaded.

The fresh exclusive0600 specimen lives under the existing unique runner-local
owner, has an8192-byte cap and must be present. The dedicated Gradle task fails
without its fixture/test; ordinary policy tests exclude that one hosted-only
class. Kotlin verifies the actual Go signature, exact producer and hashes, then
rejects changed candidate, key, lower bound and expiry. Existing cleanup and
original Gradle exit status remain; the file is never packaged or retained.
Five Python tests reject missing/foreign/replaced source outcomes, byte/lock
drift and absent/changed producer/task/cleanup wiring. Local Python/static
passes do not establish compilation or true interoperability; the exact
GitHub Actions run remains required.

Ordinary policy/activation/manifest/Keycloak/engine/UI bytes are unchanged.
Issuer/current-authority API, encrypted trial journal, management-path proof,
native trial/restore and physical acceptance remain unimplemented. This mirror
does not close EDIT-03/11, AC31 or M3.
