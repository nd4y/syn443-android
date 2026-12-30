# Android operation outcome reconciliation

This source adds explicit recovery of a possibly sent administrator mutation.
Exact c2a549b9a4ad2609bc69bab3caf54af29899a8e7 passed all8 jobs in
[Actions44012133076](https://github.com/nd4y/syn443-android/actions/runs/44012133076),
including498 JVM cases,337 identity cases,427 unique passing outcomes per
API29/35/37 and53 native roots in ordinary/race runs. All104 required coverage
classes meet90%. Protected integration2ca75cab passed all8 jobs in
resulting-main CI44018639542. The exact v90 APK then passed79 scoped physical
USB/Wi-Fi outcomes, with two real Wi-Fi cycles and native process recovery;
see the [dated checkpoint](non-lte-acceptance-20261117.md). Its presentation and
recovery cases do not establish real native administrator SSO, server MFA/ACL,
publication or live reconciliation. The earlier v89 receipt retains its68-case
historical scope.

## Exact pending operation and explicit recovery

An encrypted pending envelope keeps its original actor, API origin, action,
request ID, version, exact UTF-8 body, body hash and replay metadata. The client
does not replace a version1 operation with version2 bytes. Fresh mutations
explicitly negotiate supported version; only the defined old unsupported-route
responses permit version1 behavior. Authentication, quota, transient, malformed
and nonce failures do not trigger automatic fallback or retry.

The native editor first offers **Узнать результат на сервере**. A matching
version2 `UNKNOWN` observation may arm **Зафиксировать отсутствие операции**.
Sealing requires a separate confirmation bound to the same current pending
operation, document and local CAS. Busy, changed or cancelled state cannot
reuse an old confirmation. Recomposition, back navigation, foreground return
and process recovery never schedule lookup, seal, retry, polling or publication.

Receipts distinguish:

- `UNKNOWN`: no safe conclusion; preserve the exact pending envelope.
- `NO_EFFECT`: the server's version2 atomic absence fence prevents a late
  execution of that exact operation. Only matching current ownership and CAS
  permit local resolution, followed by explicit current state readback.
- `RECORDED`: body-bound historical effect or queue metadata. Queued/running
  results remain pending without automatic polling. Historical `READY` and
  retained preview tickets do not create a fresh review or permit publication.
- `RECORDED_RESULT_UNAVAILABLE`: recorded references remain observations; the
  missing payload is not reconstructed or treated as absence. The UI retains
  local text and offers the full web panel.

Version1 absence stays unknown. Generic HTTP denials, transport failure, nonce
challenges, malformed replies and uncertain delivery never clear pending state
or become proof of no effect. Lookup and seal use a fixed current signed origin
and route, fresh DPoP including the exact outer request hash, and strict
actor/action/request/body/target/effect bindings. A receipt is neither an ACL,
MFA credential, activation report nor permission to publish.

## Deadlines and encrypted owner continuity

Fresh publication retains the original review binding and BOOTTIME deadline.
Admission and actual post-journal HTTP dispatch both enforce it. Expiry after
the pending envelope was committed preserves that envelope without dispatching
late or inventing an acknowledgement. A blocked transport retains its actual
worker ownership until exit; cancelling the caller does not free it early.

The stable `aV2` encrypted editor identity binds service, installation anchor,
ordinary device projection and complete administrative metadata. Signed lease
or floor updates can preserve this local storage owner while invalidating the
old live OAuth/discovery session as required. Current session, root, BOOT,
account and trusted-time checks still apply to every network operation.

Migration accepts only an active legacy owner matching the exact **currently
verified** legacy binding and current actor. It advances local CAS once while
retaining proposal bytes, pending bytes and the existing AES key. Unknown past
floors remain opaque; a stable hash cannot search old owners, restore expired
credentials or revive a session. Closed tombstones retain the existing explicit
new-create rules. This is not a device-key or VPN-identity migration.

## Administrative wire compatibility

The source pin below also covers the invitation controller and the
registration withdrawal receipt. The Actions wrapper installs the two
synthetic test files only in its private source copy. Before Gradle it
produces signed bootstrap and response samples, then validates actual
Kotlin requests after the JVM tests succeed. The first request resolves
only the target owner. A distinct request must carry the resulting grant
and limited expiration. The negative cases add a grant to the read and
send a zero version on inspection. Each Go subtest must run
and pass exactly once. Enrollment requests are independent of editor
outbox reconciliation.

## Mandatory source evidence

The exact root registry adds49 identity JVM outcomes:18 reconciliation codec,
seven authenticated protocol, three real loopback TLS, six version negotiation,
six actual Go conformance, six stable-authority and three socket-cancellation
race cases across seven test classes. It adds29 Android
outcomes: three dispatch-deadline, ten encrypted coordinator, five UI, three
wire, three actual-route/fake-bridge and five encrypted owner-migration cases.
The required floors rise from200/398 to249 identity and427 on each
API29/35/37. No old required root, skip/failure rejection or API is removed.

The third candidate CI actually ran334 identity cases, with333 passing and one
existing `BoundedHttpTest` cancellation race returning `TRANSPORT` where
`CANCELLED` was required. Earlier26 fixture failures were corrected by supplying
valid complete templates without weakening validation or assertions. The
source fix checks Scope cancellation before mapping an `ExecutionException`
cause, so a socket failure cannot overtake an explicit cancel while the cancel
thread has not yet reached `Future.cancel`. The three new actual loopback
socket tests require that ordering, preserve ordinary uncancelled transport
classification and keep both permits/queue limits until real workers retire.
The49-root candidate and this correction passed in the accepted source run
above; the earlier failure is retained as failure evidence. No new production coverage type or
coverage exception is introduced.

Seven new production types join the same90% per-class gate:
`AdminOperationRequest`, `AdminOperationJob`, `AdminOperationReceipt`,
`AdminOperationReconcile`, `AdminOperationIntent`, `AdminOperationOutcome` and
`AdminOperationJobState`. Independent class-presence/coverage and exact
source-name self-tests prevent optional or substituted evidence.

The archive reader admits only the pinned source. A timeout, interrupted
download, temporary DNS error or HTTP 502, 503 or 504 allows up to two
additional attempts. A redirect, certificate error, rejected archive or
contract mismatch stops immediately. `operation_conformance_contract_drift`
means that the producer and Android must agree on six inputs before the Go
fixtures can run. These cover the trial schema and vectors, Control and
Enrollment APIs, the v2 bootstrap witness and the trial delivery API.
When changing a shared contract, update
the exact producer revision here, in the downloader and in
`AdminOperationGoConformanceTest` together. The enrollment policy protocol
uses an additional signed provider expiry receipt. A separate Kotlin task verifies
the Go specimen with the exact key that issued the bound policy.

Actions uses the exact Go source
`c1cff8e3b052c445a72465311f807756b573e259` to regenerate eight original
envelopes and 36 outcomes. It also generates the signed runtime status
specimen with distinct synthetic CONFIG and POLICY roots. Kotlin verifies the
exact POLICY permit, its command binding and its deadline, and rejects CONFIG
substitution. A separate trial specimen carries a signed approval and permit.
Android reads the reviewed trial and the candidate from its own locked vectors
and checks the exact bytes, subject and original deadlines. A separate registration fixture sends the Go status and receipt through
the Kotlin parser. The Go console validator checks the resulting Kotlin
command and rejects an altered confirmation. The fixture uses no live
operator, IdP or database. The bounded fixtures live in the owned direct child of
`RUNNER_TEMP`. The job publishes finite test results and erases the fixtures
when it exits.

The dedicated HTTP route permits a512KiB request and1MiB reply, while the
original operation body remains at most262144 bytes and its canonical outer
proof body remains bounded. Ordinary token, identity and layer HTTP limits are
unchanged. TLS, framing, scoped route, cancellation and real-worker-retirement
tests use only owned loopback fixtures.

For any later physical selection, the deadline, coordinator and owner-migration
classes remain CI-only: they construct isolated authority/storage fixtures.
Only the eleven UI/wire/route cases are pure presentation fakes eligible for
later phone execution after release acceptance. They do not use a real
administrative account, Provider, browser SSO, server or VPN mutation.

Initial device assignment still uses the web panel. Real authenticated mobile
administration, live reconciliation/publication, complete operational behavior
and excluded LTE, energy and endurance gates remain open. This candidate
implements a bounded recovery path, not the full specification.
