# Bounded pending-credential retry and changed-authority recovery

The waiting-credential and sealed-key interrupted-registration paths passed all
eight mandatory jobs at `3c318aaf8523ebd9b2211d5d61ad81d89b92518c`,
[Actions41470728908](https://github.com/nd4y/syn443-android/actions/runs/41470728908),
including API 29, 35 and 37. The provider and physical device require their own
acceptance. Full M2/M3 scope remains incomplete.

The new follow-up keeps pending overlay delivery independent of the long policy
refresh interval. The existing desired-On/eligible-network supervisor path uses
the bounded generation/backoff admission, refreshes an expiring session if needed
and retries the same durable credential operation without fetching policy again.
There is no additional timer or native restart-budget charge. Logout prevents
admission, and current scope/epoch/queue fences still reject late work. Ordinary
forced policy refresh retains priority. The backoff starts at 5 seconds, increases
up to 60 seconds and admits at most 6 attempts in a 5-minute rolling window.

An ENROLLING identity whose same-reference grant loses security-epoch authority
also erases that grant before a sealed-existing-key probe. It cannot borrow the
old secret, fetch it under new authority or acknowledge registration without the
current private native proof. A different device key/identity still fails before
erasure. This transition does not remove or regenerate SDK keys. Native recovery
continues to require an initialized sealed manifest and matching key evidence.

Two required platform regressions and the 179-case minimum cover these new paths.
The retry case verifies the same operation, no extra policy GET, no duplicate
fetch once material is usable and no admission after logout. The epoch case checks
foreign-key denial before erasure, durable key/cipher erasure, no secret request
and acknowledgment only after current private proof.

## Restart after SDK success

Ownership is sealed before the SDK contacts management. Once SDK Start
succeeds, native code checks the ownership manifest and the public keys again.
It writes a private 43-byte record atomically and syncs its directory. The
record contains only the existing namespace-bound digest of the two public
keys. Older installations without this record retain the previous retry path.
The v1 ownership manifest stays readable across upgrades.

A restart that finds the completed record omits the setup credential even
when the controller has yet to process the registration. The controller erases
the pending credential and recovers the existing identity. A current private
proof still requires the live owner, management and signal connections, and
an assigned address. Only then can it acknowledge the original operation.
No public API exposes the record.

If Start fails before completion, an authorized retry can reuse its pending
grant and the same keys. If Start succeeds but writing the result fails,
the deferred worker stops automatic retries, including when its own deadline
expired first. A process killed between upstream acceptance and durable local
recording can leave the outcome unknown. A local file cannot make that
remote transaction atomic. Provider-side single use, operation reconciliation
and the existing sealed SDK identity remain necessary.

Acceptance on a real provider must check the peer identity before and after
an interrupted enrollment, key retirement, policy refresh and handover.
