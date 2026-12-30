# Bounded pending-credential retry and changed-authority recovery

The waiting-credential and sealed-key interrupted-registration paths passed all
eight mandatory jobs at `3c318aaf8523ebd9b2211d5d61ad81d89b92518c`,
[Actions41470728908](https://github.com/nd4y/syn443-android/actions/runs/41470728908),
including API 29, 35 and 37. The provider and physical device require their own
acceptance. Full M2/M3 scope remains incomplete.

The new follow-up keeps pending overlay delivery independent of the long policy
refresh interval. The existing desired-On/eligible-network supervisor path uses
the bounded generation/backoff admission, refreshes an expiring session if needed
and retries the same durable credential operation. A pending response keeps
the ordinary policy interval. A fetch conflict may trigger one earlier signed
policy read for that operation within the existing backoff. An unchanged
assignment returns to regular polling. A conflict during acknowledgement
does not advance the policy read.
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

## Interrupted setup and keyless recovery

The native directory lease serializes local and managed identity changes. The
SDK seals the namespace and public key digest before contacting management.
Ordinary login with the existing keys runs first. Offline construction, server
key discovery and preparation of the registration request can retry while the
original grant is authorized and there has been no dispatch.

Immediately before the first registration RPC the SDK requests synchronous
admission. The owner revalidates the manifest and keys, writes a private
attempt record by synced rename, then reads it back. The record contains a
fixed prefix and the existing 43-character digest. It contains no credential.
A failed write stops dispatch. Another registration on this authentication
context is refused even when the SDK reconnects. A canceled setup call cannot
be sent again by the management client. Ordinary logins keep their own retry
behavior.

After a possible dispatch, the only recovery path is login with the same
sealed keys. Both local and managed owners withhold setup from the SDK, even
if the controller retained a stale or replacement grant. The managed controller
erases pending setup material and reconciles the original operation. A network
failure can retry that login. A definitive server refusal on recovery requires
an administrator to reconcile the peer before issuing a new binding.

After successful Start the native owner checks the manifest, attempt state and
keys again. The local owner commits its registered flag. The managed owner
atomically writes and syncs its separate 43-byte start record. Only a current
live proof with management, signal and an assigned address permits confirmation
and acknowledgement. A failed result write stops automatic retries, including
when the startup deadline expired first. Neither private record is exported.

The live receipt confirms the identity shared by active and candidate
policies. Once it is durable, the worker retires outstanding probes for that
identity before reusing cached launch material. Each signed policy must still
pass its own checks. A second setup grant, proof or acknowledgement is
unnecessary when the same peer moves between the two versions.

The attempt file remains until the owner is retired. A crash between admission
and network transmission can leave an unused grant. A provider response lost
in transit can leave a registered peer. Local storage cannot distinguish these
outcomes. Existing installations without either marker use the older path
until their next successful login or guarded request. A missing record on an
older installation cannot retrospectively prove whether a request was sent.
Provider-side single use and reconciliation remain necessary.

An SDK that loses a registration response can reject its own repeated setup
attempt. The deferred owner backs off and retries with the existing keys
before reporting an unconfirmed enrollment. Re-sealing an unchanged owner
preserves the manifest inode across this handover, so an overlapping
controller read can still verify the same record.

The isolated hosted process test verifies management peer IDs, public keys,
addresses and single usage across a hard stop before the success record.
Acceptance on a real provider must check the peer identity before and after
an interrupted enrollment, key retirement, policy refresh and handover.

## Expiry after an interrupted engine

The controller may outlive the engine while a setup grant expires.
On an eligible supervisor tick it rechecks the signed assignment, stopped
owner, material stamp and durable registration attempt for that specific
SDK namespace. A matching sealed identity can enter keyless reconciliation
locally. An absent marker on a sibling assignment cannot supply evidence.
This step makes no network request and never resends an expired setup key.
Acknowledgement still requires a successful engine start and a current
native identity proof. Policy validity and the existing retry budget apply.
