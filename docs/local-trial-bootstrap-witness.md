# Installed bootstrap witness for a local trial

The ordinary device identity worker can capture the installed service projection
under the encrypted bootstrap store lock. Capture uses the committed service
floor and current anchor with an exact signed descriptor. Enrollment retains
the descriptor encrypted in the service's device cache, including when no
admin metadata is present. Records from earlier versions can use an exact
matching admin cache or packaged descriptor. An unsuccessful cache write leaves
the accepted enrollment and committed floor available. A missing floor,
expired artifact, different service or descriptor that cannot prove that floor
yields no evidence. Capture does not advance the floor or rotate the anchor.

The v2 request adds the descriptor revision, canonical payload hash, canonical
four-field anchor hash and ordinary service authority to the existing trial and
baseline identifiers. It contains only their identifiers and digests. The v2
wire fixture is pinned in `contracts/lock.json`. The ordinary device DPoP
signature binds the exact canonical UTF-8 request bytes at
`/v1/device/local-trial/witness`. The caller supplies the current ownership
fence for session, bootstrap and acknowledged baseline. Each send, including
the single allowed nonce retry, and receipt acceptance recheck that fence.

The client accepts HTTP 200 with v2 `witnessId` and `expiresAtMs` in the closed
response. The receipt deadline is bounded by the access lease and signed
descriptor expiry. A fresh conservative clock reading after the final ownership
check must precede that deadline. The addressed device ID uses the v2 limit of 64 characters. The
ordinary device identity and VPN lifecycle remain independent of this operation.
An unavailable endpoint returns no witness and the operation ends.

The mandatory identity JVM cases cover the shared wire, exact signed floor,
device DPoP, immutable retry, ownership losses and invalid receipts. The
Android store fixtures verify read-only capture from packaged and retained
descriptors, ordinary invitation and reopen, and recovery after a cache write
failure. Connecting the trial supervisor
to an authorized device and baseline, and server signing, activation, restore
and physical acceptance remain separate gates.
