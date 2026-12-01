# Signed archive request and owned preview

The preview verifies POLICY and owns the exact local bytes. A private caller
must associate its choice with a real foreground gesture and retain that scope
through every preparation, confirmation and dispatch.

The enrolled lookup sends the exact empty JSON object to
`/v1/device/support-archive/offer`. It verifies a returned POLICY permit against
the current device key and trusted time. The upload uses
`/v1/device/support-archive/upload` with the fixed binary frame, dedicated
media type and 541720-byte ceiling. The existing physical route and session
guards run again at dispatch and readback. A single DPoP nonce challenge can
reuse only the same frame. The canonical receipt must match its full body
digest and original permit window. The temporary transport copy is cleared.

The production screen and full dispatch still require integration and
acceptance of the caller's actual foreground scope.

The fixed action is `diagnostic.archive.upload.v1`. The verifier reuses the
canonical JSON and trusted POLICY-root signature checks from reconnect permits,
but only accepts `syn443-support-archive+jws` and audience
`syn443-support-archive`. A reconnect/status/CONFIG assertion cannot substitute.
The original whole-second command TTL is 60..900 seconds. Command/device/key,
authorization binding, epoch/floor and original request hash must agree; the
entire supplied TrustedTime interval must be inside the permit window. Equality
at expiry fails. Collection, preview and retry cannot start a new TTL.

The wire fixture is unchanged from Control Plane
`3afeecfcf47cb3706496f2554c16bc87e72f2b7d`:
`support-archive-authorization-vectors.json`, SHA-256
`b9ffc2ab55293b955d87dc95184fec16194536b1af07669861741b48b760c47a`.
The later signing-only server commit `0ec3d162b15db7ab0ccc86e5686c6684c22dd48b`
does not change it. Synthetic vectors contain no private signing key or account.

The separate remote projection change supplies `SupportBundleSources.remoteArchive`.
A future coordinator may call it only after an explicit foreground preparation
action. It skips local checks, journal, ready config and events. Preview consumes
the emitted result; immutable owned copies preserve the exact ZIP and exact
`manifest.json` bytes, not a reserialization. The local bundle controller also
closes its temporary emitted result after taking its existing owned payload.
The preview rejects local-only component rows. The server still must validate
the complete ZIP and content with `VerifyRemoteFrame`; this is not a ZIP parser.

`confirm` is a one-shot declaration bound to this preview's permit and bytes.
It takes fresh device/key and TrustedTime inputs, never destinations or client
timestamps. Its nine closed fields are `schemaVersion`, `action`, `commandId`,
`requestHash`, `permitHash`, `decision=approved`, `zipSha256`, `manifestSha256`,
and `archiveBytes`. Command and exact compact-permit hashes use unpadded
base64url SHA-256; ZIP/manifest hashes use lowercase hexadecimal SHA-256.
Closing either preview or confirmation clears owned byte arrays and invalidates
all later reads through either handle. Returned copies belong to their caller;
they cannot be revoked, and the future sender must clear them on cancellation.

Still required: exact current session/boot/foreground Binder and pipe ownership,
bounded monotonic lifetime, explicit preparation and consent screens, invalidation
while work is pending, and dispatch-time checks. The server needs current original
operator grant/incarnation, device authority and epoch/floor checks before and after
reading/verifying input and at storage commit. An accepted signature, a declaration,
or a previously reviewed archive does not supply those checks.

Five pure JVM `SupportArchivePermitTest` roots cover real ephemeral ES256
signatures, purpose/subject/hash binding, closed documents, TTL and trusted-time
boundaries. Five Android `SupportArchivePreviewTest` roots use only synthetic
suppliers and check exact emitted bytes, mutation isolation, single confirmation,
close invalidation, expiry/subject changes and local-only archive rejection.
`tools/check_test_evidence.py` requires every named root and policy-class coverage;
its Python regression rejects missing/foreign outcomes and changed source roots.
Execution belongs to GitHub Actions. No UI, upload or physical acceptance is
claimed by this source stage.

The later [private foreground controller source](support-archive-foreground.md)
adds owned preparation/preview/confirmation and cancellation around these bytes.
Actual production admission, human consent UI and dispatch remain separate gates.
