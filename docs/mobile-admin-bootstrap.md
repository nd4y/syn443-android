# Signed administrative metadata foundation

## Separate access without enrolling the phone

On a signed-out phone select and save a service file authenticated by the
installed root. Include both **controlPanelOrigin** and **adminBootstrap** for
mobile administration. An invitation, an unsaved preview and a portal-only
profile do not offer native sign-in. Saving a service uses the existing setup
checks. Once saved, this separate sign-in does not stop or start a local VPN.

Each selection gets a fresh in-memory handle, including after process restart.
Only the private account reply contains it. The controller checks the signed
selection, service authority, exact floor, retained manifest and expiry under one
trust-store lock. An unfinished write, a retired root or a changed selection
invalidates the source. It cannot install a root or fetch anonymous metadata.
The ordinary device and administrator journals, keys and sessions stay separate.
Authorization still requires Keycloak, proof of possession and current server
permissions. A sign-in option makes no assertion about a user's role.

## Signed descriptor format

Android v83 / `0.9.55-admin-trust` adds optional offline-root-signed
`ServiceDescriptor.adminBootstrap` metadata. Its closed object contains exactly
`issuer`, `clientId`, `audience`, `apiOrigin`, `assuranceAcr`. The issuer accepts
a canonical HTTPS path; the API accepts only a canonical HTTPS origin. The
administrative issuer/API may differ from the device service.

The protocol fixes client `syn443-control-mobile`, audience `syn443-control-api`,
ACR `urn:syn443:loa:2`, scope `openid syn443.control` and callback
`syn443://admin/oauth/callback`. Scope and callback are compiled constants, not
descriptor fields. Present null, empty/incomplete objects, unknown or duplicated
members, unsafe origins and alternate protocol constants are rejected.

Omitted metadata retains the exact old descriptor serialization and signed
vectors. Admin metadata is never projected into device `Bootstrap`, its
serialized bytes or `Identity.bootstrapAuthority`. A signed metadata change must
still advance the whole service descriptor's protected revision/hash floor.
The existing browser entry and its independent server authorization are retained.
Older strict clients reject the new field when present, so publishing enriched
descriptors requires a compatible-client rollout. This source foundation does
not publish or replace a live descriptor.

`BootstrapTrustStore` keeps the signed manifest in a separate encrypted
`AtomicFile` for each accepted service. The existing maximum of 32 committed
service floors bounds cache ownership. Each encrypted file is capped at 8192
bytes; the manifest remains capped at 6144. The AES key is the existing local
Keystore key, with separate namespace/service/domain AAD. The 65 KiB primary
trust journal and its serialized fields are unchanged.

The primary floor is committed before the optional cache is written. An
interrupted or failed cache write preserves a valid device bootstrap and makes
admin metadata unavailable. Reading is worker-only: it requires the exact
committed service/revision/hash, then re-verifies the manifest's current root,
signature and validity and compares the complete device Bootstrap projection.
Missing, corrupt, oversized, stale, retired-root or foreign-service data returns
no metadata. Removing metadata in a newer signed descriptor deletes the old
cache; replay also fails the exact current floor check. Reaccepting the same
current descriptor can repair its cache without changing the device journal.

Three named JVM identity cases cover legacy bytes, unchanged device authority,
signed tampering/revision/expiry and shared Go/Kotlin strict vectors. Three named
Android cases exercise actual encrypted cache persistence, projection/service
isolation, removal/replay, root retirement, expiry, corruption and byte limits.
The retrieval-clock fixture requires an explicit synthetic anchor/profile,
debug build, test namespace and emulator hardware. It changes no device
admission or VPN lease clock and is unavailable on a physical phone.

GitHub Actions requires all six named outcomes as part of the complete
instrumentation inventory on API 29, 35 and 37. The operator session has
its own DPoP key, sign-in flow and control API. Server grants remain
mandatory. Possession of a signed profile grants no access to another device.

The controller limits the prepared browser link and completed read to the
remaining signed service lifetime, including the clock uncertainty at handoff.
If a link is retired, the screen checks the same controller generation and
phase once. It never silently starts a second authorization.

When a configuration contains a decimal or exponent in a raw layer value
or a choice, the reader uses the layer parser and verifies that the complete
projection agrees with the effective document. Integer-only metadata and
final configuration fields keep their original restrictions.

## HTTPS login conformance in Actions

The Android JVM job starts one temporary Keycloak with a memory database on
the hosted Linux runner. Its HTTPS listener is bound only to 127.0.0.1. The
container uses the digest pinned by the control plane. The fixture creates a
fresh realm with a password and OTP flow, an explicit control audience, the
mobile redirect, PKCE S256, DPoP and the mobile authentication context.

The sign-in path uses a loopback HTTPS gateway. It adds a standard Date
when the upstream omits it, as a web gateway would. The client still
requires a trustworthy HTTPS clock. Both TLS hops validate the fixture CA
and the host. A Keycloak confirmation may contain just the bound key
thumbprint or additionally the exact Keycloak marker `kc-jkt-type` with
value `DPoP`. Other markers, mixed bindings, extra keys and mismatched
thumbprints fail at both code exchange and refresh.

The test first verifies that normal platform trust rejects the test issuer.
Only the dedicated test transports trust the ephemeral CA. They retain
hostname verification. The production Android protocol then uses a signed
service, obtains discovery metadata and public keys, validates the callback,
exchanges the code and rotates the token pair using the same proof key.
The test checks the signed subject, audience, method, proof binding and
authentication time. A retired session must fail locally without a request.

The fixture uses the real HTTP login forms through an in-memory client.
Custom Tabs, OS intent delivery, Android Keystore and access grants on a
deployed control plane still need their own checks. No change to a real
identity provider or device is required to run this CI job.

The generated credentials enter the test JVM through stdin. Certificate
files stay in a private tmpfs directory. The container has no log driver.
Only a fixed outcome or a known failure label reaches Actions. The test
classes and the temporary CA are excluded from the app.

## Reading another device with the mobile protocol

A second HTTPS listener runs the pinned Go control API in the same Actions
job, backed by an isolated PostgreSQL container. The test binary uses the
upstream schema and separate application database role. Only the API sees
the private key of its temporary CA. The Android test JVM trusts the two
test roots separately and rejects the API with both system trust and the
issuer root before sending any authorization data.

The fixture creates two approved devices under a separate synthetic account.
The operator has a read grant for one device and a separate read grant for its
template. Eight additional grants cover only that device and template during
the publication exercise. The hidden device never receives an assignment.

## Publishing and restoring a policy over HTTPS

The first two requests list the visible device and open its unassigned card.
The administrator then makes 48 more signed requests before refreshing its
session. It reads the initial state, makes 14 requests per publication, and
reads the linked pair of history entries and current head before restoring.

1. Save a draft for this device with a direct plan and a 30-second activation
   timeout. Select it from the server list, review the proposal and publish.
2. Keep the template and add a device override with a 31-second timeout.
3. Read the selected publication and its predecessor. Compare the effective
   values and their origins. Restore the first timeout as revision three.
   The server retains all versions and the same approval deadline.

Each round negotiates the request version before saving, previewing and
publishing. The mobile protocol reads the saved draft and the current head
again before committing. After each of the six queue admissions the test runs
the production configuration worker once under its separate database role.
A fresh, in-memory test key signs previews. The verifier checks the signed
preview, the recipient, the base revision, the job and the published head.
No phone or external service receives the synthetic policies.

## Delivering to a separate client

After each publication the regular policy publisher issues a device-bound
envelope. A second client in the test JVM has its own disposable P-256 key,
synthetic device session and pinned policy signing root. It fetches the
envelope over HTTPS, verifies the assignment, persists and reloads the
journal in memory and reports the committed revision through the device API.
The server must observe one authenticated fetch and one activation report
per revision, with distinct proofs. The administrator checks the reported
result and the issued and desired revisions on the same device card.

With a failed health check on a copy of the second journal, the client must
return to revision one. It sends no report for this isolated branch. The
test supplies synthetic health outcomes and never starts a VPN engine.

## Withdrawing grants during a live session

The fourth draft targets revision three. After the protocol version is
negotiated, the fixture removes only the permission to write drafts.
The server must refuse this save with HTTP 403 while the original token
is still valid. No additional drafts, receipts or publications may appear.
After the other seven extra grants are removed, the token rotates on the
same DPoP key. The next list must show desired and issued revision three
and an unexpired committed report. The remaining requests check scope.

1. With only the template grant left, the device list must be empty.
2. Reading the previous card by exact ID must return HTTP 403.
3. After the template grant is withdrawn, the list must also return HTTP 403.

All three denials must have exactly the catalog denial response. The test verifies
consumption of the first 53 unique administrator proofs at the API.
The final proof is verified and refused before insertion because the actor
has no active grants. The fixture checks three successful list audit entries,
a valid mobile session, stable device bindings and an unchanged hidden device.

The workflow checks 54 administrator and six device requests and the JVM outcome
independently. A skipped Go case or a missing completion marker fails the
job. A platform browser, hardware key, actual deployment and
on-device VPN still require separate acceptance.
