# Capability negotiation across APK updates

The APK declares implemented modules; a declaration grants no account rights,
configuration or native-engine ownership. Existing approved enrollments remain
immutable. A separate server publisher re-verifies the signed request, current
account/device authorization and either the fresh OIDC identity or a narrow live
device-session fence before appending a strictly additive capability version.
Deploy the control-plane schema, roles and publisher before this APK.

Adaptive XHTTP multiplexing adds `route.xhttp.xmux.v1`, bringing the
original XMUX declaration to 17 entries with an additive head version
limit of 14 in that release. Present declarations retain their original
request body and version. The signed policy still permits up to 16 required
capabilities. A device accepts an adaptive XMUX policy only after its approved
capability snapshot has been durably recorded. Classic XHTTP assignments
can still use the native XMUX configuration with the existing capability set.

New OIDC and invitation operations start with the 16-capability declaration
accepted by older servers. A repeat login with the registered key can use a
17-capability enrollment when its authenticated OIDC capability read confirms
that same declaration is already approved. Persisted operation bodies retain
their original bytes.

An enrolled device proposes the 17th capability after a successful authenticated
`GET /v1/device/capabilities` returns exactly one
`X-SYN443-Device-Capability-Schema: 18/15` value. A `19/16` response also
enables the HTTPS body proposal. An absent, unknown or duplicated
value limits proposals to the compatible 16 entries. The device can still read
its classic signed policy and recognize an exact already-approved XMUX snapshot.
The header describes the server schema. It gives no approval, changes no
assignment and does not cause the client to declare cellular detection.
Session-only refresh for chat, telemetry and overlay credentials leaves capability
discovery to the normal policy refresh.
While enrollment approval is pending, an exact approval-read denial can precede
ordinary enrollment or policy processing. Only the result of that ordinary
request can authorize the session or provide an assignment.

The key-bound policy GET sends `X-SYN443-Accept-Adaptive-XMux: 1` on ordinary
and diagnostic-window retrieval. An XMUX-capable APK declares support on each
read, so the server can withhold an adaptive XMUX policy after an APK downgrade.
The approved capability snapshot and signed policy continue to govern admission.

The client reads the authenticated capability snapshot and derives a stable
operation ID from its authority, key, device/session generation, current authority
hash and old/new capability hashes. Pending or unknown acknowledgements repeat
the exact body. If approval already committed, the next snapshot reconciles it
without another mutation. An approved response is checked against the expected
hash/version, then the device path reads back the independently published head.
Unknown modules, downgrades, malformed replies and unbound heads fail closed.

The encrypted login payload keeps the capabilities understood by the earlier
APK. The worker stores adaptive XMUX approval in a separate encrypted receipt
bound to the exact credential ciphertext, service authority, device, DPoP key
and session. A missing or mismatched receipt leaves the original credentials
usable and the newer client can recover approval through its normal authenticated
capability query. Previously confirmed availability follows a successfully
rotated session. Reauthentication and retirement fence the previous receipt.

Recording approval preserves identity, intent generation, assignment receipt,
overlay ownership and activation state. Pending approval or temporary server
failure leaves an existing authorized assignment intact. Existing worker
cancellation, lease, single-writer and backoff limits remain authoritative.
Before reinstalling the earlier APK, move the device to a newer signed classic
assignment. The older APK keeps the binding but cannot consume a marked adaptive
XMUX assignment.

Fresh OIDC enrollment can request the independent capability approval after the
specific `capabilities_update_required` conflict and then repeat its original
durable enrollment operation. Visible pending enrollment uses existing bounded
poll admission. An old enrollment body with an unknown acknowledgement is never
rewritten. Only after its bound acknowledgement can the controller persist a new
compatible enrollment operation for a smaller legacy declaration. Manual pairing and cached device
sessions need no new Keycloak login for this additive negotiation.

Actions requires ten new JVM cases, an independent 90% coverage check for the
negotiation core and four controller/Keystore/restart cases on API29/35/37.
These gates do not establish real-server or physical Xperia acceptance. Full
settings provisioning, new-user defaults, key rotation and final M2/M3 acceptance
remain separate requirements.

## Exact response approval

This APK sends a single `X-SYN443-Accept-HTTPS-Body: 1` on authenticated
device capability and policy reads. New enrollments start with 16 names.
A `19/16` capability response permits proposing `route.https-body.v1`
alongside XMUX. The request preserves existing cellular detection approval.
It cannot introduce detection. Independent approval can extend a stored
inventory to 19 names and 16 revisions. Policies still require at most 16
capabilities. Each body check must have its matching signed capability.

A separate encrypted receipt tracks the approval against the current login.
Loss of this receipt requires another authenticated observation before a
body-dependent policy can run. Credentials remain usable. An older APK can
reject the new snapshot even after a compatible assignment replaces the
body-dependent one. Verify rollback compatibility before any downgrade.
Deploy compatible Control Plane readers and migrate the database first.

## Extended NetBird inventory

The identity module has a separate explicit negotiation for an already
enrolled device. Only the capability endpoint receives both extended
inventory and HTTPS body acceptance headers. The server must return
`22/19`. These limits apply to the inventory and its version, while a
signed policy still requires at most 16 capabilities.

The proposal preserves the approved set and adds support for cellular
detection, direct NetBird, VLESS transport and restricted fallback to the
18-name inventory. Repeated attempts against the same authenticated head
derive the same request bytes. A queued proposal is pending. A successful
write requires a fresh authenticated read confirming the expected version,
authority, capability names and digest. An old schema cannot authorize a
smaller replacement.

Routine startup and enrollment do not submit the proposal. An explicit
foreground refresh for a device with a claimed overlay may read an already
approved inventory. The exact set of 22 names and four independent encrypted
receipts bind the extended read to the current session. The old login blob
still contains the legacy declaration. The extended reader rechecks the
session before sending both opt-ins on the device policy GET and after
receiving the response. Diagnostic requests cannot reuse this permission.

A restricted policy must include an approved direct return IPv4 address and
name an existing registered peer. A different namespace cannot trigger
credential issuance during a restricted launch. Normal enrollment and
activation still require their own signed policies and the original key.
