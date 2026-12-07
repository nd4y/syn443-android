# Capability negotiation across APK updates

The APK declares implemented modules; a declaration grants no account rights,
configuration or native-engine ownership. Existing approved enrollments remain
immutable. A separate server publisher re-verifies the signed request, current
account/device authorization and either the fresh OIDC identity or a narrow live
device-session fence before appending a strictly additive capability version.
Deploy the control-plane schema, roles and publisher before this APK.

Adaptive XHTTP multiplexing adds `route.xhttp.xmux.v1`, bringing the
maximum enrollment and upgrade declaration to 17 entries and the maximum
additive head version to 14. Present declarations retain their original
request body and version. The signed policy still permits up to 16 required
capabilities. A device accepts an adaptive XMUX policy only after its approved
capability snapshot has been durably recorded. Classic XHTTP assignments
can still use the native XMUX configuration with the existing capability set.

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
current-version operation and dispatch it. Manual pairing and cached device
sessions need no new Keycloak login for this additive negotiation.

Actions requires ten new JVM cases, an independent 90% coverage check for the
negotiation core and four controller/Keystore/restart cases on API29/35/37.
These gates do not establish real-server or physical Xperia acceptance. Full
settings provisioning, new-user defaults, key rotation and final M2/M3 acceptance
remain separate requirements.

## Proposed cellular-detection rollout

An APK that reads the signed `network.cellular-detection.v1` policy can opt into
a separate device availability upgrade. Keep the established enrollment,
invitation and same-key Keycloak declarations at 17 during this rollout. The
server must understand an 18-name availability list and revision 15. A signed
policy can still require at most 16 capabilities.

### Server readiness and rollout eligibility

A healthy 17-name capability snapshot has the same format on both server
versions. Propose a single authenticated response header,
`X-SYN443-Device-Capability-Schema: 18/15`, once the migrated database, API
and independent publisher support that schema. Return it with a successful
device policy response. A conditional response may reuse it only with a
previously verified classic policy for the same device and version. Existing
APKs ignore the response header. New APKs treat a missing, repeated, combined
or different value as unknown and continue fetching classic assignments.
The new client can discover readiness during an ordinary policy refresh
without extra requests to old servers.

The readiness hint describes server support. Select a pilot APK or require a
separate, expiring per-device rollout decision from the Control Plane before
proposing availability. The existing capability publisher authorizes the
registered device with its current account, key and session. It automatically
rechecks and approves valid requests. Central selection of which devices may
add this particular capability would require an explicit admission rule in the
publisher. An admin cannot approve availability on a device's behalf through
either current capability endpoint.

### Proposal and reconciliation

Run optional negotiation on the existing idle identity worker. Continue
ordinary policy refresh and preserve the current signed assignment if the
optional operation fails or is queued.

1. Read `GET /v1/device/capabilities` with the current device-bound proof. The
   exact approved 18-name inventory can be recorded immediately. Only the exact
   approved 17-name predecessor may propose adding the detector marker. Let
   existing clients complete 16 to 17 first to keep that historical rollback
   point.
2. Persist the bounded attempt before sending one device-DPoP POST to the
   same endpoint. Bind the immutable request ID, body and predecessor hash to
   the authority, device, key and current session. A nonce retry uses the same
   operation. The publisher rechecks the request, prior hash, grant and live
   session and has at most 180 seconds to approve.
3. Reconcile queued or ambiguous results with a bounded authenticated GET
   during existing refresh activity. Persist the attempt across a restart.
   Do not automatically repeat POST on refresh, rotation or a lost response.
   A deliberately authorized retry must recheck the server head, current
   admission and the previous attempt. Record approval only after an exact
   authenticated head readback.
4. Write and read back the detector receipt for the current protected
   credentials. Leave the legacy credential projection and the version-1 XMUX
   receipt usable. If the write fails, classic policy remains usable and the
   device can reobserve the existing server approval without a second POST.

### Signed activation and recovery

After confirming the compatible APK can read policy with the durable receipt,
an administrator can apply the existing per-device or selected-cohort network
configuration. Only the separately signed, key-bound configure policy with the
detector grant enables runtime selection. An approved inventory or header alone
permits neither network checks nor mode changes.

Reauthentication can create a new bound session from the historical 17-name
declaration after 18 has been approved. If the next marked policy pull returns
the exact authenticated `client_capability_required` conflict, include the
readiness hint while keeping the response free of the policy, ETag and
diagnostic or measurement data. A compatible APK can perform one GET-only
recovery, require the exact approved 18 names, bind a new receipt, then retry the
policy once. Missing readiness, an unapproved head or canceled identity leaves
the assignment untouched. A marked-policy refusal never triggers an upgrade
POST. Before rolling back the APK, commit a newer compatible classic policy
and verify the earlier APK's credential receipt.

Hosted tests should cover the old server and absent or ambiguous hints, exact
17 to 18 and previously approved 18, changed predecessor, lost reply, restart,
session rotation, current grant withdrawal, and partial receipt writes. Include
same-key Keycloak, marked-read recovery, classic rollback and negative cases
where availability alone cannot activate a cellular check. This proposal leaves
network requests, declarations, private rollout selection and runtime behavior
unchanged.
