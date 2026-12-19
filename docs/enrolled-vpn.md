# Enrolled native VPN

The account path feeds the real controller and isolated native host through `RuntimePolicies`. It selects either the operator journal or the enrolled journal; it never copies activation history between them. While any login, provisioning, reauthentication or retirement state is active, missing/invalid account policy blocks configuration use and local imports. The original operator configuration remains stored for a later explicit signed-out Connect.

Login and assignment receipt leave VPN Off. An explicit Connect may start with a worker-validated candidate, but the service must durably begin its activation before reading a candidate configuration. A first account assignment starts without an unsigned baseline, after retiring any old owner and admitting the restart budget. Baseline checks for subsequent assignments, bounded candidate timeout, native startup, route checks and last-known-good rollback use the existing TUN supervisor. The published lease is scoped to the account, receipt and activation and expires on conservative monotonic time. A retired or expired native reader cannot be revived by renewal. Policy publication wakes reconciliation, avoiding long blocked-state polling after an asynchronous transition.

Established session/policy requests capture a physical non-VPN Network for DNS and every socket. Periodic fetch is bounded to the signed refresh interval within 30-300 seconds; explicit refresh has a five-second admission floor. No refresh runs over an applying candidate. A transport/server outage retains an authorized offline lease; an authenticated access denial withdraws the view and requires reauthentication. No local configuration fallback follows that denial.
A registered Keycloak user can restart sign-in from NEEDS_REAUTH. Each attempt generates a fresh state, nonce and PKCE verifier and requests prompt=login. The Android Keystore key, original owner, device ID and assignment journal remain bound. The client refuses a different subject or device ID before accepting a session. The user explicitly stops the VPN before opening Keycloak because the expired-policy TUN blocks ordinary browser traffic. Sign-in itself does not stop protection or allow unrestricted direct traffic. The VPN can be connected again after validating the server policy against its previous epoch and revision floors. An old browser callback or activation ticket cannot complete the newer attempt. Expiry, denial and explicit sign-out remain separate operations.

Logout first changes durable intent and clears the runtime permit. Key retirement acknowledgement waits on a bounded worker for both native process absence and owner-lock release. A frozen host is handled by the existing supervisor; a timeout remains visibly incomplete, without claiming SignedOut. Managed overlays remain rejected until account-specific native credentials and their retirement are implemented.

`EnrollmentDriver` lives only in the test APK and delegates ordinary instrumentation to `AndroidJUnitRunner`. An explicit fixture argument selects the emulator-only enrollment flow. The disposable-emulator harness uses an ephemeral loopback TLS issuer/API with generated RSA/EC keys, checks PKCE and DPoP signatures, and returns signed key-bound policies. It invokes the same own-UID controller calls as the callback Activity. Five additional cases require real TUN traffic, controller-death/offline-cache recovery, failed replacement rollback, confirmed-denial blocking and logout with a frozen native host. It is not an external-browser UI test and does not contact production services.

Acceptance requires exact-head Actions on API 29/35/37 and separately scoped physical verification. These source changes alone do not establish physical enrollment, Wi-Fi/LTE handover, restricted-LTE routing, battery, natural Doze or endurance acceptance.

## Rollback permission in diagnostics

Before a server-signed policy starts activation, the VPN diagnostics show whether the current account's working policy has a valid rollback lease for the full signed activation timeout if activation begins now. Confirmation requires the same assignment view and receipt, a currently usable candidate, and the exact last-known-good envelope as the current active permit. The trusted clock's conservative upper bound must remain inside both signed leases through the entire timeout. An independently expiring managed overlay in the fallback leaves rollback permission unconfirmed.

The status belongs to the app's own caller. It is a read-only advisory value and the diagnostic panel reports future Control Plane reachability as unknown. A rollback retains its policy failure in diagnostics while VPN status can return to online. Locally authored experiments, candidate-path reachability and physical AC31 acceptance remain open.

## Lost session refresh while the signed policy is still usable

A transport error can leave the client waiting for the result of an existing
refresh. A 502, 503 or 504 response and a second well-formed DPoP nonce
challenge also qualify for a later poll if the response has no Retry-After
header. These outcomes report UNAVAILABLE. Only a pre-write transport failure
can qualify for the final network-change retry. The exchange still sends at
most two requests. Other 401 responses keep the existing authorization checks.

The signed policy schedule can be longer than the three-minute replay
window. The active supervisor and the visible, stopped screen may retry the
same operation after 30 seconds, subject to the existing single-worker guard.
An interrupted registration, a denied or throttled request, and an unverified
candidate do not qualify. The original deadline, boot, device key and refresh
body remain unchanged. No extra background service or connect request is
scheduled. The existing replay-expiry path still requires a new sign-in.

The two controller cases exercise a dropped reply after server commit while
the next policy refresh is four minutes away. They check request identity,
generation, the stopped-screen and running-service owners, and early retry
rejection. The separate expiry case covers the end of the replay window.
