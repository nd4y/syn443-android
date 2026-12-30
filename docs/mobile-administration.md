# Administration entry

The [native inventory](mobile-admin-native-ui.md) lets a signed-in operator
find users by account ID, choose one account and search or page through
its accessible devices. This needs a server with the user directory action.
An older server can still open the existing device inventory.

The [native editor](native-layered-editor.md) can publish a saved first
configuration for one unassigned device after an explicit preview and
confirmation. Creating the first draft requires the web panel. The shortcut
below is also available for proposals the native editor cannot project.

For devices with at least two published versions, the same editor can
prepare an encrypted local draft from the preceding device overrides.
Confirmation of the draft and publication are separate actions. Restoring
a shared template or changing an access grant requires a different workflow.

An optional `controlPanelOrigin` can be supplied by the owner bootstrap or the
offline-root-signed service descriptor. It must be a canonical HTTPS origin:
no userinfo, path, query, fragment, trailing hostname dot, uppercase authority or
explicit default port 443. Empty/absent metadata provides no button and does not
invent an address from the enrollment API. Existing serialized authority bytes
remain unchanged when the optional field is absent.

A saved service profile can offer a portal before VPN enrollment. If the
profile also carries signed mobile administrator metadata, the operator
can sign in separately to the native screens. A portal-only profile opens
the web console. Neither entry claims an administrative grant. See the
[separate sign-in guide](mobile-admin-bootstrap.md) and
[phone instructions](mobile-admin-native-ui.md).

On an enrolled phone the home screen and its application menu expose
Administration after the current device session receives
a live navigation hint from the server. The controller checks login generation,
session generation, device, owner and a monotonic deadline before returning the
URL. It refreshes the hint at most once a minute while the home screen is visible.
The hint stays in memory. An absent grant, expired session, older server, logout
or process restart hides the entry until the server confirms eligibility. Status
contains only flags, with the URL returned to the app's own UI on explicit click.

The link contains no token, private key, invitation or device credential. The
control console obtains its own Keycloak control-audience session and fresh MFA;
server-side granular ACL remains mandatory. A visible button grants no rights.
A browser session has its own server logout and expiry lifecycle. Both links
share the same foreground authorization and one pending lookup. A separate
native sign-in remains available in the account settings. See the
[device screens](mobile-admin-native-ui.md) for readback and editing scope.

Core tests cover authenticated metadata, canonical URL rejection, authority
binding and legacy omission. Android controller tests cover current generation,
controller restart, absent grant, older servers, rate bounds and immediate logout
fencing on the required emulators. Physical role-gated browser entry and native
administration remain open.
