# Trusted mobile administrative browser

The administrative entry opens the existing responsive PatternFly control panel
in an AndroidX Custom Tab. The toolbar/navigation colors come from the app, the
tab requests the dark scheme and visible title, and ordinary browser Back/Close
returns to the app. AndroidX Browser is pinned to1.10.0.

The home action `Администрирование` and the matching item in `Приложение`
use the current device session's server-proven discovery grant. They share
a single pending request. A second tap in the same frame has no extra effect. A tap reads the existing same-UID navigation
endpoint off the main thread and directly opens that Custom Tab. Ordinary
accounts without a grant have neither shortcut. The service portal displayed
before device login has its own signed profile and independent browser login.
Collapsed account settings retain a separate native administrator sign-in.
Neither action substitutes for the browser's own authorization.

The home continuation belongs to the current resumed screen and login generation.
Grant loss, generation change, pause or disposal cancels a pending lookup and
suppresses its late result. Only one lookup is pending at a time; denial or a
missing browser produces one error and requires another explicit tap. The final
launch checks the actual Activity lifecycle again. The provider also checks the
current owner, device, session and monotonic grant expiry; stale offline discovery
cannot supply a target. Existing discovery polling and native login are unchanged.

Navigation is derived from the trusted bootstrap control origin and current
device under the same command lock as the generation, session, owner, device
and discovery-expiry checks. The exact URL is `https://control.example.invalid/`
with a `device=` fragment containing the canonical current device identifier.
The fragment is navigation metadata, not an access grant. The existing BFF binds
it through login/callback and loads the card under its normal server ACL.

Both the origin and complete target are checked. Paths, queries, userinfo,
encoded/injected fragments, noncanonical device identifiers and stale/cancelled
discovery cannot produce a launch target. The browser owns its independent
Keycloak/BFF session and MFA. The app passes no device credential or HTTP headers
and creates no new OAuth client, WebView or JavaScript bridge. A missing browser
produces the existing finite launch error.

Actions requires four new intent/URL cases, the new prequeue-cancellation case
and the existing current-generation administrative-entry case. The v82 API 29/35/37
matrix required 284 unique actual outcomes without failures or skips. The
[signed admin metadata foundation](mobile-admin-bootstrap.md) raises the current
gate to 287 and adds separate trust outcomes. These browser tests
inspect intents and scoped discovery; they do not establish actual browser
rendering, Keycloak authentication or a live administrative card. Those remain
physical acceptance steps.

The home and menu entries share three `AdminPanelEntryTest` Compose outcomes and
`LoginControllerTest.expiredAdministrativeGrantCannotLaunchOfflineOrSurviveExplicitDenial`
to that mandatory API29/35/37 inventory. They cover the actual button-to-Custom-Tab
intent and separate native callback, absent/revoked/foreign/paused/disposed scope,
duplicate taps, denied targets, missing browsers and expired cached discovery.
The fixtures intercept the browser intent; actual responsive panel rendering and
the browser's independent Keycloak/BFF session remain separate acceptance steps.

This implements the browser entry described by MOB-03. Native quick screens in
MOB-02/04/05, full local configuration editing/publishing, one-hand workflow and
the remaining M3 scope remain mandatory and are not completed by a browser link.

## Mobile pilot

On 2026-12-11 a physical Android operator using the web console and fresh
multifactor authentication previewed and assigned two policies to one separate
Android emulator. Restoring the first from history created a third revision.
The target applied all three signed revisions with the same binding. Each
completed an HTTPS check with status 204. The last check needed a repeat after
an initial unavailable result. Temporary access was removed after the pilot.

This covers the browser workflow on client build 161 and server revision
474a5ec. It leaves a second physical target and newer builds to be qualified.
