# Foreground support status on Android

The app offers an explicit, one-shot review of coarse VPN status in Diagnostics.
A registered device with a live session can request it even if no VPN policy
has been applied. The request uses one captured non-VPN network. It does not
start the VPN, run checks, refresh login or policy, or use telemetry consent.

Only the app UID can call the provider operations below. Each uses a
32-character lowercase hexadecimal local attempt ID and the same `owner`
Binder in extras. The start call also transfers a `foreground` readable pipe
descriptor. The screen holds the sole writer through the workflow and closes
it on pause, dismissal, or cancel. The provider owns and closes the read
descriptor. Values are in memory for the lifetime of this attempt.

| Method | Effect |
| --- | --- |
| `support-status-start` | Explicitly look up one offer. |
| `support-status-status` | Read local progress and the current review. |
| `support-status-preview` | Confirm local capture and freeze one fresh snapshot. |
| `support-status-submit` | Explicitly send the reviewed bytes. |
| `support-status-cancel` | Discard the owned attempt and cancel its transport. |

A successful local call returns `ok=true` and a `json` string. The JSON always
contains `schemaVersion: 1` and `state`. States are `pending`, `offer`,
`preparing`, `preview`, `sending`, `completed`, `no_offer`, and `unavailable`.
`offer` and `preview` also have `recipient: "control_plane"`, `expiresAtMs`
and a locally bounded `remainingMs` from the trusted conservative clock and
session/permit deadlines. `preview` adds `capturedAfterMs`, `capturedBeforeMs`
and `snapshot` with exactly `build`, `phase`, `policyRevision`, `engineKnown`,
`engineActive` and `network`. `completed` adds only the original
`acceptedAtMs`. No command/permit hashes, identity, addresses or other raw
operational values appear in local responses.

The controller rechecks the current boot, enrollment, VPN intent generation,
physical route, and foreground pipe during offer and result dispatch. A live,
matching native configuration is required to report active policy revision.
A failed submission can be unconfirmed. The controller does not retry it in
the background or recreate its snapshot from a later report.

## Hosted enrolled round trip

`EnrolledVpn.enrolledSupportStatusRequiresPreviewThenSendsOneCorrelatedReceipt`
is an instrumentation-backed emulator scenario on the normal application route.
The existing `EnrollmentDriver` registers through the private loopback TLS fixture
with generated keys and real PKCE, Keystore and DPoP checks. VPN remains Off with
an assigned candidate that has never activated. The existing host UI driver opens
Main -> Diagnostics, explicitly checks a signed status offer, requests a snapshot,
reads every displayed snapshot field, and separately presses Send. No fake panel RPC or
isolated controller replaces this path.

The fixture checks exact DPoP-bound result bytes against the offered command and
permit, returns the correlated completed receipt, and the real UI must show
confirmed delivery. Zero result requests are allowed before Send; exactly one is
allowed afterwards and after closing the request. The session and VPN intent stay
unchanged, no engine starts, and neither telemetry nor proxy probes run. The
snapshot must truthfully show Wi-Fi, VPN Off, no active policy and a stopped engine.
Six pure fixture/gate tests cover closed bounds, correlation, exact retry,
expired/foreign/changed results, duplicate JSON/header fields and exact named
hosted evidence. Pure fixture signatures test only shape; the emulator fixture
uses the existing real ES256 signer and trusted ephemeral root.

This scope does not accept real account authorization, the web command UI,
physical devices, LTE, active-policy snapshots or background support delivery.
