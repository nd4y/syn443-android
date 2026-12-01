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
