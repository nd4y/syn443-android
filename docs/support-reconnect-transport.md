# Foreground transport for reconnect suggestions

The enrolled identity client implements two fixed requests under the existing
HTTPS and DPoP session. The caller supplies a live foreground owner fence at
dispatch and readback.

| POST path | Request | Successful reply |
| --- | --- | --- |
| `/v1/device/support-reconnect/offer` | Exact empty JSON object | Empty 204, or 200 with closed `command` and `permit` fields up to 4096 bytes. |
| `/v1/device/support-reconnect/result` | One canonical disposition, up to 1024 bytes | A closed receipt matching the exact purpose, command, request hash, body hash and disposition, up to 1024 bytes. |

Offer validation binds the original signed command to the current device,
key, installation authority and trusted time. Submission retains the same
session and original permit. The one permitted DPoP nonce retry retains the
exact body and rechecks authorization at header and body writes. Readback
requires current foreground ownership and live permit time. An accepted
receipt carries the original server acceptance time inside that permit.

Diagnostics offers a separate explicit lookup. The same pipe/Binder owner
guards the controller, each write and the result, and remains bound to the
observed VPN intent, enrollment and physical network. Closing the screen or
dialog retires the request. Only the two dialog buttons send a disposition.
The ordinary local VPN control handles any subsequent reconnect.

Hosted evidence includes six exact transport outcomes, a loopback TLS test
reaching both write boundaries of both paths, and two focused Diagnostics
panel cases for explicit choice and passive dismissal. The server backend,
its enabled deployment and physical-device acceptance are separate.
