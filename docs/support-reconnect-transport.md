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

The new API is a library entry point for the future foreground controller.
It neither queues results nor operates VPN, and it has no navigation,
configured service, admin permission or physical-device acceptance. Hosted
tests require six exact transport outcomes and a loopback TLS test reaching
both write boundaries of both paths.
