# Informational reconnect suggestion - isolated Android source

This LOG-07 slice implements only closed signature validation and a foreground
dialog/state adapter for `runtime.reconnect.suggest.v1`. No serving endpoint,
ControlProvider operation, Diagnostics entry, automatic lookup, transport or
production enablement is installed. The public Control Plane model is the
[candidate at 71b050a](https://github.com/nd4y/syn443-control-plane/blob/71b050a115ab38c6fd8f974c4dc78c66ebf0a9e5/docs/support-reconnect-command.md).
Its synthetic vector input is copied byte for byte. The Android contract lock
is deliberately unchanged pending the coordinated public-source scanner review.

`VerifiedSupportReconnectPermit` reuses the strict canonical JSON/JWS parser
but has a separate closed purpose, audience, action and error code. It binds
the original command hash, exact device/key and opaque authority fields,
positive epoch/floor, integral 60-900 second original lifetime, exclusive expiry
and the entire conservative trusted-time interval. Status or CONFIG approval
signatures cannot substitute for a reconnect suggestion.

The app factory additionally binds the installation Bootstrap authority and
the exact current `SessionReply`. It uses that session's `TrustedTime`; wall
time cannot extend a suggestion. An interaction has a maximum local monotonic
lifetime of 120 seconds, further shortened by session and permit expiry.
The mandatory `stillOwned` callback is a future caller-owned lifetime fence.
When this adapter is integrated, the caller must invalidate that lifetime on
local Stop, a VPN intent-generation change, route replacement, session change
or owner loss. The adapter has no real controller reader or cross-process owner
yet and therefore does not claim those integrated checks as accepted.

The dialog contains fixed local Russian text and two explicit dispositions:
"Понятно" (`acknowledged`) and "Отклонить" (`dismissed`). Neither starts,
stops, toggles or reconnects VPN, changes its intent, or opens a control RPC.
The output is one immutable canonical closed Response, with original command,
request and permit hashes. It is a response to a message, not permission to send
it or operate VPN. There is no success or delivery claim. A future sender needs
independent authenticated transport, a live original authority/permit, foreground
ownership and dispatch fences before both writes.

Back/outside dismissal, pause, removal, destruction, replaced session/boot,
owner invalidation or expiry discard the interaction without a Response.
Returning to the screen cannot reopen the discarded interaction. The countdown
is a bounded composition-owned local timer, with no network or detached scope.

Five required JVM cases use real ephemeral ES256 signatures and shared synthetic
model hashes. Five required Android cases cover closed output, acknowledge,
explicit versus passive dismissal, pause/removal/non-resurrection, clock/session/
owner rejection and factory trust. Both exact source inventories are gated;
the real verifier and companion require nonempty 90 percent line coverage.
Two Python meta-tests prove missing/foreign/renamed roots and insufficient
coverage cannot satisfy those gates. Kotlin and emulator outcomes require
exact-head GitHub Actions; these source changes alone do not establish them.

This does not accept backend authorization/storage, actual HTTP settlement,
Diagnostics navigation, physical devices, LTE or any VPN reconnect operation.
