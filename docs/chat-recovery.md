# Support chat availability and bounded recovery

Chat can be disabled independently of enrolled-device policy and VPN operation.
A404 from the exact device `self` endpoint means chat is unavailable; a missing
attachment or an unrelated API404 does not acquire that meaning. The session,
device key, route policy and TLS requirements remain unchanged.

The Android screen keeps its encrypted generation-bound outbox visible when the
server is unavailable. It mentions a saved message only when the actual pending
queue is nonempty. A failed initial connection shows a connection error and a
retry control instead of implying that a nonexistent message was queued.

Visible polling uses one owned attempt,10-second healthy intervals and bounded
60/120/240/300-second failure backoff. Optional manual retry is limited to once
per30seconds; server throttling holds it for at least60seconds. Authentication
and permission failures require explicit action or a new account generation.
Cancellation is not a failed route and cannot replace a newer attempt. Leaving
the screen cancels its operation; no screen scheduling hint grants API or VPN
authority. The controller rechecks actual session/DPoP/account on every request.
A changed login generation starts a fresh advisory schedule and clears old UI.

Seven scheduling boundary/concurrency cases and one real protocol404/recovery
case are mandatory actual JVM outcomes. The scheduler has an independently
checked90-percent line-coverage gate. Existing chat/storage/media/controller
checks and all238Android outcomes perAPI29/35/37 remain mandatory. Debug logging
uses a closed error code, without response text, message contents or credentials.

Exact-head Actions and physical unavailable-to-available recovery on Xperia are
pending. This change does not grant an administrator role, enable a deployment,
complete support-retention controls or close M4/M5. No LTE or battery claim.

## Temporary attachments during screen recreation

Preparation and export use private cache files tagged with the current chat process. Opening or rotating a chat screen can remove up to 256 abandoned files from previous processes, including the legacy filename format. The current owner closes its temporary files after normal completion or cancellation. Draft attachments stay in the encrypted outbox.

## Pausing an attachment upload

The support screen offers Pause while transferring files in the selected
conversation. The transfer worker owns one cancellable coroutine. The screen
reports a pause after the encrypted SQLite transaction finishes. Only Continue
returns this draft to the automatic queue. Other messages remain eligible.
Leaving the screen cancels work without marking a new user pause.

The outbox stores a local phase, a per-attempt nonce and up to four server
upload IDs inside the encrypted draft. Existing drafts without these fields
remain queued. For a known upload, Continue asks `uploads/status` and sends
only absent parts. The client uses `uploads/begin` for new uploads or when
an explicit retry needs to reacquire a rejected upload. Both an expired
reservation and a permission denial can produce HTTP 403. Before dispatch
that response, a conflict or an invalid reply stops automatic attempts and
discards only the affected server handle. The next explicit retry keeps the
client file ID and must pass the server access check again.

Before `send` the worker disables Pause and persists the exact ordered
attachment IDs. A retry after a lost acknowledgement replays the same
client message ID and request body. Deleting a local attempt cannot retract
a delivered message. Unattached server uploads expire under server retention.

A stale click or callback cannot update an attempt in another conversation,
a replacement attempt or a new login generation. Discard reads the exact
selected draft and deletes it and its unshared files in one transaction.
Draft contents, filenames and upload IDs stay out of logs.

The emulator suite exercises encrypted reopen, a missing chunk, cancellation,
a late receipt, expired uploads, blocked cleanup and the Compose controls.
The wire fixture uses synthetic replies. Real transport interruption and
server retention remain separate acceptance checks.

A client may persist dispatch just before losing its connection. If an
unlinked reservation expires before the server sees the draft, the precise
incomplete-upload response from the send endpoint requires a manual retry.
The encrypted queue retains the author, conversation, message ID, file IDs
and bytes. The server rechecks access and returns any still-valid handles.
A timeout or other conflict cannot prove that publication failed, so the
original dispatch stays sealed until the client can reconcile the receipt.
