# Native administrative API for inventory and registration

The [mobile administrator screen](mobile-admin-native-ui.md) uses typed
reads on `AdminProtocol` for user and device lists, configuration and
the last runtime report. Two separate actions read diagnostics. Publishing and editing use separate calls.
GitHub Actions covers the protocol with injected replies. Live Keycloak,
permissions, gateway access and physical acceptance are tracked separately.

The access check uses `configuration.revocation.get` with exactly one
device ID. It uses the administrator session and a fresh DPoP proof.
A response contains only the device ID, its registration state, the
NetBird broker outcome, the external revocation limit and the server
timestamp. The protocol and IPC decoders cap the server reply at 1024 bytes and
validate all five fields. A separate local envelope of at most 1536 bytes
can carry a single-use handle and its elapsed-time deadline. Server records can show an active
registration with a confirmed peer retirement. A revoked registration
cannot have a managed peer. An unfinished operation could concern
initial issuance.

The authorization to read this status does not restore inventory,
draft or configuration access to a revoked device. While filtered by
a user, the device must already appear on the current page. Two fresh
owner-scoped reads must confirm that membership around the status
query. A disappearance clears the scoped inventory. An administrator
change discards any reply in flight. No read can revoke access.

### Manage an invitation on a phone

The authenticated administrator uses the same signed service floor as
device onboarding. The device and control origins may differ.
The default review sends `invite.recipient.get` with just the owner ID in
its payload. This works for a first device. The incoming and outgoing
envelopes are each bounded at 1,024 bytes. The controller checks the owner,
grant format, signed service ID and revision, observation time, maximum
expiration and the service deadline. The requested 1-10 minutes start at
the observation. The trusted time window and account expiration can
shorten the available lifetime. The displayed deadline includes both.

For legacy services the operator can choose a local preview and enter
the existing grant fingerprint manually. A failed read cannot silently
select manual entry. A separate confirmation sends `invite.issue` with a
new request ID. Its signed body uses the exact values from that review.
The response has a bounded URI. Android checks its signature, service ID,
origin, revision and complete accepted floor before displaying the link.
The signature authenticates the service. Only a server-side claim can bind
the opaque enrollment code to a registration and its recipient.

Each `invite.get` carries a positive schema version of 1 in the payload.
A successful lookup can create one short-lived review for `invite.approve`
or `invite.revoke`. The latter two requests use the actual observed version.
Approval also binds the observed device key and the six-digit comparison code.
The controller requires a fresh proof and current session for each request.
A stale grant, missing MFA or expired review cannot trigger a new write.
An ambiguous issue may be submitted again only by a user action with the
original request ID, body, service, owner, grant and absolute expiry.
No claim, approval or withdrawal is automatically replayed by this screen.

The UI and controller exchange strictly typed, same-UID messages. Results
are bounded at 16 KiB. References expire on session replacement or dismissal.
Within the same admin session the running inventory may keep the last
nonterminal invitation ID, recipient ID and expiry bounds in memory.
After a return, only a deliberate status check can read that invitation.
It must match the recipient. This reference cannot restore a QR code,
approve a device, authorize a write or survive a new session.
While approval is pending, the recipient can reveal the key thumbprint
and comparison code together in a secure dialog. Pause, replacement or the
local elapsed deadline hides both. A new foreground visit requires another
tap. The ADB status path omits both values and the disclosure deadline.
The administrator's secure window renders the QR locally. Copy requires an
explicit action and marks the clip as sensitive. The system owns clipboard
retention.

### Revoke one registration

Only a reviewed, active registration opened from a card can start a write.
The controller retains the reviewed request ID, session and protocol in RAM.
The UI gets a one-time handle. Its lifetime is at most 179 seconds from the
start of the read and ends earlier on session expiry. Server time and the
original read still bound it after DNS and TLS. A refreshed session cannot
redeem an old handle.

An exact device confirmation triggers one `configuration.revocation.apply`.
The request binds the device, typed confirmation and original review ID to
a different request ID and a fresh DPoP proof. Server-side MFA, the exact
grant and the current device scope are mandatory. The controller checks
the returned device, request ID, withdrawal status, external proxy limit
and timestamp. The 128-byte private reply to the app carries only the
device and timestamp.

If the reply is lost, the operator can explicitly check that registration
again. Neither reauthentication nor a status read repeats a write. The
fixed-ID check can confirm that a registration left the inventory. It
cannot reopen a card, expand a user filter or supply another approval.

### Read a diagnostic window

The card sends `diagnostics.window.get` only on an explicit check. A
second action reads `diagnostics.window.result.read` for the displayed
device and window. Each server read uses a fresh DPoP proof, the
administrator session, and its own authorization check. A request to
read a result brackets it with two window reads. The device, window
ID, request time and deadline must still agree. A request may expire
during the check. Replacement, cancellation and authorization errors
discard the response. Only the exact authenticated
`404 diagnostic_result_unavailable` response represents a missing
result. A challenge for fresh authentication retires the admin session.

The transport bounds each response at 1024 bytes. The private IPC
envelope carries at most 4096 bytes. Both decoders require the complete
set of seven non-negative integer counters with a total of at most
4096. Result delivery must be inside the request window and less than
24 hours old. The UI deducts elapsed IPC time from the conservative
server deadlines. No window creation, cancellation or permission
change is implicit in these reads.

The device card opts into selected route evidence with
`configuration.runtime.get` and `includeSelectedRoute: true`. The client
accepts the original report when the server omits this optional detail.
The same narrowly scoped compatibility retry as the activation report
is possible only on the documented unknown-request response.

A version 2 report must describe an online sample and include a selector
and a distinct member, both zero-based indices from 0 to 255. The observed
route cannot be newer than the sample or more than one minute older.
The server validity deadline cannot exceed one minute from the earlier
of observation and receipt. The client deducts elapsed request time from
the remaining lifetime. It rejects unexpected fields and partial evidence.

The separate layered editor requests the selected immutable head through
`configuration.history.get` with `includePrevious: true` only when preparing
a device restore. It requires the exact preceding revision and hash, then
reads that revision without the flag. Both reads are scoped to one device.
The editor checks the live inventory before and after the history pair.
Ordinary history reads do not request or accept predecessor metadata.

Every call targets exactly the signed `AdminBootstrap.apiOrigin` plus
`/v1/control/action`. There is no arbitrary public action/body/URL method,
browser-origin fallback or device-token promotion. A version 1 request has
a fresh 43-character request ID and one fixed action. The two lists take `after`
and an optional `prefix`. Configuration and runtime reads take an `id`.
The user list action `configuration.users.list` accepts a literal prefix of
up to 43 ASCII letters, digits, hyphens or underscores. Matches ignore case.
An entire owner ID or continuation must be a canonical 43-character base64url
account digest. Selecting one sends `owner` on every device list request.
The private controller requires a distinct read kind for this selection and
rejects the request if the owner field is missing.
The mobile panel requests `includeReportExpiry=true` only for
`configuration.devices.list` and `configuration.inventory.get`. Other callers
keep the existing default. IDs follow the server's 1 to 64 character ASCII
contract. Requests are POST `application/json`,
with DPoP Authorization, ES256 proof, access-token `ath`, exact UTF-8 request-body
`req_hash` and a fresh `jti`. No Origin header or control-API nonce retry is used.
Successful server replies are direct response objects, not result envelopes.

The API requires nonnull typed discovery admission, a verified administrative
session with the same authority/key/BOOT, an unconsumed live family and a live
access token. A still-live refresh token does not authorize a read after access
expiry. Current trust, key, clock, family and expiry are checked after signing
immediately before HTTP, after HTTP and after parsing. Cancellation before
signing sends nothing; cancellation or logout during a read publishes no result.
Reads preserve refresh ownership. HTTP 401 requires reauthentication,
403 indicates denied access and 5xx indicates a transport failure.
A server that rejects the optional timing field can receive one read without
it. This requires HTTP 400, an exact JSON error containing only
`code=catalog_invalid` and no DPoP nonce challenge. Both reads share the same
20-second budget, administrative session and cancellation scope. The second
request has a new ID, a new proof and an independent dispatch check.
There is no compatibility retry for a user list or an owner-filtered
device list. Removing a filter would change the scope of the operator's read.
This compatibility path never repeats an edit or publication.

HTTPS Date is observed against the session and latest admitted clock floor.
After validated parsing and the final cancellation check, the existing private
admission clock records a conservative merged window. New Date evidence can
reject an access token, including before a later request, but cannot extend its
fixed access/session deadlines. These domain reads may create the server's
normal scoped audit/replay records; they do not change configuration authority.

Reply limits are 32,768 bytes for device pages, 4,096 for user pages
and runtime, and 524,288 for a configuration. They are bounded before UTF-8 decoding. The existing strict
Canonical parser's byte, depth24, object64 and array128 limits remain unchanged
for pages, runtime, OAuth and signed documents. Configuration replies use an
isolated strict reader with the same524,288-byte, depth24, Unicode and safe
integer rules, at most512 members per object and512 items per array. Only the
exact root path `effective.fields` permits4096 members: the server expands up
to4096 leaf origins there, independently of its512 aggregate change limit.
Nested or differently placed objects named `fields` retain the512-member bound.
Duplicate/null/mistyped/unknown outer fields, malformed pagination, mismatched
device identity, revision/time inconsistencies and oversize bodies fail closed
rather than yielding truncated results. Pages contain at most32 strictly sorted
unique IDs above the supplied cursor; a nonempty continuation must be the final
ID of a full page. The returned list is an unmodifiable owned copy.

Configuration exposes a small read-only metadata projection. Its complete
accepted original JSON is retained, including nested layer/effective/issued
fields. Those nested documents are not recompiled or claimed fully validated by
this reader; full editor/schema/permission enforcement remains future work.
The list indicates timing with `reportExpiry=true`. Each reported row in
that format requires `reportValidUntilMs` after the page observation.
A configuration can carry a `reportTiming` observation and deadline pair
only for a reported activation. A rollback must have an active revision
lower than the attempted revision. Applied and degraded outcomes require
equality. Only a timed, unexpired receipt at or before its observation may
appear in the current issue filter. Activation reports describe publication
outcomes. Runtime `none`/`recent`/`stale` validates the server's
sample/receipt freshness rule and finite client report, not independent traffic
or live-TUN proof. Historical activation revisions need not equal current issued
policy; only the server's `reported` state requires equality.

All three result DTOs have explicit bounded `wireJson()` access to their complete
validated original UTF-8 response for the authorized private UI handoff.
Their `toString` values, including nested summaries/reports, are redacted. This
data must not enter global status, logs, intents or public files. The Android
same-UID mailbox and its ByteArray Binder boundary are integrated in v86 source
but await Actions and physical/live acceptance. The core getter itself is not
an Android UID check or an export permission.

`AdminControlTest` adds13 required synthetic JVM methods with generated offline
discovery signatures, actual signed JWTs and cryptographically checked ES256
DPoP transcripts. They cover all three actions, body/token/key binding, request
freshness, pagination, complete UTF-8 handoff, runtime/history semantics, access
versus refresh expiry, source/key/BOOT/clock ownership, cancellation/logout,
finite no-retry failures and byte/parser limits. The configuration cases retain
complete Go-shaped129/256-change inventories and4096 origin records through the
authenticated protocol, reject4097 origins, and exercise exact path, tree, UTF-8,
Unicode, integer and duplicate-key boundaries without relaxing other readers.
Handwritten classes, including `AdminControlJson` and `AdminControlJson.Reader`, join the
existing90% class line gate. Exact actual outcome and independent coverage gates
must be retained in Actions before acceptance.
