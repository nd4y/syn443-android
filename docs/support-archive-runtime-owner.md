# Private enrolled archive runtime owner

This source slice joins the existing foreground capture controller to the enrolled
archive offer/upload protocol through an app-private LoginController method.
The later [voluntary archive UI](support-archive-ui.md) supplies same-UID provider
access and explicit foreground choices. There is no background offer poll or
public raw output. LOG-07 remains partial; Binder/pipe possession alone is not consent.

`startSupportArchive` admits only an unlocked registered session on the existing
bounded login worker. It captures one exact protected login/session fence, VPN
intent/network generation, boot, physical route and conservative session cutoff.
The same session and physical route serve the offer and the later upload. Every
dispatch and readback rechecks ownership, the foreground pipe, boot, monotonic
clock, session journal, VPN intent and physical inventory. It never refreshes the
session, starts VPN, changes routes or admits arbitrary endpoint/target inputs.
The pending read descriptor remains cancellable until the short atomic transfer
to the request owner; cancellation before enqueue also closes it. Journal and
physical reads run outside the command lock and off main/Binder threads.

Receiving a verified offer collects nothing. An explicit prepare uses the shared
capture controller's single bounded slot. The caller reviews its exact retained
Preview, confirms that identity once, and separately requests Send. The send bridge
frames the original confirmation, emitted manifest and ZIP without recollection,
clears its temporary copies and calls the existing enrolled AuthProtocol sender.
Only a current correlated receipt becomes `stored`. Failure or an unverified
possibly committed response becomes `delivery_unknown`; no app retry or new
confirmation is offered. The existing bounded protocol nonce retry still uses
the same body, original permit interval and fresh dispatch fences.

Back, Binder death, explicit close, replacement, login cancellation, generation or
route change, boot change, clock rollback and expiry revoke the exact owner.
Closing it cancels only its registered IdentityScope and clears retained archive
buffers. Its separate duplicate read descriptor observes the same sole foreground
writer as the capture owner. Late attachment/publication is closed again; an old
callback cannot retire a replacement. A blocked collector retains the shared
capture slot until its actual finally. A blocked upload retains the existing login
worker until that worker exits. `releaseTransport` runs even if registration or a
fresh current check throws. Copies already handed to a caller or transport cannot
be revoked retroactively; their owners must clear them in finally.

First choices are bounded in-memory tombstones keyed by login generation, enrolled
session generation and reauthentication revision. Each command ID retains its
first request/permit hashes and original expiry; a changed or repeated offer is
denied even after close or uncertain delivery. Up to 16 choices are retained for
that exact session with no eviction or expiry pruning. Permit expiry can precede
command expiry, so freeing a tombstone at that earlier cutoff could admit a second
choice. The seventeenth command fails closed. A new session resets this map;
process restart also loses it. This is not durable/global replay protection or proof of current server ACL.
Server authority and idempotent acceptance remain separate mandatory gates.

Eight new required Android source outcomes cover actual owner/capture/wire/
AuthProtocol composition with synthetic exchange; explicit separate choices,
exact manifest bytes and full-body DPoP hash; late cancelled response; failure and
wrong receipt; clock/session/route cutoffs; blocked/queued ownership; tombstones;
foreign preview, no-offer and main-thread rejection. The eighth root uses the
existing real isolated LoginController/journal/Keystore fixture to cancel its
pre-enqueue command and prove descriptor closure and no archive HTTP call.
Existing capture, wire and transport negative suites remain required.

No Kotlin/Android/Go suite was executed locally. Exact-source hosted compilation
and execution remain open. The full LoginController joined offer/capture/upload
fixture, hosted resumed-screen lifecycle and consent UI/IPC checks, server storage/audit,
operator retrieval and physical end-to-end acceptance remain open. The current
joined owner test injects fake passive sources and a fake physical inventory; it
does not claim the actual compiled remote source or device network was exercised.
