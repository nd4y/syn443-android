# Voluntary remote archive screen

Diagnostics now contains an explicit archive request panel. Opening it does
nothing. The user checks for a request, prepares its archive, reviews the actual
composition and byte count, confirms that exact composition, and separately
presses Send. Recipient and remaining lifetime are shown before confirmation.
Only the original approved manifest supplies component names/states/sizes; no
contents, arbitrary server text, account/device identifiers, permit or tokens are
displayed. Local ZIP export remains independent.

Offer verification remains LoginController -> AuthProtocol.supportArchiveOffer:
the closed command/POLICY pair, current enrolled device/key, root and trusted
time. The same captured physical route and session serve offer and upload.
Capture is exactly SupportArchiveForeground.create ->
SupportBundleSources.remoteArchive(context), reading passive existing state,
overlay, exits, versions/capabilities and physical-link projection. It excludes
checks, journal/events, ready/effective configuration and native stacks. The UI
never starts VPN, changes network, refreshes login or obtains an identity.

The same-UID provider branch executes before initializeUnlocked and uses only an
existing LoginController. Locked, absent, expired or unregistered enrollment
returns unavailable. It does not call get/recover or reconcile. Closed extras
permit only the owner Binder, initial foreground read descriptor, and exact
private preview token for confirmation/Send. Unknown extras and foreign callers
are denied. Descriptors close on failed/locked admission.

| Private provider method | Explicit effect |
| --- | --- |
| support-archive-start | Fetch one verified offer without collection. |
| support-archive-status | Read local state and approved preview metadata. |
| support-archive-prepare | Collect one bounded passive remote projection. |
| support-archive-confirm | Confirm the exact retained Preview identity. |
| support-archive-send | Send that one confirmation/frame. |
| support-archive-cancel | Revoke the exact owner and transport. |

SupportArchiveAccess uses one worker and one queued slot; Binder waits at most
two seconds. Timeout/cancellation revokes publication without releasing an
executing worker early. The original LoginController worker owns HTTP. Its early
onOwned callback makes the pending offer cancellable before network dispatch.
Later callbacks cannot attach to a closed/replaced window. Repeated exact confirm
or queued Send returns current progress without another declaration, capture or
upload. A wrong token closes the owned attempt.

The resumed screen owns the sole pipe writer and Binder. Back, pause, stop,
dispose, cancellation, deadline, session or route invalidation close it and clear
visible consent. Local status checks detect ownership changes during preview;
they do not fetch offers, collect or send bytes. UI deadlines only shorten and
choices never survive recreation or foreground loss. Only a current correlated
stored receipt shows confirmed delivery. Uncertainty never triggers automatic
retry. Bounded session-local first-choice tombstones remain unchanged.

Eleven required Android source roots cover actual owner/adapter composition and
synthetic Compose presentation: separate actions, approved manifest/size, exact
token, repeated choices, foreign owner/token, queued prepare after cancellation,
late pending callback, rejection
and descriptor closure, Back/background, expiry/session changes, old UI generation,
changed confirmation, uncertain delivery and closed immutable decode. Existing
eight runtime and ten capture outcomes remain required. No local Android/Kotlin/
Go execution, network, device or enrollment was performed. Hosted compilation/
execution, the full actual LoginController/provider/UI/HTTP joined fixture,
server storage/operator receipt and physical end-to-end acceptance remain open.
LOG-07 remains partial.

Hosted run 46670790182 at be3e676 compiled the JVM and APK jobs, but all three
emulator suites reported the same three failures. The stored-response negative
test expected JSONException even though the exact-field guard rejects the
missing receipt field with IllegalArgumentException. The request test's
expression body inferred the exception returned by assertThrows, violating
JUnit's void-method requirement and preventing that class from initializing.
Those expectations/signatures are corrected without changing production code.
The Back fixture now observes the enabled preparation button before injecting
Back or pausing the activity, so Compose has installed the current handler and
owner first. The original failure was invalid_state at the first post-Back
assertion; the sanitized runner retains its category and test line, not its
message or full stack. A hosted rerun must confirm that synchronization fixes
this failure. All original root names, assertions and evidence gates remain.

Run 46683894025 at 6e6e925 passed API37, while API35 reported one assertion at
SupportArchiveRequestTest line208 in the blocked-upload Back case. That line
combined immediate unavailable state with an immediate zero-listener check.
Closing the writer makes the read guard fail synchronously, but its main-queue
callback can win close's first-owner flag before completing unlinkToDeath.
A concurrent view returns unavailable without waiting for that teardown. The
fixture now checks unavailable immediately, then waits up to five seconds on a
latch released by the actual final listener removal before asserting zero.
Upload release/join remains in finally; late receipt, owned-scope cancellation
and independent-scope assertions are unchanged. This is test synchronization,
not a production lifecycle change. Exact hosted rerun remains required; the
separate API29 run without a test-case marker is not attributed to this race.
