# Assigned-route foreground screen

This source stage adds a panel inside the existing expanded Routes and diagnostics
section. Rendering or expanding that panel performs no diagnostic RPC, offer fetch,
native check or submission. Existing home status polling is unchanged. The panel
uses the normal application theme, scrollable parent and foreground screen owner.

Check explicitly creates one screen Binder/pipe owner and asks the existing
resident controller for an offer. Run is a separate action after the signed offer.
The preview shows the complete frozen ordinal outcome/code list, one to four rows,
plus the overall outcome and the fixed recipient (SYN443 Control Plane). It contains
no target, hostname, profile name, native report, local timestamp or raw command.
Send is a further explicit action. The exact list displayed is the same immutable
list used to create the retained Submission. A distinct object cannot replace the
first selected Run choice or Preview.

The same-UID Provider branch precedes initializeUnlocked, so this path cannot
create/recover login, reconcile intent, start a VPN or choose a replacement policy.
It excludes debug shell and adds no permissions or ADB command. It validates closed
extras, a screen-owned Binder, a 32-hex request ID and exact Long revision. The
bridge keeps the C1 capability and its opaque choices in the controller. Only
Check can attach; state reads without a capability do not initialize anything.
Every action is bound to the same owner/request and current revision. A queued
action consumes its revision, including when the underlying worker finishes
before the reply. Foreign/stale actions cannot mutate or close another owner.

The read-only remaining duration comes from the request's already computed signed
cleanup cutoff. UI uses request-start time and never extends its first local
cutoff on later replies. Exact authority remains enforced by C1 and the transport
on every effect/readback. Owned local polling only reads status/native completion;
it never starts a second Run or retries transport. Each operation's polling is
bounded to 45 seconds. Preview polling ends on foreground loss or expiry.

Pause, Stop, Back, collapse, disposal and parent route/policy generation replacement
close the only pipe writer immediately and clear the screen. Binder death also
revokes C1. Late responses must still match the same foreground owner and revision.
Current controller authority loss removes rows before another action can execute.
The cancellation RPC is best effort; pipe closure is the independent fence.

Stored is displayed only after C1 validates the bound receipt and current authority.
An uncertain transport result retains the same frozen preview; only a further
explicit Send can retry those exact bytes before the original deadline. A lost
Provider reply or unavailable/expired operation shows unconfirmed delivery and
offers no automatic retry. The screen never treats a timeout as stored.

Nine AssignedRouteDiagnosticPanelTest and four AssignedRouteForegroundBridgeTest
Android roots are mandatory by exact class/method identity. They cover idle
opening, distinct choices, every unknown/skipped ordinal, exact sent preview and
byte-identical manual retry, stale/foreign owners/revisions, repeated queued Run,
Back/Pause/late callback, disposal/parent revision, deadline, closed data bounds,
and missing receipt/capability. The bridge tests reuse real ephemeral POLICY
verification, AuthProtocol and the C1 owner with a fake existing engine. Three
Python roots reject missing/renamed/duplicated outcomes and unsafe Provider/UI
wiring. The prior wrong-Preview regression retains its assertion after the
constructor's count argument became the owned ordinal list.

Exact-head hosted Kotlin/APK compilation and all required Android outcomes remain
pending. These source tests do not prove the actual controller-process native
engine and server store together, physical layout, device lifecycle or live pilot
acceptance. LOG-07 remains partial. No local Android/Go build, ADB, live request,
push, enrollment or device setting change was performed.
