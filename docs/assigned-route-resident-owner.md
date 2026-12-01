# Private resident assigned-route attachment

The subsequent [foreground screen stage](assigned-route-foreground-ui.md) uses
this resident attachment and tracks its own source/hosted acceptance separately.

This source stage supplies the existing foreground request from the resident
LoginController. It is not a screen, Provider method, background receiver or
remote command admission. LOG-07 remains partial. The next UI stage must prove
resumed ownership, separate user Check/Run/Send choices and screen cancellation.

`LoginController.residentAssignedRoute` uses only an existing instance. Attachment
requires the same UID, unlocked user, an existing POLICY_CACHED session and a
committed assignment with its existing permit. It performs no recovery, session
refresh, protected read, key access, network lookup or engine creation. Only the
explicit Check queues preparation on the existing bounded login worker. A busy
or rejected queue does not remember work to retry automatically.

The worker rereads the exact protected SessionReply and its device/key/generation
and bootstrap authority, opens only that existing device key, captures the
volatile diagnostic journal fence and the exact prepared policy/lease, and
captures only an already-ready TunnelService runtime. It then captures the
existing physical account route once. Offer and result use that route and the
original AuthProtocol session/proof/nonce. They cannot switch route or renew
login. The two fixed POST paths retain their original request/response limits.
The older status/reconnect entry explicitly rejects the new transport kind.

Every worker action and HTTP dispatch/readback reauthorizes current login,
BOOT_COUNT, unlocked user, durable VPN intent, assignment lease and physical
route. Hot fences use only captured object identities and monotonic memory
checks. In particular, durable StateStore and boot reads are outside commands,
native-owner locks and the encrypted journal compare-and-set fence. A process
cannot survive a reboot; the hot clock uses the captured boot value, while the
worker rechecks the actual boot before effects. The older ready-engine adapter
retains its prior durable current semantics.

Only the exact request's IdentityScope is registered and cleared, including
registration failures. Stop/Logout revokes the resident reference synchronously;
foreground pipe/owner death and expiry revoke the same capability. Native close
is posted outside commands to the existing main handler. A late prepared request
is retired after publication and cannot fetch, start or expose a result. The
shared request slot remains occupied until a blocked worker actually exits.
No ordinary health, failover selection or engine lifecycle callback receives a
diagnostic result. Same-config policy/session/activation replacement still
invalidates the captured authority.

Resident output is only a private typed phase, ordinal outcome and check count.
It is freshly fenced against the request's exact signed deadline as well as
current assignment/session/runtime/foreground ownership. It exposes no raw
command, permit, target, native report or receipt. Run and Send retain the exact
opaque choices from the earlier slice. Transport uncertainty permits only a new
explicit Send of the same immutable submission, within the original deadline.

Eight `AssignedRouteResidentOwnerTest` roots and two `LoginControllerTest` roots
are mandatory by exact identity in `check_test_evidence.py`. They cover explicit
steps, rejected/busy queues, queued and late cancellation, blocked native creation,
foreground/authority/clock loss, durable denial with a live hot fence, transport
release on registration failure, real isolated login admission and missing-runtime
denial, and same-config policy replacement/logout. Three Python regression roots
check the exact hosted inventory and reject source drift or unsafe fence wiring.

These are source tests awaiting exact-head hosted Kotlin/APK compilation and
execution. The signed fixture uses the actual AuthProtocol and a fake existing
native handle; the real LoginController fixture proves denied/unavailable paths
and policy lease replacement, not a positive cross-process engine/server round
trip. UI consent, actual foreground integration, server storage/audit, process
death recovery and physical-device acceptance remain unverified. No local build,
ADB, live request or push was performed.
