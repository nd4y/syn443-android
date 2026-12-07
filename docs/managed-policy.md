# M1 signed policy and activation contract

The M1 publisher is a separate operator role. Its ES256/P-256 private key never
enters the API or APK. The pilot API serves one immutable device-scoped artifact
behind a separately provisioned bearer capability. Full Keycloak/device enrollment,
RBAC, signing-job authorization, root rotation and cohort publication remain M2+.
The API executable binds loopback only; external delivery requires authenticated
TLS termination. Android debug builds additionally allow a specifically provisioned
127.0.0.1 transport only on disposable emulators. Physical and release delivery
require HTTPS. A separately trusted operator CA may be installed in the initial
binding for a private pilot; normal chain/expiry and hostname checks remain enabled.

Compact JWS has exactly three protected header members: alg=ES256,
kid=<pinned publication key>, typ=syn443-policy+jws. Unknown headers, algorithms,
key URLs and roots are rejected. Signature is the 64-byte JOSE R||S representation.
Payload uses RFC8785 canonical JSON with a deliberately restricted safe-integer,
ASCII-metadata schema: policy-payload.schema.json. Engine configuration bytes are
opaque UTF-8 inside unpadded base64url with an independent SHA-256 dependency hash;
floating point in engine JSON therefore never depends on metadata canonicalization.
The verifier rejects duplicate/unknown fields, noncanonical encodings and unsupported
capabilities. Limits are local and a policy cannot disable Stop or watchdog budgets.

Initial debug pilot binding is explicit, once only, through owner-only private
operator-policy.json and policy-bind-file. It pins device audience, publication
public key, delivery origin/capability and an initial trusted time anchor. This is
not trust-on-first-use from a network response. Ordinary import is locked afterward.
The first signed policy must match the current imported config, establishing an
authorized baseline without quietly importing another user's credentials.

| Phase | Durable state and effect |
| --- | --- |
| prepared | Signature/schema/audience/lease/capabilities/config checked; highest revision, epoch and revocation floor persisted before effects |
| applying | Baseline checks saved; isolated native ownership retired before replacement; candidate checks fenced by intent/network/activation/session |
| committed | Required candidate checks passed; active and last-known-good pointers committed in one encrypted AtomicFile |
| degraded | Policy explicitly permits a required target also unavailable on baseline; last-known-good is retained |
| rolled_back | Native failure, regression or deadline; one return to an unexpired, nonrevoked last-known-good snapshot, never repeated candidate activation |
| rejected | Invalid incoming bytes do not replace active state; only redacted code is recorded |
| released | Signed release drops the operator binding and retains revision history. Subsequent local starts use local health checks. |

The complete snapshot, raw signed bundles and delivery capability are encrypted
under Android Keystore in no-backup storage. Process interruption while applying
poisons that candidate and restores the authorized pointer, without resetting
intent/restart budgets or reenrolling NetBird. Stop cancels checks and closes their
sockets; late results cannot commit. Applying while Off never turns the VPN on.

Baseline and candidate use the same assigned HTTPS-204 and/or bounded TCP-banner
checks through the TUN, at most eight per job. TLS verification and redirect refusal
remain enabled. An HTTPS required check is mandatory. A failed endpoint alone is
not proof of an engine failure. A degraded activation is explicitly visible.
The managed activation emulator suite stops and reconnects after a signed release.
It requires a fresh successful health check on the unchanged local configuration
while the release revision remains in history.

Offline lease is absolute, at most seven days from issuance. Same-boot time uses
an elapsed-realtime anchor, not a mutable wall clock. Reboot requires a fresh
authenticated delivery response/time before managed traffic resumes. Repeated
bytes, rollback and reboot do not extend expiry; increasing epoch/floor can forbid
rollback. An unavailable control plane within a valid same-boot lease preserves
the active path. An expired/uncertain/unauthorized policy holds a TUN blackhole
while user intent is On, rather than selecting direct. Device-wide protection
outside this app's VpnService still requires Android lockdown.

The shell status exposes only revisions, phase, reason and generation; bundles,
targets, bearer values and NetBird identities do not enter durable events.
policy-stage-file and policy-refresh use the same activation path as delivery.
No debug reset/unmanage operation is exposed on a physical phone.

An explicit signed operation=release uses the same recipient, watermark, lease and
activation gates. It must preserve the original local config exactly and pass all
required checks before atomically clearing the delivery capability. Identity and
user intent remain intact; epoch/revision floors survive a later explicit binding.
This permits reversible pilot testing and authorized transfer of management. It is
not logout or upstream credential revocation. The operator signer requires an
explicit operation grant; an unsigned ADB flag cannot release a managed device.

An Android Activity is not a Connect command. After OS Force stop, reopening the
UI requires explicit Connect; OS stopped state is never bypassed. Revoke/competing
VPN follows the OS permission path. Actual reboot/unlock, Always-on/lockdown,
Doze and energy observations must be reported separately from emulator evidence.

Managed bundles must require `tun.lease.v1`. A native CLOCK_BOOTTIME guard checks TUN reads (including after a blocking read), writes and batched I/O. Expiry permanently retires that TUN owner; a renewal needs a new owner. No wakeup alarm or Java timer is required to deny data packets after suspend. Delivery admission is persisted across controller death, with a five-second manual minimum and a bounded 30-300-second automatic interval.

Enrolled current-session refresh admission uses a240-second healthy default cap
on the existing active-VPN tick or visible-client15-second poll. For an ordinary
valid-session policy GET, two existing20-second exchanges (one DPoP nonce retry)
plus15seconds of polling fit within295seconds, leaving5seconds of headroom.
This is admission-budget arithmetic, not an end-to-end latency measurement or a
guarantee while the serialized worker is busy. The nominal healthy admission
frequency increases25% versus300seconds. Actual GET frequency also depends on
signed deadlines and unchanged publications: an early GET may be followed by
another GET when the unchanged signed deadline arrives. This is not a measured
energy or battery-use increase. No timer, wakeup, permission or foreground service
is added. The30-second missing/expired signed-deadline floor and five-second
manual floor are retained. Admission cannot extend a lease, clear a denial,
change intent or revive an expired native owner.

PROV-07 remains partial: token rotation, boot reanchoring, capability recovery,
local I/O and serialized multi-operation work are outside that ordinary GET
budget. A closed UI with VPN Off has no automatic assigned-policy scheduler;
the separate opt-in telemetry WorkManager task is neither policy delivery nor
a five-minute guarantee. Natural Doze and unplugged energy remain unverified;
existing Handler/Compose timers cannot promise delivery while the CPU sleeps.

Candidate activation time starts only after local restart admission is available. Expired/revoked access is closed immediately while its healthy replacement stays prepared; waiting does not poison the snapshot or consume starts. Native start authorization is rechecked under the durable intent fence immediately before IPC. The Force stop token is retained by one inexact ELAPSED_REALTIME (non-wakeup) alarm ten years ahead; Stop cancels it. It never reconnects VPN. ActivityManager weak references alone are not used as durable ownership.

A Connect without the Android VPN grant retains user intent and reports NeedsPermission before attempting a foreground service. Reopening the UI can request the ordinary OS consent; no app-op or permission bypass exists in the physical client path. The same permission preflight applies to background policy reconciliation and boot.


### Bounded activation checks
The shared `core:health` runner limits each check to three seconds, including DNS, TCP connect, TLS and all reads. A batch has a 30-second elapsed-time deadline and at most eight checks. Stop closes the raw socket, interrupts the future and fences the result. A single two-thread pool with one bounded waiting slot is shared across service generations. Android probes use DnsResolver on the default (VPN) network with a 2500ms DNS deadline inside the overall check deadline. Timeout and interruption cancel the platform query; numeric IPv4/IPv6 targets bypass DNS. The generic JVM runner still bounds a noninterruptible injected resolver: occupied workers remain within the cap and further work returns unavailable, without replacement-thread growth.

PASS/FAIL are actual completed attempts (including per-check network timeout). CANCELLED/DEADLINE/UNAVAILABLE are incomplete observations. Incomplete batches cannot become a false baseline, prove degraded acceptance or trigger a regression decision. They retain the previous permitted state and emit a fixed redacted `policy_checks_cancelled`, `policy_checks_unavailable` or `policy_checks_deadline` event; the existing signed activation deadline still bounds an unproved candidate and can cause a safety rollback. No lease, scope, TLS or generation rule is relaxed.

HTTPS checks use platform trust with HTTPS endpoint identification, a bounded HTTP/1 status/header parser, no redirect following and no response body. Closing the raw transport prevents a TLS shutdown exchange from delaying cancellation. Emulator-only synthetic health remains separate from production TLS. These controls do not implement arbitrary HealthCheckProfile graphs or long-run route selection.

The steady required-internet probe uses the same bounded runner and shared pool. Network change, Stop and retirement cancel its own socket; an older job cannot clear a newer job or publish Online. Only fixed DNS/TLS/EOF/timeout/transport categories leave workers. A locally incomplete health observation does not increment the network-failure counter. This remains a pilot internet health check, not complete per-route readiness.
