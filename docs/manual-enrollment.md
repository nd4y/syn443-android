# Manual managed enrollment

## First sign-in

With SYN443 stopped, choose **Войти через Keycloak** on the home screen.
A managed installation opens the browser for its verified service. A generic
installation first needs a signed invitation from an administrator. Paste
the link, scan a QR code or choose an image. Tap **Проверить приглашение**,
review the service and sign-in addresses, then **Войти в сервис через Keycloak**.
Only enter credentials in the browser. The sign-in path never claims an
invitation manually.

For pairing without a browser, choose **Привязать по приглашению или QR**
from home instead, verify the invitation, then choose **Привязать это устройство**.
This method requires administrator approval. A direct link still opens review
and offers both choices. A web administrator can use the separate panel link
in a browser. Panel access alone does not enroll the phone.

## Invitation review

Open a `syn443://enroll/v1` link, paste it, import a QR image, or select
**Сканировать QR** to scan inside SYN443. Only the scanner requests camera
access. Closing it or declining access leaves the link and image controls
available. A malformed incoming link shows an error with paste and scan options.
If a messenger opens the same invitation twice, the second delivery preserves
your edits. A different invitation opens a new review. The controller verifies the
signed service descriptor locally against installation-trust.json and stored
service floors, then shows service/origin before the user explicitly confirms.
No key, code or network request is sent by preview. QR content cannot install a
root, execute a command or publish an administrative setting. The image decoder
has16MiB/32-megapixel bounds and uses only content URIs selected by the user.
The scanner decodes preview frames in memory and releases the camera when it
leaves the foreground. An accepted QR fills the review field. The Activity clears its incoming URI, excludes itself
from recents and protects its window; invitation strings redact their contents.

BootstrapTrustStore owns an AtomicFile/AES-GCM/no-backup journal with distinct
Keystore alias and namespace-bound AAD. It persists the service revision/hash
before enrollment, keeps floors across logout, accepts matching dual-root
transitions and blocks corrupted/unreadable state instead of reinstalling a root.
Public installation-trust.json currently pins an isolated test root. Its private
key is outside all repositories and Actions. Production root custody/recovery and
production deployment are separate release gates; this asset is not a general
public-service enrollment authority.

The existing LoginController single worker persists invitation intent, exact
claim/completion bodies and key alias before dispatch. IdentityScope cancels
network work; captured physical routes enforce network/generation freshness.
TLS server time is obtained without a code before claim. A claim is one-key and
one-use; it yields only pairing status. The native screen shows a pairing code
while a separately authorized administrator approves the exact key/version.
Polling is visible-UI only and uses the existing bounded provisioning backoff.

Completion is persisted before sending, so lost replies retry the same body and
request ID with a new proof. Only an independently published policy permits a
normal device session. Its ownerTag uses the same service/issuer/subject namespace
as OIDC. The client then uses the existing encrypted session, key-bound policy,
activation/rollback, chat and lifecycle paths. Old protected OIDC payloads with no
invitation field remain readable; the migration adds only an absent null variant.
Logout persists its generation/tombstone before network/key retirement and tries
to abandon only the captured claim/device. Unknown server results retain cleanup
metadata where a session might have been minted. Server-time maintenance expires
uncompleted reservations without widening the publisher's general session rights.

JVM tests cover protocol/key/body/time/owner/session binding, substitution,
clock/reboot behavior, pending/error/cancel mapping and shared login transitions.
New critical classes join the unchanged90% per-class identity line gate. Emulator
tests cover QR decoding, durable bootstrap floors/dual-root rotation/corruption,
and the actual controller/Keystore/journal with cryptographically checked
synthetic invitation/session replies, including cancellation during a held claim. The version0.9.1 component snapshot has exact Actions and physical USB/Wi-Fi
evidence described in [the acceptance note](manual-enrollment-acceptance.md).
Later changes need their own exact-source verification.
This implementation is not evidence that all M2/M3 requirements are complete.

The scanner uses ZXing core 3.6.0 and the camera preview from
[ZXing Android Embedded 4.3.0](https://github.com/journeyapps/zxing-android-embedded/tree/v4.3.0).

The closed invitation-openapi.json contract is byte-identical to control plane.
Required test-name checks and independent JaCoCo class inventory prevent missing
invitation tests/classes from silently passing the unchanged coverage gates.

The verified service screen also offers Keycloak login. This installs only the
signed service metadata and prepares the existing OIDC/PKCE flow; it never claims
or consumes the invitation code. Expired or changed manual approvals produce an
explicit needs-action state instead of unlimited background retries.

For owned USB fixtures only, debug builds can retain an already operator-installed
loopback TLS CA when every signed service/issuer/client/origin/policy-key field
matches that existing bootstrap. The URI never supplies this CA, non-loopback
services cannot inherit it and release builds ignore the override. This reuses
the existing debug operator mechanism without changing device trust settings.

## First registration with intermittent connectivity

The phone checks the invitation signature locally. After confirmation it needs a
network that can reach the registration service. The Keycloak option also needs
access to the identity provider. If manual registration loses connectivity, use
Retry in the sign-in section after connectivity returns. The client keeps the
pending operation and device key, including when a claim reached the service
but its response was lost. The administrator's approval and the signed policy
are still required before VPN traffic can start.
