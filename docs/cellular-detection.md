# Signed cellular detection (MODE-01 partial)

The detector consumes the closed `network.cellular-detection.v1` grant from the
normal assigned-policy path. The initial identity declaration has seventeen
capabilities. Reading and activating a marked policy requires an independently
approved eighteenth capability and a durable receipt for the same registered
device, key and session. The client can recover a missing receipt after a
marked-policy refusal with the exact compatible server hint. It reads the
existing approval and retries the policy read once after the receipt is saved.

This activation cut requires the exact full eighteen-capability approval and
the current mature XMUX receipt. A partial seventeen-item payload containing
the detector but missing XMUX can represent incomplete local sidecar state;
it grants no detector read or runtime authority. Independently ordering those
availability features remains outside this cut. An already authorized signed
XMUX-only assignment must remain usable when optional detector receipt storage
fails, including after a restart, and with the full approval before replacement.

The signed `cellular_detection` object has exactly one `control` and two
`comparisons`. Every endpoint requires a numeric public `address`, lower-case
TLS `hostname`, integer `port` and bounded origin `path`. An optional non-null
`spkiSha256` is a canonical unpadded base64url SHA-256 pin. Addresses and TLS names
must be distinct across all three endpoints. IPv4, IPv6 and embedded IPv4 are
decoded locally without DNS. Public-address exclusions match the pinned Control
Plane parser, including mapped IPv4, special allocations and documentation
addresses. Paths admit only bounded ASCII segments, with no query, fragment,
percent escapes, traversal or doubled slash. HTTPS 204 is the fixed check.
When a pin is configured, the transport checks it after normal certificate and
hostname verification and before sending the HTTP request.

The original field is limited to 4096 UTF-8 bytes and parsed before duplicate
keys or integer lexemes can be lost. Signed capability presence, schema v2,
configure operation and the adaptive algorithm must agree. The verified typed
metadata reaches the same worker-prepared `AdaptivePolicyBinding` factory used
by `AssignedPolicyRuntime`. The binding remains metadata: its existing parent
permit, exact publication, boot and lease checks still own execution authority.
The control-only field is removed before native engine rendering. No raw
endpoint, pin or hostname is added to telemetry or public diagnostics.

The VPN controller authorizes the socket and binds it to the selected physical
Android network before the connection. The check also requires the current
network path, engine, policy revision, lease and device intent. Work uses the
existing durable admission budget and bounded worker pool. A failed control
ends the round before comparison traffic.

An automatic restricted mode requires two matching rounds, each with a working
control and two independent attributable comparison failures. Two successful
rounds confirm ordinary cellular. Start confirmation rounds at least 30 seconds
apart. Once settled, check at most once every two minutes. Repeated inconclusive
rounds use a bounded backoff. Evidence expires within three minutes and by the
signed lease deadline. Manual and assigned modes retain precedence.

The controller schedules optional cellular rounds only after checking policy
activation and required health work on a heartbeat. A pending recovery check
takes priority. It cancels a queued receipt wait or an active cellular round
without refunding a debit. An admission refusal or an expired receipt
cannot count as a failed measurement. After preemption the next interval
starts at the first interruption. This avoids starting each retry just
before the same periodic health check. Repeated cancellation of that attempt
does not move its deadline again.

The named GitHub Actions cases cover parser bounds, normal policy binding,
seventeen-capability assignment rejection, TLS pin order, denied probe admission,
classification, expiry and pacing. Physical acceptance requires a coordinated
signed assignment and measurements on ordinary and restricted cellular links.
