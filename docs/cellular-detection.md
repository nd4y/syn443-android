# Dormant cellular detection grant (MODE-01 partial)

This slice prepares the closed `network.cellular-detection.v1` metadata for the
normal assigned-policy path. It does not run a detector, open a socket, classify
a physical network or select a new mode. The public identity declaration remains
seventeen capabilities. Policy reads do not send
`X-SYN443-Accept-Cellular-Detection`. A policy requiring the new capability still
fails normal assignment admission until the coordinated identity/read/rollback
step is implemented and accepted.

The signed `cellular_detection` object has exactly one `control` and two
`comparisons`. Every endpoint requires a numeric public `address`, lower-case
TLS `hostname`, integer `port` and bounded origin `path`. An optional non-null
`spkiSha256` is a canonical unpadded base64url SHA-256 pin. Addresses and TLS names
must be distinct across all three endpoints. IPv4, IPv6 and embedded IPv4 are
decoded locally without DNS. Public-address exclusions match the pinned Control
Plane parser, including mapped IPv4, special allocations and documentation
addresses. Paths admit only bounded ASCII segments, with no query, fragment,
percent escapes, traversal or doubled slash. HTTPS 204 is the future fixed
primitive; validating a pin here does not establish a TLS observation.

The original field is limited to 4096 UTF-8 bytes and parsed before duplicate
keys or integer lexemes can be lost. Signed capability presence, schema v2,
configure operation and the adaptive algorithm must agree. The verified typed
metadata reaches the same worker-prepared `AdaptivePolicyBinding` factory used
by `AssignedPolicyRuntime`. The binding remains metadata: its existing parent
permit, exact publication, boot and lease checks still own execution authority.
The control-only field is removed before native engine rendering. No raw
endpoint, pin or hostname is added to telemetry or public diagnostics.

Seven policy, one identity and two Android named outcomes cover parser bounds,
Go-compatible address admission, immutable metadata, signed capability coupling,
the normal binding/rendering seam and the actual seventeen-capability assignment
rejection. The Python evidence gate rejects every missing or foreign-class root.
Only exact-head hosted execution can qualify these source tests.

Remaining work includes the approved capability upgrade, compatible policy reads
and immutable installed-APK rollback, protected/bound physical sockets, shared
admission and pool ownership, cancellation, evidence classification and expiry,
manual/assigned precedence, native retirement and physical cellular acceptance.
