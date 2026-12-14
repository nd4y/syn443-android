# Identity transport on a physical network

OIDC and device API requests capture one eligible non-VPN Android Network. DNS resolution and every TCP socket use that same Network. Validated links are preferred, then Wi-Fi, then a stable handle ordering. An unvalidated restricted link is still eligible; a captive, suspended, missing or VPN link is not. No process-wide network binding is changed.

The route snapshot includes capabilities relevant to selection and link properties. It is checked around DNS, binding, TLS and response consumption. A lost or changed captured route invalidates the result, without silently moving the request to a different network. A later bounded controller retry captures a new route. Platform DNS can still ignore interruption, so the existing two-worker pool, one waiting slot and absolute request deadline remain in force.

A request tries at most four distinct answers from the captured network. It uses
the first DNS answer, then the earliest alternate address family when available,
then the remaining answers in resolver order. Each TCP attempt gets a fresh
socket bound to the same network and at most 2500 ms of the shared deadline.

If a peer accepts TCP but stalls during the TLS handshake, each non-final
address receives a socket read timeout of half the remaining budget, capped at
five seconds. The last address keeps the remaining budget. A handshake read
timeout closes the old socket and rechecks cancellation, the original deadline
and the captured network before using another address. Each attempt verifies
the original hostname and TLS trust. Certificate and protocol errors end the
request immediately. The retry loop ends before writing HTTP headers or a
body, so a lost response cannot replay a mutation through this mechanism.

Tests cover actual TLS with address fallback, socket closure, cancellation and stale-route reply rejection; Android tests cover route eligibility, bounded inventory, DNS/bind identity and loss, platform binding without process changes, and a running real TUN whose synthetic proxy sees the ordinary socket but not the physically bound control socket. These are controlled network tests, not physical cellular or battery acceptance.

Initial browser login requires VPN Off. The [enrolled native lifecycle](enrolled-vpn.md) now uses this transport for bounded session/policy refresh during an established account VPN. Transport tests alone do not establish that full lifecycle or physical enrollment acceptance.
