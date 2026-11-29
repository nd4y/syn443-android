# Bounded health failure attribution

Health probes record only a fixed stage: queued, resolve, connect, TLS, request or response. The first HTTPS timeout can now be distinguished as `dns_timeout`, `tcp_timeout`, `tls_timeout`, `request_timeout` or `response_timeout` without recording a hostname, address, exception text or response content.

The native route check has its own three-second deadline. Its context timer
and monotonic BOOTTIME each bound a complete result. At the boundary the
check reports incomplete `check_timeout` with no transport cause. An
interrupted parent reports incomplete `cancelled`. A typed socket error
or certificate failure observed before either deadline retains its stage and
cause. An expired leaf gives the adaptive check profile an unknown result
for that leaf and cannot on its own create a checked failure or change path
history.
The existing early reserve admission still uses corroborated native dial
causes. The named native primitive and adaptive regressions are required in
Actions. Broader exception classification and physical acceptance remain open.

The existing three-second total check deadline, two-worker pool, one waiting slot, TLS trust and native recovery budgets remain unchanged. Cancellation freezes the stage before closing the raw socket. A resolver that ignores interruption cannot overwrite the terminal attribution when it eventually returns. A queued check that never began is unavailable capacity, not a network timeout. A completed result after its deadline is still a timeout.

Three additional JVM methods exercise every stalled stage with late completion, a queued timeout and queued cancellation. The health evidence minimum is 21 methods with the existing 90% line coverage gate. This instrumentation identifies the stage of a future physical failure; it does not by itself establish or fix the cause of a cold-start failure.

Android v23 also cancels the underlying platform DNS query on interruption/deadline and bypasses DNS for numeric addresses. Four Android regressions include three cancelled queries followed by successful work in the same bounded pool. Incomplete observations distinguish cancelled, unavailable and deadline outcomes; they never prove connectivity or become a false baseline. Generic injected noninterruptible resolvers remain covered by the existing pool-cap tests.

## Bounded address fallback (new source, acceptance pending)

The resolver retains at most16 distinct candidates from the first16 DNS answers.
A probe attempts at most four distinct addresses, placing the first alternative
address family second. Failed TCP attempts release their raw socket before the
next attempt; nonfinal connects wait at most500ms. The same existing CheckJob
three-second total deadline covers DNS, all connects, TLS and response. The
process pool remains two workers with one waiting slot; fallback adds no threads.

Only TCP connection failures try another address. TLS certificate/hostname errors,
HTTP rejection, unexpected errors and cancellation do not retry through another
endpoint. Existing platform trust, SNI/hostname verification and no-redirect rules
remain. Required JVM/Android cases exercise family ordering, bounds, attribution,
socket ownership, cancellation and certificate failure. Actual Wi-Fi family
availability and final device checks remain separate acceptance evidence.
