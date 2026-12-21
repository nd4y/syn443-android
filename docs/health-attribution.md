# Bounded health failure attribution

For a required HTTPS 204 check, `handshakeRetried` means the worker admitted
another attempt. The second socket can still fail during connection setup.
`repeatedTlsEof` requires two observed EOF failures inside `startHandshake()`
in that same check. Creating the socket belongs to the connection stage.
TLS wrapping, parameter setup and peer verification belong to the TLS stage,
but failures there cannot confirm a second failed handshake. Only another
successful mandatory check can restore the healthy status.

Health probes record only a fixed stage: queued, resolve, connect, TLS, request or response. The first HTTPS timeout can now be distinguished as `dns_timeout`, `tcp_timeout`, `tls_timeout`, `request_timeout` or `response_timeout` without recording a hostname, address, exception text or response content.

The existing three-second total check deadline, two-worker pool, one waiting slot, TLS trust and native recovery budgets remain unchanged. Cancellation freezes the stage before closing the raw socket. A resolver that ignores interruption cannot overwrite the terminal attribution when it eventually returns. A queued check that never began is unavailable capacity, not a network timeout. A completed result after its deadline is still a timeout.

Three additional JVM methods exercise every stalled stage with late completion, a queued timeout and queued cancellation. The health evidence minimum is 21 methods with the existing 90% line coverage gate. This instrumentation identifies the stage of a future physical failure; it does not by itself establish or fix the cause of a cold-start failure.

Android v23 also cancels the underlying platform DNS query on interruption/deadline and bypasses DNS for numeric addresses. Four Android regressions include three cancelled queries followed by successful work in the same bounded pool. Incomplete observations distinguish cancelled, unavailable and deadline outcomes; they never prove connectivity or become a false baseline. Generic injected noninterruptible resolvers remain covered by the existing pool-cap tests.

## Connection attempts within a health check

A probe keeps up to 16 distinct addresses from the first 16 DNS answers.
It tries the other address family second when available. At most four raw
sockets can be opened under the original three-second deadline. Each failed
connection releases its raw socket before the next attempt. Nonfinal TCP
connects have a 500 ms timeout. The pool has two workers and one waiting slot.

Only the live Internet health check may retry a typed transport closure during
the TLS handshake, once, before the first HTTP byte. It uses the original
DNS result and socket budget. It tries the next address if available, otherwise
the last address again. Cancellation, certificate, hostname, pin, request and
response errors are terminal. A retried handshake is visible in the current
in-memory Internet snapshot. It cannot establish which proxy, network or
remote service closed the connection.

## Independent transactions through the default VLESS route

The loopback test exercises a real URLTest group selected by route.final,
a TLS-authenticated VLESS member and an independent HTTPS origin. The origin
accepts one POST, closes the next connection after reading ClientHello, then
accepts a different POST over a new connection. The test counts outer dials,
the separate group check, the selected member and every received application
byte. Ordinary and race test runs must each record exactly one run and pass.
This isolates native forwarding from Android TUN, physical handover and the
health check retry. It does not permit automatic replay of user traffic.
