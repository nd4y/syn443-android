# Source-bound VLESS/XHTTP wire evidence

The existing native ordinary and race Go JSON streams must each contain two
registered wire roots and28 leaf outcomes, plus one independent fixture deadline
case:31 outcomes in total (30 protocol +1 fixture). The positive root covers TLS, WS,
gRPC and five XHTTP variants: h2, h3, packet-up, auto and stream-up. The negative
root crosses each XHTTP variant with wrong UUID, certificate, server-name and
refused-server failures. Its single composite subtest name is
`transport/failure`; it has no intermediate transport test groups.

`tools/check_native_protocol_evidence.py` reads the actual repository Go source
and checks the closed literal tables, root signatures, nesting and `t.Run`
name binding. Comments and fixture strings cannot substitute for source
bindings. It also reads the fixed `proxy_wire_test.go` source and binds the exact
`TestPayloadWireClosesDeadlineIgnoringConnOnContextExpiry` signature. Each of
the31 identities must have exactly one ordered run/pass
pair, every leaf must complete before its parent and one bridge package pass
must follow all tests. Any bridge fail, skip, error or build-fail rejects the
stream, including unrelated tests and build failures identified by `ImportPath`.
Testless `build-output` before package/test start is harmless compile metadata;
it adds no outcome and is rejected after start/completion or when test-bound.
Wrong packages, unknown intermediate groups, missing/duplicate/late outcomes,
invalid JSON and source drift fail closed.

The bridge gate uses the same JSON files immediately after the path candidate
checks. The documents job discovers eight bridge validator cases and three
cases for the [nested gRPC close check](#nested-grpc-close) in `test_*.py`.

The wire fixtures use owned loopback endpoints and synthetic test identities.
Positive cases require actual payload delivery; the h2 case also uses the
owned SOCKS entry. Negative cases require failed authority and zero target
accepts, rather than a successful direct fallback. This is source-stage
enforcement of the declared pinned-engine matrix. It is not a claim of all
protocol/version combinations, production providers, complete four-hop routing,
physical Wi-Fi/LTE/handover, performance, battery or final M3 acceptance.
Execution remains pending exact-head GitHub Actions. No local build or test
result is asserted here.

The additional real `net.Pipe` fixture case wraps a connection whose deadline
methods do nothing. It requires the two-second operation context to close and
retire the blocked operation, with watchdog and cleanup join. It guards the
test helper's hard bound independently of XHTTP's no-op connection deadlines.
Its signature alone proves no behavior: the actual Go case must pass in both
existing streams. This fixture-only correction does not change the production
route probe implementation or its existing close-on-cancellation behavior.

## Imported XHTTP options

The separate transport gate in `tools/check_native_diagnostic_evidence.py`
requires `TestLocalXHTTPImportedOptions` and four leaf outcomes in both
the ordinary and race streams. This extends the matrix without changing
the 31 results required by the source-bound protocol check above.

The client uses synthetic string ranges for XMUX as in
`LocalProxyOptionsTest.validatesXhttpStringRangesAndBounds`. A loopback
observer negotiates h2 on both TLS connections and forwards unmodified
HTTP/2 bytes. It retains only whether the expected uplink was seen.
The stream-one case requires POST. Packet-up requires GET with the
configured authority, the initial sequence in the query, a session header
and padding in a query within a header. Nonempty DATA must follow on the
same HTTP/2 stream, including when the identity is refused.
Each mode must deliver the expected echo once. With a different VLESS
UUID the same uplink must be visible and the target must receive no
connections, including during client shutdown. These cases do not measure
pool reuse, traffic on a carrier network or a provider deployment.

## Nested gRPC close

The pinned sing-box patch wraps an outer HTTP/2 stream error in `net.OpError`.
This tells the nested gRPC reader that its underlying XHTTP connection failed.
The fixture waits for the outer failure and gives `grpc.ClientConn.Close` one
second to return successfully.

The native race job already exercises the patched XHTTP package. Its
`native-patched-race-tests.jsonl` stream must show the package start, a single
ordered run and pass of `TestNestedGRPCOuterFailureDoesNotBlockClose` in
`github.com/sagernet/sing-box/transport/v2rayxhttp` and the package pass.
The `--nested-grpc` check rejects missing, foreign, skipped, failed or repeated
outcomes. Test output alone supplies no result.

This fixture covers a specific reader failure. Android separately asks the
engine to stop and polls ownership every 250 ms. After three seconds of
uptime in retirement the controller attempts to terminate its verified owner.
A replacement still waits for evidence of release. The deadline governs
escalation. It does not bound the entire restart.

### Slow engine retirement

When a stop request remains active for one second, the engine starts one
independent sampling thread. Go collects up to 256 stack records of program
counters. It classifies only frames on a single cancellation or close stack.
An unrelated gRPC reader cannot supply this evidence. The binding returns one
of eight numeric codes. No raw traces, PC values, symbols or arguments cross
the binding. Sampling never extends the controller deadline.

The controller accepts one matching session callback before the three-second
deadline. It measures uptime from retirement request to confirmed release,
capped at 60 seconds. This includes controller scheduling and ownership checks.
A frozen host, missing or ambiguous frame and late response all give unknown
attribution. A frame identifies the phase observed, not the cause of the delay.

The latest slow release is available only in unlocked, same-UID details for
ten minutes. The controller holds a single record in memory and schedules
removal independently of the service. Reads also check elapsed time across
sleep. Shell status, logs, support bundles and telemetry receive no sample.

The ordinary and race jobs require a real blocked cancellation and frame
classification. Android checks include a frozen process stopped from the
notification, freshness, malformed samples and visibility. A reader stalled
inside the packaged third-party library still needs a separate Android
reproduction. Physical handover and complete restart timings remain open.
