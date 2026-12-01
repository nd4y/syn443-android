# HTTP request body ownership

`BoundedHttp` copies each caller's body before submitting work. Previously that
copy was never cleared. A cancelled `Future` can return while its worker still
reads the copy; alternatively cancellation of queued work can prevent the
callable from ever entering its `finally` block.

`OwnedHttpBody` gives that copy one cleanup owner. A worker atomically claims it
before any access. The caller can discard only a copy that has not been claimed,
including rejected and queued/cancelled work. A worker that loses this race
cannot enter. Once claimed, only the actual worker's outer `finally` clears the
copy, including cancellation observed at its first scope check. Caller input is
never cleared or modified by this transport.

No URL, body ceiling, pool/queue capacity, deadline, socket cancellation or
header/body dispatch fence changes. The body stays live while a platform call
or write still owns it, even if the waiting caller has returned cancellation.
This cleanup change does not add an archive endpoint or authorize uploads.

Five `BoundedHttpBodyOwnershipTest` JVM roots cover claimed-copy cancellation,
queued/rejected work, both start/cancel orderings, cancellation during the real
`exchange` write path, and normal/error completion. Latches determine ordering;
synthetic TLS sockets never connect to the network. The blocked-write test waits
for actual executor termination before checking zeroization. A fixed evidence
gate requires each root and `OwnedHttpBody` line coverage; its Python regression
rejects foreign outcomes and changed source inventories. Compilation and test
execution remain GitHub Actions-only, not an acceptance claim in this source note.
