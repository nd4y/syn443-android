# Assigned ingress refusal evidence (ALG-16 partial)

This source cut distinguishes only a kernel TCP `connect` returning
`ECONNREFUSED` for the exact IP-literal address and port of an assigned first
hop. It adds no dial, probe, timer or transport retry. A context-local target
marker is captured when constructing that hop's physical dialer; each admitted
check leaf has its own evidence pointer. No mutable global hook is used.

The terminal error must preserve that pointer and the actual physical syscall
cause through a linear error chain of at most sixteen nodes. Multi-cause joins are
ambiguous and cannot establish attribution. Strings, constructor errors, protection/admission failures, DNS,
timeouts, CONNECT refusal by a downstream proxy and final-target failures do
not establish root ingress failure. A successful root connection in the leaf
or another executed leaf of the same plan suppresses ambiguous attribution.
Cancellation, stale owner/context, expired aggregate work and delayed report
reads cannot renew the witness.

## Internal report compatibility

The existing terminal fields stay unchanged: `code=check_failed`,
`checkCode=dial_failed` and the original `checkCompletedBootMs`. A fresh actual
root witness may add exactly:

```json
{"ingressFailure":{"schemaVersion":1,"hopIndex":0,"kind":"tcp_refused"}}
```

The prior Android decoder ignores this additional optional member and retains
generic failure handling. The new decoder requires the exact optional object,
strict integer values and enum. Invalid or absent metadata preserves generic
semantics. The object conveys no address, error text, credential or new
authority. Existing request/group/ordered-hops/native epoch/native scope/policy
scope and Android intent/network/config/activation/engine fences still apply.

## Controller behavior

One bounded RAM dependency fence is shared by paths starting at the same
assigned hop in the exact current context. Cooldown is thirty seconds from
measurement completion, never from a later status poll. Checks run before
admission and again before handoff; a matching sibling is deferred without
spending another probe admission. Independent ingresses remain searchable.
Other current groups depending on that ingress enter bounded recovery search,
including when force had preferred their current path. Existing selected
flows are retained until the established replacement/retirement rules apply.
A verified replacement with a different ingress uses a separate exact-scope,
incumbent-selection-bound authority, not a fabricated path failure. Its
original dependency deadline is checked before initial and repeated commit
sends. A matching native selected acknowledgment of an already authorized
send remains fact after that deadline; expiry never creates a new send.

No exit/path penalty is inferred. Staged generic suspicion for this dependency
is cleared without rewriting committed health history. A report is consumed
once; the existing single pending admission/probe serializes half-open work.
Reset/native-owner changes clear the new fence, while ordinary probe and
resource budgets remain unchanged.

## Bounds and acceptance

Domain-name ingresses, TLS/auth/SSH/XHTTP-specific failures, reused transports
without the exact physical witness, other syscall errors and broad shared
network/DNS/target attribution remain outside this first cut. Constructor-owned
SSH connections and async transports that do not preserve
the current leaf pointer remain generic rather than receiving a new probe.
Existing multi-leaf plans retain their bounded semantics; no extra batch is created.
This is not full implementation or acceptance of ALG-16.

New source regressions cover real loopback root refusal, downstream/CONNECT
failure, per-leaf recovery, cancellation/age, exact report shape, duplicate
polls, sibling deferral, independent ingress recovery, stale bindings and
malformed optional metadata. The [exact source run](https://github.com/nd4y/syn443-android/actions/runs/46534176473)
passed the five required Linux native cases and the ten new Android cases on
API 29, 35 and 37. Physical-network acceptance remains open.
