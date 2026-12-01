# Pure archive upload framing

`SupportArchiveUploadWire` implements only the JVM framing/receipt prerequisite
from the [exact Go wire contract](https://github.com/nd4y/syn443-control-plane/blob/fa4d5612c4c1740e019fc13ff49815a85a4eec6a/docs/support-archive-upload-wire.md).
It makes no HTTP, provider, UI, ADB, storage, telemetry or probe call. LOG-07 stays
partial. Signed permit/session/current-authority checks, actual human approval,
full remote ZIP validation and bounded delivery remain separate prerequisites.

The 24-byte v1 big-endian header is followed by exactly the canonical closed
nine-field confirmation, original manifest bytes and original ZIP bytes. Limits
are 1024/16384/524288 bytes and 541720 total. The hash is SHA-256/base64url over
the entire exact binary body, distinct from the command and ZIP/manifest hashes.
The codec neither parses nor reserializes the manifest or ZIP. Its shared public
empty-ZIP vector intentionally fails full remote archive content validation.

`prepare` copies caller-owned segments once into one owned full-size byte array;
callers prevent mutation during preparation and clear their own inputs.
The internal parser transfers a bounded array without copying it. Every bounded
input is transferred on entry and zeroed on validation exceptions. An oversized
array is rejected before adoption and remains caller-owned. No aliases may be
retained/read/mutated after transfer. No archive bytes are converted to a String
or returned through a preview or `toString`.

`writeTo` borrows the owned bytes for one caller-owned, bounded synchronous sink.
The sink must not retain/mutate the input, and owns its timeout/cancellation and
closure. The codec holds no monitor across sink work. Close immediately revokes
all new access without waiting; if a writer is still active, zeroing is deferred
until that writer's `finally` exits. Thus cancellation cannot corrupt bytes a
writer still reads. A second simultaneous writer is rejected. An open body can
be retried after a write error with exactly its original bytes and interval;
the codec grants no delivery authority or success from a partial write.

The independently trusted original issued/expiry interval is immutable on the
owned frame. A receipt is at most 1024 bytes of exact canonical seven-field JSON
and must match command, request and full upload hash. Both fresh trusted bounds
must lie within the original permit, with expiry excluded. Accepted time lies
within that same interval and may reach the trusted upper bound to account for
clock uncertainty. No receipt or retry changes the interval. Caller-owned
receipt bytes are not retained or cleared. A validated receipt still depends on
future server authentication and durable storage/audit semantics.

Seven required JVM roots exercise the byte-identical Go vector, framing and
segment boundaries, noncanonical/substituted inputs, zeroing/ownership, a held
synchronous writer without sleeps and exact live receipt correlation. The
ordinary identity gate requires each exact source/outcome and at least 90% line
coverage for the three new classes. Existing generic proof/HTTP limits, coverage
floors and all delivery paths remain unchanged. GitHub execution is separate
from this source slice and from physical/pilot acceptance.
