# Explicit native publication provenance

This source slice supports the author/time readout in EDIT-08 and the selected
device review in MOB-02. It does not complete either requirement. GitHub Actions
must qualify the named JVM and Android outcomes before execution is claimed.

After selecting a device and reading its configuration, the administrator can
tap **Сведения о публикации**. The reference comes only from that configuration's
exact device, desired revision and content hash. There is no automatic history
request and no user-supplied author, revision or hash field. The response shows
the immutable author's opaque ID and publication time. Publication, issued
policy, last activation report and current connection remain different facts.

The controller uses the existing `configuration.history.get` action with the
existing own-device `configuration.drafts.read` authorization and fresh-MFA
rule, adding only `includePublication: true`. The default history request stays
byte-for-byte unchanged. No API, role, grant, permission, token type or VPN
command is added. A denied or missing metadata read shows the existing finite
error; it does not retry or derive authorship from the inventory owner. A valid
legacy history reply without publication metadata maps to `UNAVAILABLE` while
malformed or mismatched metadata keeps `INVALID_REPLY`.

The core decoder accepts only the closed optional `{authorRef,publishedAtMs}`
shape, a canonical 32-byte author reference, a positive bounded timestamp no
later than the authenticated trusted upper clock bound, and the exact requested
historical device/revision/hash. Unrequested, duplicate, null, false, malformed,
future or cross-device metadata is rejected. Historical metadata is removed
only after validation before calling the unchanged ordinary inventory decoder.

Only a closed five-field projection, at most 1024 UTF-8 bytes, crosses the
same-UID private mailbox. The bridge clears that byte buffer after decoding.
The existing owned worker, current discovery/session, generation, cancellation,
mailbox expiry and consume-once cleanup still apply. A completed UI read also
checks administrative status and the exact still-selected configuration before
publishing. Card/page/search changes, editing, logout, host STOP/disposal and
generation changes discard the RAM-only facts. There is no saved-state, log,
file or Intent copy and no new periodic work.

`ADMIN_PUBLICATION_REQUIRED` adds six `AdminPublicationTest` JVM roots and seven
Android roots (two real synthetic authenticated controller/DPoP cases and five
foreground/decoder cases). Every root is mandatory in the existing identity or
emulator evidence gate. `AdminPublicationFacts` has the existing independent
90% class coverage gate. General historical floors and existing required roots
are unchanged. A Python meta-test verifies exact source names and rejects each
missing or foreign root. UI fixtures use dark Material3 and synthetic data;
they do not establish physical UX or live Keycloak/server access.

The publication review offers a separate optional comment action. It asks the
current server whether comments are supported, shows the exact text at
confirmation, and checks support again before dispatch. The comment uses the
same encrypted pending operation as the rest of the request. Retry and
reconciliation use its original bytes and request ID. Reviews that publish
without a comment use the existing protocol and request shape.

The native history still displays author and time. Initiating-device
attribution, comment readback and complete history navigation remain open.
The comment flow requires hosted checks, authorized server readback and physical
mobile acceptance.
