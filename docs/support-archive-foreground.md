# Private foreground archive preparation

This source stage adds an app-private PREPARE -> PREVIEW -> CONFIRM controller
over `VerifiedSupportArchivePermit` and the existing owned `SupportArchivePreview`.
The later [private runtime owner](support-archive-runtime-owner.md) supplies the
enrolled offer/send caller and receipt path. The [voluntary archive UI](support-archive-ui.md)
now adds foreground choices and a same-UID provider adapter. No archive persistence
path is added. LOG-07 remains partial.

`offer` owns copied scalar session/login/VPN/network/boot coordinates, a private
opaque route stamp, the original TrustedTime and signed permit, and a bounded
read-only current-owner predicate. It attaches the existing Binder and foreground
pipe without collecting anything. The future UI must own the only pipe writer
while resumed and connect an actual preparation choice to this exact offer.
A Binder or private method call does not establish human consent by itself.

Only that offer's explicit `prepare` can call the compiled
`SupportBundleSources.remoteArchive`. The default executor has one thread and a
bounded queue, with one capture slot admitted before enqueue. Cancel, expiry,
owner death, Back and replacement revoke publication immediately but do not free
the slot. Every accepted collector releases it only from its actual finally;
executor rejection is the sole path that releases a never-started admission.
An unresponsive passive source can therefore hold the single slot past expiry;
the controller never creates a replacement collector to hide that fact.

The original monotonic lifetime is at most 120 seconds and ends strictly inside
both signed-permit and captured-session cutoffs, including conservative clock
drift. A boot change or backward observed monotonic clock revokes the offer.
Session, intent, network and route replacements must fail the injected current
predicate even when a displayed configuration remains identical. The predicate
cannot recover a session, refresh a source, start VPN or select another route.

Capture emits one owned result. Preparation consumes its exact ZIP and manifest;
the returned Preview identity never causes recollection. It exposes only copied
manifest bytes and the archive byte count. Confirmation requires that exact
retained Preview and a fresh owner/time/foreground check, and happens once.
The resulting canonical declaration stays private inside the controller. No ZIP,
confirmation bytes or transport handle can be obtained from this stage.

Revocation closes the emitted result/preview/declaration owned by the controller,
clears retained buffers and invalidates old Preview handles. Late results close
themselves and cannot replace the new owner. Already returned manifest copies
belong to their caller and cannot be revoked. This claim concerns retained owned
storage, not every transient allocation in the existing archive generator.

The separate explicit send bridge uses the upload-wire codec with the exact
retained three-part preview contract, checks current session/route/foreground/time
through its owner, and clears temporary copies. Its enrolled runtime owner retains
first choices per session. It does not establish global replay protection or
current server authority. The voluntary UI invokes it only after separate preparation,
exact-preview confirmation and explicit Send.

Ten mandatory `SupportArchiveForegroundTest` source roots cover explicit capture
choice, immutable repeated preview, one confirmation, Back/Binder/replacement,
blocked and queued cancellation, actual slot release, rejection, session/route/
generation/boot changes, exact signed/session expiry, backward clock, forged or
old previews, failing/local-only sources, foreground loss at confirmation, output
surface restrictions and main-thread denial. They use ephemeral signed permits,
real foreground pipes and fake passive sources only. Android/Kotlin/Go execution,
actual UI consent, dispatch and physical acceptance are not established locally;
the new Android roots require exact-source hosted execution.
