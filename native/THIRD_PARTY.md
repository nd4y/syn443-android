# Native engine sources

The embedded Go engine uses sing-box, sing-tun and their transitive dependencies.
The Android platform contract is derived from NekoBoxForAndroid/libcore and sing-box.
These components are GPL-3.0-or-later. Corresponding source, patches, pinned revisions
and upstream notices must accompany distribution; generated AARs are build outputs.
The native engine is loaded only in the application's private engine process.

The shared [sing v0.8.10 source](https://github.com/SagerNet/sing/tree/9404d4d2a252db5bb5dae1bbacaa55bb2bf08ed4)
is licensed under GPL-3.0-or-later. The APK includes its
[original notice](../app/src/main/assets/licenses/sing-notice.txt) alongside
the GPL text and the separate sing-box notice. The [local patch](patches/sing.patch)
coordinates UDP packet enqueue with installation of the DNS handler.
The bridge resolves `github.com/sagernet/sing` to this pinned checkout for
both Android architectures.

NetBird is a separate local Go module (`engine-netbird`), derived from the NekoBox
adapter. Its SDK and dependency forks are pinned in `engine-lock.json` and
`bridge/go.mod`; the source recipe applies the exact reviewed patch. The SDK's
BSD-3-Clause license has AGPL-3.0 directory exceptions, including relay sources.
Original SDK licenses are retained in app assets; upstream engine notice and all
patched corresponding source remain available. This inventory does not replace
the distribution/license review required for a production release.
