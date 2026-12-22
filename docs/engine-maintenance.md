# Maintaining the embedded engines

Use a separate pull request for each engine update. Run builds and tests
only in [GitHub Actions](../.github/workflows/ci.yml). Record the source commit,
run and attempt for each result. This procedure covers MOD-01, MOD-05 and
MOD-10 in the [specification](spec/TECHNICAL_SPEC_RU.md).

## Stage0 - verify the runtime boundary

The [controller](../app/src/main/kotlin/io/syn443/android/vpn/TunnelService.kt)
owns the VPN, TUN and physical network selection. It passes a duplicate
descriptor and the network context through [IEngineHost](../app/src/main/aidl/io/syn443/android/vpn/IEngineHost.aidl)
to the private [engine process](../app/src/main/AndroidManifest.xml).
The [Go bridge](../native/bridge/engine.go) links sing-box and the separate
[NetBird adapter](../native/engine-netbird/) into one Go runtime per host.
Both ship in the APK. Provisioning selects built-in paths only.

Before changing a process, JNI or linker boundary, use a clean Actions
build to prove that both engines link together and load in the host.
Check TUN traffic, network rebinding, an unavailable overlay, native crash,
hang and explicit Stop. Verify that private routes stay closed during an
overlay failure and that a replacement waits for the previous owner's
confirmed exit and lock release. See [dispatch ownership](native-dispatch-owner.md)
and [lifecycle tests](../app/src/androidTest/kotlin/io/syn443/android/VpnLifecycleTest.kt).
Keep the current boundary if any result is missing. A shared relink is
expected when one module changes.

## Inspect what was linked

Download the `native-engine-sbom` artifact for the same Actions run and
attempt as the AAR. Each CycloneDX file lists the linked Go dependencies
of one JNI library, including effective replacement versions. Match its
SHA-256 and the AAR digest against the [build manifest](../tools/build_manifest.py).
The bridge must use the reviewed module files unchanged. CI compares their
bytes before tests, before and after binding, and again while producing the
inventory. Update dependencies separately in the source change when needed.
These inventories cover JNI, not the whole Android application.

The [inventory generator](../tools/native_sbom.py) computes a separate
source version for each embedded module. For upstream sources the version
uses the base and patch digests. For local modules it uses the top-level
production Go files and resolved module files. The library digest identifies
the linked result across all modules. Toolchain and app versions are separate.

## Review compatibility before updating a source

The [compatibility matrix](../native/engine-compatibility.json) lists complete
combinations. Each row binds the host API, native orchestrator, proxy adapter
and NetBird adapter to the exact Binder surface and source lock. Version 1
admits one combination. Selecting individual fields from different rows is
unsupported. Every shipped combination needs its own complete CI run.

1. Review wire, lifecycle, DNS and cancellation changes. Bump the affected
   ABI integer in the owning module on a breaking change. A changed Binder
   surface needs a new runtime identity. Do not reuse the old four versions
   and source lock for two different AIDL surfaces.
2. Hash the exact LF bytes of `native/engine-lock.json`. For Binder use
   `aidl_hash` in [the compatibility checker](../tools/check_engine_compatibility.py).
   It hashes the sorted, relative POSIX names and contents of every AIDL file
   under the main source set, with a NUL after each name and each payload.
3. Review the new row and update the native lock constant and the host's
   expected identity together. Remove obsolete tuples from the release.
   Run the native tests in normal and race modes, the VLESS emergency path,
   resolver, handover and shutdown tests, and all three packaged emulator
   runs. An unsupported row, a substituted adapter or a missing JNI method
   fails admission. Reject the build if either ABI inventory differs.

The Android service compares the linked JNI identity before constructing
the runtime. This check identifies version mismatches. APK signatures and
the separate binary and source inventories establish artifact integrity.

## Update one source

1. Start from a reviewed [engine lock](../native/engine-lock.json). Record
   the upstream commit in `revision` and the exact checkout commit in `base`.
   Recreate the corresponding [patch](../native/patches/) from that base,
   including the upstream delta to `revision` and reviewed local changes.
   Record the SHA-256 of its exact bytes
   in `patchSha256`. Review the complete applied diff. The revision shown
   in the app comes from [generated assets](../app/build.gradle.kts).
   The checkout and patch together identify the code that gets built.
2. **sing-box** - Review the HTTP, SOCKS and VLESS registrations in the
   bridge, XHTTP transport changes and [SSH host-key checks](../native/bridge/ssh_outbound.go).
   Recheck `http2-compat.patch` separately against the patched tree and
   update `compatibilityPatchSha256` if its bytes change. Keep each required
   dependency fork pinned in the lock and [bridge module](../native/bridge/go.mod).
3. **NetBird** - Keep `base` equal to `revision`. Rebase `netbird.patch`
   and review the [adapter dependencies](../native/engine-netbird/go.mod),
   direct and relay behavior, [VLESS detour](../native/engine-netbird/vless_detour.go)
   and [bounded shutdown](../native/engine-netbird/deferred.go). Copy the
   original root, management, relay, signal and combined licenses unchanged
   into [APK notices](../app/src/main/assets/licenses/).
   [Notice verification](../tools/check_netbird_notices.py) compares them
   with the pinned Git objects and the patched checkout.
4. **sing** - This shared dependency provides the UDP session queue used by
   sing-tun and the DNS handler. Check the upstream tag against both commit
   fields and the version in [the workspace check](../tools/check_native_workspace.py).
   Keep the bridge replacement at `../sing`. Review the
   [queue patch](../native/patches/sing.patch) and the original
   [license](../app/src/main/assets/licenses/sing-notice.txt) separately from
   sing-box. Recheck the first DNS packet during handler installation in
   both ordinary and race runs. A successful rerun alone cannot establish
   which layer lost a packet on Android.
5. Review any changes to the [bridge checksums](../native/bridge/go.sum), adapter and
   [distribution notices](../native/THIRD_PARTY.md). Keep the other engine,
   screens and provisioning schema unchanged for an isolated update.
   Document any required cross-module change separately.

The build manifest binds the sing patch digest alongside the engine lock
and bridge module files. For each ABI, find one `github.com/sagernet/sing`
component in the linked inventory. Check its requested version, local
module ID, base commit and patch digest. Replacing the module locally
keeps its existing identity in the inventory.

## Evidence required before promotion

Inspect the `native`, `jvm-and-apk` and `emulator` jobs for the same commit.

- **Clean build.** Start with a fresh runner and empty source directories.
  [The native build](../native/build_engine.sh) must reject reuse of any
  source checkout under `native/build`. On a stale directory or checksum
  failure, fix the input and start a clean run. Keep generated outputs out of Git.
- **Compatibility.** Inspect ordinary and race results for proxy payloads,
  DNS, SSH, XHTTP, cancellation and shutdown. Require the [hosted NetBird
  exchange](../native/check_hosted_netbird.sh) and [direct recovery cycle](../native/check_hosted_netbird_direct.sh)
  including the same identity across direct, VLESS and direct again.
  Repeat the Android handover and owner checks in the emulator matrix.
- **Binary contents.** [Inspect the AAR](../tools/check_native.py) for the
  bridge, sing-box, NetBird adapter and SDK on both `arm64-v8a` and `x86_64`.
  Keep the [application ABI filters](../app/build.gradle.kts) synchronized
  with both engine targets. AndroidX graphics helpers must ship only for
  those ABIs. An extra directory containing only graphics libraries can make
  an APK installable on a device that cannot load the VPN engine.
  Reject planned overlay engines. Check [APK ELF alignment](../tools/check_apk.py)
  and the workflow's ZIP alignment check for 16 KiB pages. Check [assets](../tools/check_apk_assets.py)
  against the lock and notices. [Release inventory](../tools/release_input.py)
  requires the two release JNI hashes to match their AAR counterparts.
- **Decision.** Compare the [build manifest](../tools/build_manifest.py)
  and unsigned release inventory with the baseline. Record changes and
  outstanding checks, including physical handovers and signing, separately.
  Stop promotion on missing or failed evidence. Keep the last accepted
  release available and revert the source update as a unit if needed.
  Follow [public-data rules](PUBLIC_DATA.md) for all evidence.
