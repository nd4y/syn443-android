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
These inventories cover the JNI libraries.

Validate the three local trees with
[check_local_engine_sources.py](../tools/check_local_engine_sources.py)
after preparing them, on both sides of the binding step and when producing
the inventory. The checker compares the file set and its contents with
the Git revision and accounts for the build's two formatting passes and
three test fixtures. The separate `syn443:trackedSourceSha256` property
covers the original production sources and module files of each local
module. The packaging job recomputes it independently from the checkout.

The metadata in both inventories records the eight APK notice paths and
their SHA-256 digests. The packaging job compares these with the original
files and checks the exact bytes in both Android variants. These entries
identify the shared notice set. They do not assign a license to a local
module or imply the notices are packaged in the AAR itself.

The [inventory generator](../tools/native_sbom.py) computes a separate
source version for each embedded module. For upstream sources the version
uses the base and patch digests. For local modules it uses the top-level
production Go files and resolved module files. The library digest identifies
the linked result across all modules. Toolchain and app versions are separate.

## Review compatibility before updating a source

The [compatibility matrix](../native/engine-compatibility.json) lists complete
combinations. Each row binds the host API, native orchestrator, proxy adapter
and NetBird adapter to the exact Binder surface and source lock. The current
matrix uses schema version 1 and declares Engine API 10. Its single row uses
ABI 1 for the orchestrator and proxy adapter and ABI 3 for NetBird.
The adapter accepts a recovery-only local binding without a setup key.
A previous attempt or completed registration must already exist for the
same SDK keys. Only a successful live start can establish the local receipt.
Reject ABI 2 because it cannot interpret this separate recovery instruction.
Every shipped combination needs its own complete CI run.

API 8 introduced `IEngineHost.beginTrialServiceCheck`. Its private
[ITrialServiceCheck](../app/src/main/aidl/io/syn443/android/vpn/ITrialServiceCheck.aidl)
handle lets the controller retrieve one observation of the proposed route
or cancel the check. API 9 added `IEngineHost.startTrial` to accept a single
candidate in a fresh process with a matching digest and a fixed boot-time
deadline.

API 10 appends `IEngineHost.beginRunningTrialCheck` after `startTrial`.
The controller requests a service observation through the running trial
engine using the session token, owner, target, candidate digest and time
limits. The transaction carries no candidate bytes and returns the same
one-use `ITrialServiceCheck` handle type. The checker rejects API versions
1 through 9 even if the native source lock is unchanged.

1. Review wire, lifecycle, DNS and cancellation changes. On a breaking
   change bump the corresponding `engineAPI`, `orchestratorABI` or
   `proxyAdapterABI` in [the bridge](../native/bridge/compatibility.go), or
   `AdapterABI` in [the NetBird adapter](../native/engine-netbird/compatibility.go).
   A changed Binder surface needs a new runtime identity. Do not reuse the
   same four versions and source lock for two different AIDL surfaces.
2. After updating the source pins below, hash the exact LF bytes of
   `native/engine-lock.json` into the row's `engineLockSha256` and the
   bridge's `engineLockSHA256`. For `aidlSha256` use
   `aidl_hash` in [the compatibility checker](../tools/check_engine_compatibility.py).
   It hashes the sorted, relative POSIX names and contents of every AIDL file
   under the main source set, with a NUL after each name and each payload.
3. Update [the host's `EXPECTED`](../app/src/main/kotlin/io/syn443/android/vpn/EngineCompatibility.kt)
   from the same row. The current format is `syn443/10/1/1/3/<engineLockSha256>`.
   Remove obsolete rows. Require [TestEngineCompatibilityIdentity](../native/bridge/compatibility_test.go)
   in ordinary and race runs, the [matrix rejection tests](../tools/test_engine_compatibility.py)
   and [EngineCompatibilityTest](../app/src/androidTest/kotlin/io/syn443/android/EngineCompatibilityTest.kt)
   on all three emulator APIs. The packaged test compares the actual JNI
   response with the host and rejects missing or substituted identities.
   Reject unsupported combinations and unreviewed components on either ABI.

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
4. **sing** - Follow the shared dependency procedure below when changing
   the UDP session queue used by sing-tun and the DNS handler.
5. Review any changes to the [bridge checksums](../native/bridge/go.sum), adapter and
   [distribution notices](../native/THIRD_PARTY.md). Keep the other engine,
   screens and provisioning schema unchanged for an isolated update.
   Document any required cross-module change separately.

### Update the shared sing dependency

1. Resolve the reviewed SagerNet/sing tag to a full commit. Set both
   `sources.sing.base` and `sources.sing.revision` to it. Match
   `SING_VERSION` and `SING_REVISION` in [the workspace check](../tools/check_native_workspace.py).
   Review the requirements in [the bridge](../native/bridge/go.mod) and
   [the NetBird adapter](../native/engine-netbird/go.mod). Keep the bridge
   replacement at `../sing`. Update the literal version in the read-only
   `go list` check in [native/build_engine.sh](../native/build_engine.sh).
2. Rebase [sing.patch](../native/patches/sing.patch) and record its exact
   digest in `sources.sing.patchSha256`. The current build requires
   `localWorkingPatch: true` and a nonempty patch. Copy the new tag's
   `LICENSE` byte for byte to [sing-notice.txt](../app/src/main/assets/licenses/sing-notice.txt).
   Review any digest change in [the APK notice test](../tools/test_apk_assets.py).
   The build also compares the notice with the checked-out license.
3. Inspect the original `common/udpnat2/service.go` before updating its
   SHA-256 in [the test overlay](../native/udp-guard/overlay.py). Check
   that each hook still has exactly one insertion point, one before the
   packet copy and one before enqueue. Keep both in `go test -overlay`.
4. Require [TestDNSFirstDatagramHandoff](../native/udp-guard/handoff_test.go)
   with both cache modes in ordinary and race runs. With the current
   upstream negative control, installing the handler during the copy must
   strand the first datagram. The patched code must deliver it exactly once.
   Installation after enqueue must succeed in both variants. Check the lock
   at enqueue and delivery of the second datagram as well.
5. If upstream already fixes the defect, stop the routine rebase. Preserve
   a separately pinned faulty source as the test-only negative control.
   Review the patch requirement, overlay and build checks together before
   adopting the fixed source. Keep the exactly-once checks on the shipped
   implementation. These tests alone cannot identify the cause of an
   Android DNS timeout.
6. Update the [workspace](../tools/test_native_workspace.py),
   [linked inventory](../tools/test_overlay_engine_inventory.py) and
   [SBOM](../tools/test_native_sbom.py) fixtures. Keep rejected versions
   distinct from the new pin. Refresh the compatibility row above and
   require [the manifest tests](../tools/test_build_manifest.py). For each
   ABI, find one `github.com/sagernet/sing` component in the linked inventory.
   Check its requested version, local module ID, base commit and patch
   digest against the lock and build manifest.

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
- **Decision.** Compare both JNI inventories, the [build manifest](../tools/build_manifest.py)
  and unsigned release inventory with the baseline. A patch-only update can
  change the module's `src-` version while the upstream revision shown in the
  app stays the same. Updating the lock constant also changes the bridge's
  source version. Explain any other module changes. Record outstanding
  checks, including physical handovers and signing, separately.
  Stop promotion on missing or failed evidence. Keep the last accepted
  release available and revert the source update as a unit if needed.
  Follow [public-data rules](PUBLIC_DATA.md) for all evidence.
