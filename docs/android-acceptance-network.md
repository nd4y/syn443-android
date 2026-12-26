# Android network acceptance

The results below apply to [Android 72a01578](https://github.com/nd4y/syn443-android/commit/72a01578bbbdfcf23ac9c5dbe61e3d0e7a545cee).
[Actions run 50640177433](https://github.com/nd4y/syn443-android/actions/runs/50640177433)
passed all eight jobs. The merge to main at 2b8bd641 retained the same tree.
The counts below are selected cases from the complete reports. Each selected
case passed exactly once per environment.

## AC16 - Peer diagnostics

The API 29, 35 and 37 XML reports contain the same 21 cases per emulator.
NetBirdPagingUiTest covers paging, slow starts and cancellation.
PeerStartGateTest covers duplicate commands and stale owners.
NetBirdProbeEvidenceTest and NetBirdReportTest keep historical and partial
results separate, and distinguish ICMP silence from a disconnected peer.

The [native job](https://github.com/nd4y/syn443-android/actions/runs/50640177433/job/156258910130)
passed these cases in both the ordinary and race suites.

- TestDiagnosticEpochRetiresRunningPageAndAcceptsNewJob
- TestQueuedDiagnosticRejectsChangedNetworkBeforeRoster
- TestDiagnosticCancellationBeforeRosterReturnsCannotStartLateProbes
- TestLocalDiagnosticCacheProgressDoesNotWaitForBlockedSdkRoster
- TestDiagnosticPeerTimeoutCannotPublishLateSDKSuccess
- TestReportViewDiagnosticTargetsAndCoverageRemainBounded
- TestReportViewPartialCancelledAndInvalidTargetsNeverClaimComplete
- TestDiagnosticsAreAsynchronousBoundedAndCancellable

The suite exercises controlled network changes and synthetic peer rosters.
Cloud provisioning, live group permissions and physical recovery times
require separate acceptance.

## AC45 - Context of failed paths

Three RouteHealthMemoryTest cases on the JVM cover temporary quarantine,
authorization failure and isolation across traffic classes. Seven Android
cases on each of API 29, 35 and 37 cover the managed route lifecycle.

- AdaptivePathContinuityTest checks compatible rebinds, cooldown duration,
  changes in authority or policy and physical network round trips.
- ManagedAdaptiveRoutesTest checks independent search on another transport
  and rejects reports from an earlier engine or network.
- AssignedPolicyRuntimeContinuityTest checks downgrade, scope, mode and boot.

These checks cover the validity of stored decisions. The recovery latency
and endurance criteria belong to AC12 and AC13.

## Automatic reserve selection and rejected policies

The AC10 emulator scenario starts the VPN with one tap on the app screen.
It waits for a stable, enabled control in the app and fails on an uncertain tap.
The elapsed time in the Actions log includes host and emulator overhead from
the primary outage to the first confirmed payload on the reserve.
[Protected run 51053644939](https://github.com/nd4y/syn443-android/actions/runs/51053644939)
measured 94,912 ms on API 29, 93,799 ms on API 35 and 93,678 ms on API 37.0.
The signed decision required four successful reserve checks. A request outside
the selector still reached the unavailable primary. AC12 measures a different
event, the transition between physical networks.

An engine request reserves the signed minimum switch interval. An explicit
rejection can release that reservation only when a new batch still observes
the previous path. Every confirmation must be measured again, and the next
request uses a different receipt. Accepted switches, missing replies, stale
replies and a changed path keep the interval in force. The admission and
Android snapshot tests exercise these cases independently of the AC10 timing.

After those assertions, AC51 delivers four invalid decisions over the same
enrolled session. The original selector and reserve are already serving
traffic. Three decisions carry signed, correctly hashed unsupported fields.
One carries an invalid inner signature under a valid outer signature.
Each case now requires one socket from the separate test APK through the
same VPN. The peer must read a fresh challenge response and EOF, the reserve
must confirm the matching write, and the selector must still report that
measured path. A failed transfer ends the trial without replay. The driver
also requires unchanged activation and device identity, and no accepted
activation report for the rejected revision. JVM tests separately verify
the rejection boundary with a positive control for the same revision.

## Wi-Fi handover and TCP selection

A validated Wi-Fi handover can spend its early check on a TLS timeout.
If that retry sees two closed TLS handshakes and the engine acknowledges
the reserve comparison, the next existing controller tick may confirm
the connection after the comparison window, minimum spacing and health
backoff. The check is single use and bound to the same applied network,
policy, target and engine. Neither a submitted comparison nor its receipt
changes connection health. Only an owned HTTPS response restores it.

In debug shell status, `finalTcpObservation` samples the live default
URLTest TCP selection. A positive serial starts at one. Compare increases
only within one continuously owned engine session and applied network
epoch. Missing or zero observations have no evidentiary value. The serial
is a lower bound on observed selections. A change and immediate return
between samples can be missed. Sampling does not expose a member name,
fingerprint or endpoint and never launches a probe. No inference about
UDP, the cause of the switch or the route of a particular connection can
be made from the counter. Verify independent HTTPS and VPN ownership
separately, before and after each network change.
