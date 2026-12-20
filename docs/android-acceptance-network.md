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
