"""Require actual native diagnostic regression outcomes, independently of build success."""
import json
from pathlib import Path
import sys

TRANSPORT_REQUIRED = {
    'TestWireGuardInboundGuardCannotShadowApplicationTun',
    'TestWireGuardProbeRequiresUDPOnEveryCarrierAndKeepsExistingIDs',
    'TestWireGuardEndpointUsesVerifiedURLTestDatagramPath',
    'TestWireGuardLocalRepliesSurviveRejectedPeerFlows',
    'TestWireGuardLocalIPv6DNSViaURLTest',
    'TestLocalActivityBounds',
    'TestLocalActivityConcurrentAccountingAndRetirement',
    'TestLocalActivityOnlyForLiveLocalRuntime',
    'TestLocalActivitySkipsWireGuardGuardAndKeepsEndpointIndex',
    'TestLocalActivityTracksTUNRuleIdentityAndDefault',
    'TestLocalBinaryRulesFollowChainedDefaultAndIsolateReplacements',
    'TestLocalCacheLeavesSelectionToControllerAndPersistsRuleSets',
    'TestLocalGroupsAreIndexedAndBoundToOneLiveSession',
    'TestLocalGroupsHideFailedURLTestChoiceBeforeNextScan',
    'TestLocalGroupsObserveURLTestButCannotOverrideIt',
    'TestLocalRoutesMixedDNSRejectsInvalidBindings',
    'TestLocalRoutesMixedDNSRouting',
    'TestLocalRoutesMixedDNSRouting/home',
    'TestLocalRoutesMixedDNSRouting/other',
    'TestLocalRoutesMixedDNSRouting/mobile',
    'TestLocalRoutesMixedDNSRouting/home/before_refresh',
    'TestLocalRoutesMixedDNSRouting/home/after_refresh',
    'TestLocalXHTTPImportedOptions',
    'TestLocalReplyIgnoresIncompleteAndAmbiguousChoices',
    'TestLocalReplyRetiresWithWindowAndKeepsTransportsSeparate',
    'TestLocalReplyExcludesNestedDialAndSharedCarrier',
    'TestLocalReplyBoundsAndConcurrentObservation',
    'TestLocalReplyTCPKeepsSelectedChainAcrossSwitch',
    'TestLocalReplyUDPKeepsSelectedVLESSAcrossSwitch',

    'TestPrivateCatalogueHTTPToSOCKSToSSHToXHTTP',
    'TestPrivateCatalogueHTTPToSOCKSToSSHToXHTTP/valid',
    'TestPrivateCatalogueHTTPToSOCKSToSSHToXHTTP/wrong-host',
    'TestPrivateCatalogueHTTPToSOCKSToSSHToXHTTP/wrong-uuid',
    'TestRegisteredHTTPSAndSOCKS5EntryToXHTTPAndSSH',
    'TestRegisteredSOCKS5AuthenticatedUDPAssociation',
    'TestRegisteredXHTTPClientServerMatrix',
    'TestRegisteredXHTTPBlockedUDPDoesNotRetryOnTCP',
    'TestRegisteredSSHPasswordHostKeyAndActualChannelPayload',
    'TestRegisteredSSHRejectsUDPWithoutDirectFallback',
    'TestRegisteredSSHKeyThroughXHTTP',
    'TestRegisteredSSHRejectsUnsafeConfiguration',
    'TestRegisteredVLESSIPv6Loopback',
    'TestRegisteredSSHIPv6Loopback',
    'TestRegisteredProxyDNSAAAAIPv6',
    'TestRegisteredDNSAAAAIPv6ThroughSSHToXHTTP',
    'TestRegisteredDNSAAAAIPv6ThroughVLESSToH3XHTTP',
    'TestRegisteredDNSAAAAIPv6ThroughSOCKS5ToH3XHTTP',
    'TestRegisteredDNSAAAA',
    'TestRegisteredDNSAAAAThroughSSH',
    'TestRegisteredDNSAAAAThroughXHTTP',
    'TestRegisteredDNSAAAAThroughH3XHTTP',
}
TRANSPORT_REQUIRED.update('TestRegisteredDNSAAAAIPv6ThroughSOCKS5ToH3XHTTP/' + case for case in (
    'valid', 'wrong-password', 'wrong-exit-uuid'))
TRANSPORT_REQUIRED.update('TestRegisteredDNSAAAAIPv6ThroughVLESSToH3XHTTP/' + case for case in (
    'valid', 'wrong-carrier-uuid', 'wrong-exit-uuid'))
TRANSPORT_REQUIRED.update('TestRegisteredHTTPSAndSOCKS5EntryToXHTTPAndSSH/' + case for case in (
    'valid', 'wrong-root', 'wrong-name', 'wrong-connect-password', 'wrong-socks-password'))
TRANSPORT_REQUIRED.update('TestRegisteredSOCKS5AuthenticatedUDPAssociation/' + case for case in (
    'valid', 'wrong-user', 'wrong-password'))
_XHTTP_MODES = ('auto', 'packet-up', 'stream-up', 'stream-one')
TRANSPORT_REQUIRED.update(
    f'TestLocalXHTTPImportedOptions/{mode}/{case}'
    for mode in ('packet-up', 'stream-one') for case in ('valid', 'wrong-uuid'))
TRANSPORT_REQUIRED.update(
    f'TestRegisteredXHTTPClientServerMatrix/{version}/{client}/{server}'
    for version in ('h2', 'h3') for client in _XHTTP_MODES for server in _XHTTP_MODES)
TRANSPORT_REQUIRED.update('TestRegisteredSSHPasswordHostKeyAndActualChannelPayload/' + case for case in (
    'none', 'password', 'host-key', 'refused'))
TRANSPORT_REQUIRED.update('TestRegisteredSSHIPv6Loopback/' + case for case in (
    'valid', 'wrong-host', 'denied-destination'))
TRANSPORT_REQUIRED.update(
    f'TestRegisteredDNSAAAAIPv6ThroughSSHToXHTTP/{transport}/{scenario}'
    for transport in ('udp', 'tcp') for scenario in ('valid', 'wrong-host', 'wrong-uuid'))
TRANSPORT_REQUIRED.update(
    f'TestRegisteredProxyDNSAAAAIPv6/{path}/{case}'
    for path in ('https-connect', 'socks5-udp') for case in ('valid', 'wrong-password'))
TRANSPORT_REQUIRED.update('TestRegisteredSSHKeyThroughXHTTP/' + case for case in (
    'plain', 'encrypted', 'rotated-pin', 'wrong-key', 'wrong-host', 'wrong-uuid', 'denied-destination'))
TRANSPORT_REQUIRED.update('TestRegisteredSSHRejectsUnsafeConfiguration/' + case for case in (
    'missing-pin', 'empty-pin', 'blank-pin', 'invalid-pin', 'multiline-pin',
    'too-many-pins', 'oversized-pin', 'local-key', 'invalid-key', 'wrong-passphrase'))
TRANSPORT_REQUIRED.update(
    f'TestRegisteredVLESSIPv6Loopback/{transport}/{network}/{case}'
    for transport in ('tls', 'xhttp-h2', 'xhttp-h3') for network in ('tcp', 'udp')
    for case in ('valid', 'wrong-uuid'))
TRANSPORT_REQUIRED.update(
    f'TestRegisteredDNSAAAA/{transport}/{case}'
    for transport in ('udp', 'tcp', 'tls', 'https', 'quic', 'h3')
    for case in (('valid',) if transport in ('udp', 'tcp') else ('valid', 'wrong-trust-root')))
TRANSPORT_REQUIRED.update(
    f'TestRegisteredDNSAAAAThroughSSH/{transport}/{case}'
    for transport in ('tcp', 'tls', 'https')
    for case in (('valid', 'wrong-host') if transport == 'tcp' else ('valid', 'wrong-host', 'wrong-trust-root')))
TRANSPORT_REQUIRED.update(
    f'TestRegisteredDNSAAAAThroughXHTTP/{transport}/{case}'
    for transport in ('udp', 'tcp', 'tls', 'https', 'quic', 'h3')
    for case in ('valid', 'wrong-uuid', 'wrong-entry-auth'))
TRANSPORT_REQUIRED.update(
    f'TestRegisteredDNSAAAAThroughH3XHTTP/{transport}/{case}'
    for transport in ('udp', 'tcp', 'tls', 'https', 'quic', 'h3')
    for case in ('valid', 'wrong-uuid'))

TRANSPORT_REQUIRED.update(
    f'{group}/{transport}/wrong-trust-root'
    for group in ('TestRegisteredDNSAAAAThroughXHTTP', 'TestRegisteredDNSAAAAThroughH3XHTTP')
    for transport in ('tls', 'https', 'quic', 'h3'))
TRANSPORT_REQUIRED.add('TestRegisteredXHTTPModeDatagrams')
TRANSPORT_REQUIRED.update(
    f'TestRegisteredXHTTPModeDatagrams/{version}/{mode}/{transport}'
    for version in ('h2', 'h3') for mode in ('packet-up', 'stream-up', 'auto')
    for transport in ('udp6', 'udp', 'tcp', 'tls', 'https', 'quic', 'h3'))

REQUIRED = {
    'TestUnderlayCloseCancelsPendingDial',
    'TestUnderlayNetworkChangeCancelsPendingDial',
    'TestUnderlayResetClosesConnectionsAndAllowsReconnect',
    'TestVLESSDetourRechecksTCPBeforeEachDial',
    'TestVLESSDetourRequiresTCPOnEveryLeaf',
    *('TestVLESSDetourRequiresTCPOnEveryLeaf/' + case for case in (
        'tcp', 'dual', 'udp', 'missing', 'empty', 'unrecognized')),
    'TestDiagnosticEpochRetiresRunningPageAndAcceptsNewJob',
    'TestDiagnosticEpochDropsBlockedSDKReadAndKeepsSampler',
    'TestDiagnosticEpochRejectsPublicationsDuringOverlappingUpdates',
    'TestDiagnosticEpochControlStabilityRestartsBetweenTicks',
    'TestQueuedDiagnosticRejectsChangedNetworkBeforeRoster',
    'TestQueuedDiagnosticCannotBorrowReplacementOwner',
    'TestQueuedDiagnosticRejectsExpiredLeaseBeforeRoster',
    'TestQueuedDiagnosticRechecksLeaseAfterRoster',
    'TestQueuedDiagnosticAdmissionCannotBlockHost',
    'TestLocalDiagnosticCacheProgressDoesNotWaitForBlockedSdkRoster',
    'TestDiagnosticCacheCannotBorrowTheGlobalReplacementOutbound',
    'TestDiagnosticCacheCannotPublishAfterStopWhileLocalReadIsPending',
    'TestBlockedDiagnosticRosterReportsTimeoutWithoutReplacementWorkersOrLateSuccess',
    'TestDiagnosticCancellationBeforeRosterReturnsCannotStartLateProbes',
    'TestDiagnosticDeadlineIncludesRosterAndFreezesHungPeerReport',
    'TestDiagnosticPeerTimeoutCannotPublishLateSDKSuccess',
    'TestDiagnosticPeerReplyCannotOutliveLease',
    'TestDiagnosticPeerFailureCannotOutliveOwner',
    'TestDiagnosticTerminalCallbacksCannotAdvanceRetiredCursor',
}
PATH_REQUIRED = {
    'TestPrivateTCPReplyRequiresWinningRoutedStream',
    'TestPrivateTCPReplyRejectsUnboundAndRetiredChoices',
    'TestPrivateDNSRcodeRequiresTypedFailure',
    'TestPrivateAdmittedDNSFailureKeepsFiniteCauseWithoutRootRefusalOrProof',
    'TestPrivateLazyTLSHandshakeDNSFailureKeepsFiniteCauseWithoutProof',
    'TestPrivateDNSWitnessFollowsOnlyDecisiveFailures',
	'TestPrivateIngressRefusalDistinguishesActualRootFromDownstreamCONNECT',
	'TestPrivateIngressRefusalCannotOutliveExactOwnerCompletion',
	'TestCheckPlanV2IngressFailureIsOnlyTheDecisiveLeaf',
    'TestPrivateCheckedFailureRequiresAdmittedDispatchWithoutRevokingActiveFlows',
    'TestPrivateProbeDialObservationRejectsLocalQuotaPanicAndNilResults',
    'TestPrivateAdaptiveOwnerReportsFreshCheckFailuresWithoutProofOrProxyVerdict',
    'TestPrivateAdaptiveWireStrictClosedShapeAndCanonicalOwnership',
    'TestPrivateAdaptiveWireRejectsUnboundGroupsAndUnsafeCatalogue',
    'TestPrivateAdaptiveWireParserAndByteBounds',
    'TestPrivateAdaptiveWireFullFiveHundredCatalogueFitsWithoutTruncation',
    'TestPrivateAdaptiveOwnerRealTwoHopReceiptAndLocalContextBindings',
    'TestPrivateAdaptiveOwnerCancellationRetainsWorkerAndPermitUntilActualExit',
    'TestPrivateAdaptiveOwnerLeaseUnknownConstructorAndAdmissionFailClosed',
    'TestAdaptiveRuntimePreflightRetainsClosedWireAndWholeRenderedBounds',
    'TestAdaptiveRuntimeExportedCommandsRequireActualTwoHopReceiptAndNativeEpoch',
    'TestAdaptiveRuntimeSharedBootDeadlinePreventsAnotherProbe',
    'TestPrivateCandidateRegistryClonesParentAndNeverBorrowsDefault',
    'TestPrivateCandidateFailureOwnsPartialObjectsAndClosesInReverse',
    'TestPrivateCandidateRejectsInvalidPathsAndClosePanicCannotOrphanEarlierNodes',
    'TestPrivatePoolRealTrafficHoldAndConfiguredCapacity',
    'TestPrivatePoolBlockedConstructionCannotPublishAfterScopeChange',
    'TestPrivatePoolRetirementFailureAndBlockedCloseKeepReservations',
    'TestPrivateTrafficRealTCPLeaseAndGracefulDrain',
    'TestPrivateTrafficPacketsAndLateReadCannotOutliveContext',
    'TestPrivateTrafficPartialDialPanicAndLateOwnerKeepCapacity',
    'TestPrivateSelectionRealFreshSwitchPinsAndBoundsDrain',
    'TestPrivateSelectionProofBindingsFreshnessAndSharedPins',
    'TestPrivateSelectionBlockedProbeCannotBeReplacedOrPublishLate',
    'TestPrivateCatalogueOwnsNormalizedProfilesAndRuntimeFactory',
    'TestPrivateCatalogueXHTTPXMUXCarriesPayloadThroughDeclaredChain',
    'TestPrivateCatalogueRejectsNoncanonicalUnsafeAndSubstitutedOptions',
    'TestPrivateCatalogueSSHHostPinBoundaries',
    'TestPrivateCatalogueBoundsContextAndFreshTypedConstruction',
    'TestPrivatePoolWorkBudgetCannotPublishLateOrCancelPublishedOwners',
    'TestRouteExitCountryStrictTargetsAndJSON',
    'TestRouteExitCountryUsesExactCandidateAndVerifiedTLS',
    'TestRouteExitCountryRejectsUnboundedFramingAndLateEvidence',
    'TestRouteCheckWireCannotDiscardDuplicateCaseOrForeignPredicates',
    'TestPrivateSelectionHardExitMismatchWithdrawsOnlyItsGroup',
    'TestPrivateSelectionUncertainExitEvidenceKeepsCurrentAuthority',
    'TestPrivateSelectionChecksAggregateBootBudgetBeforeNextTarget',
    'TestPrivateSelectionBlockedGroupCloseCannotBlockOtherFlowWithdrawal',
    'TestPrivateAdaptiveHubRealTwoHopCommitDrainAndRebuild',
    'TestUnknownUnderlayRequiresUniversalEntryAndFreshRealPayloadProof',
    'TestHalfOpenDeadlineRemainsBoundThroughActualNativeSelection',
    'TestPrivateAdaptiveHubStrictPlansModesReceiptsAndFreshness',
    'TestPrivateAdaptiveHubBoundedCacheRetainsActualOwnership',
    'TestPrivateAdaptiveHubBusyAndStopRequireActualOwnerExit',
    'TestPrivateAdaptiveOutboundRealBoxTwoHopSwitchAndNoFallback',
    'TestPrivateAdaptiveOutboundReferenceBindingAndInitialization',
    'TestPrivateAdaptiveOutboundRejectsForeignFactoriesAndClosedOptions',
    'TestPrivateAdaptiveOutboundStopRequiresActualHubRetirement',
}


PATH_REQUIRED.update({'TestPrivatePathHintSixteenSelectorSlotsAndFiniteErrorClassification', 'TestPrivatePathHintRequiresThreeFailuresInsideOneCompletionWindow', 'TestPrivatePathHintLifetimeSurvivesExpiredDialBudgetAndThirtySecondAge', 'TestPrivatePathHintRealTCPFailuresAreDistinctBoundedAndNonVerdict', 'TestPrivatePathHintDrainingAAndReselectedARejectOldFlowTokens', 'TestPrivatePathHintClockRollbackAndSafeIntegerOverflowDisableOnlyHintLane', 'TestPrivatePathHintCancellationQuotaDeadlinesEOFUnknownAndPanicStayLocal', 'TestPrivatePathHintIOUsesOnlyPoolLockAndHeartbeatKeepsExactSelectedACK'})

STOP_REQUIRED = {
    'TestRetirementStackClassifiesOnlyAStopOnTheSameStack',
    'TestRetirementStackObservesRealBlockedCancellationWithoutOwnerLock',
}

TRIAL_RUNTIME_REQUIRED = {
    'TestTrialDeadlineCrossedDuringStart',
    'TestTrialHostConcurrentOrdinaryAndTemporaryAreDisjoint',
    'TestTrialHostRejectsNonDedicatedOwnerAndReentry',
    'TestTrialKernelDeadlineRetiresOnlyItsOwnProcess',
    'TestTrialLeaseConcurrentTerminalTransitions',
    'TestTrialLeaseRejectsRuntimeUpdatesAndRevokesOnce',
    'TestTrialLeaseStopsTunOnClockFault',
    'TestTrialLeaseWindowBoundaries',
    'TestTrialPlatformRefusesLateEffectsAndClearsDNS',
    'TestTrialRuntimeBuildsExactCandidateAndCannotOutliveRevocation',
    'TestTrialRuntimeConfigMatchesAndroid',
    'TestTrialRuntimeConfigPreservesDetours',
    'TestTrialRuntimeConfigRejectsAlteredCandidates',
    'TestTrialWatchdogArmFailureNeverStarts',
}

TRIAL_SERVICE_REQUIRED = {
    'TestRunningTrialRequiresRenderedFinalAndHash',
    'TestRunningTrialRefusesCrossedExchangeModes',
    'TestRunningTrialRefusesStaleAuthority',
    'TestRunningTrialFailsOnRevocationBeforeDial',
    'TestTrialCloseWaitsForTheSameSocket',
    'TestRunningTrialWireUsesRegisteredFinalOnly',
    'TestRunningTrialWireUsesRegisteredFinalOnly/two-hop',
    'TestRunningTrialWireUsesRegisteredFinalOnly/system-trust',
    'TestRunningTrialWireUsesRegisteredFinalOnly/refused',
    'TestRunningTrialWireRequiresBoundDefault',
    'TestRunningTrialWireCancelsBlockedReply',
    'TestRunningTrialWireCancelsBlockedReply/network',
    'TestRunningTrialWireCancelsBlockedReply/cancel',
    'TestRunningTrialWireDeadlineDuringTLS',
    'TestRunningTrialWireDeadlineDuringTLS/just-before',
    'TestRunningTrialWireDeadlineDuringTLS/at-deadline',
    'TestTrialServiceAbandonedHandleExpiresWithoutExchange',
    'TestTrialServiceAdmissionBoundsAndSingleUse',
    'TestTrialServiceBaselineDoesNotSubstituteDNS',
    'TestTrialServiceHTTPSExactRequestAndBoundedReply',
    'TestTrialServiceHTTPSRejectsAmbiguousResponses',
    'TestTrialServiceHTTPSRejectsUntrustedOrCancelledExchange',
    'TestTrialServicePreparedHandleCannotOutliveAuthority',
    'TestTrialServiceRetirementFailureNeverReleasesReservation',
    'TestTrialServiceRouteBindsExactBytesAndBounds',
    'TestTrialServiceRouteCompiledDetours',
    'TestTrialServiceRouteKotlinCandidate',
    'TestTrialServiceRouteRejectsAmbiguousPaths',
    'TestTrialServiceRouteRejectsProfileSubstitution',
    'TestTrialServiceURLBoundToControlOrigin',
    'TestTrialServiceWireConnectAndTwoHopRetireOnce',
    'TestTrialServiceWireConnectAndTwoHopRetireOnce/http',
    'TestTrialServiceWireConnectAndTwoHopRetireOnce/socks-http',
    'TestTrialServiceWireConnectAndTwoHopRetireOnce/system-trust',
    'TestTrialServiceWireNetworkChangeCancelsBlockedReply',
    'TestTrialServiceWireNetworkChangeCancelsBlockedReply/cancel',
    'TestTrialServiceWireNetworkChangeCancelsBlockedReply/network',
    'TestTrialServiceWireRefusalsNeverUseDirect',
    'TestTrialServiceWireRejectsProbeOverlap',
    'TestTrialServiceWireSuspendBeforeGet',
    'TestTrialServiceWireSuspendBeforeGet/at-deadline',
    'TestTrialServiceWireSuspendBeforeGet/just-before',
}

ASSIGNED_REQUIRED = {
    'TestAssignedRouteWholeApprovedProfileHasSeparateOneShotReport',
    'TestAssignedRouteReferenceDeadlineAndRuntimeBoundariesDenyBeforeIO',
    'TestAssignedRoutePreparedHandleCannotSurviveOwnerChange',
    'TestAssignedRouteCancelledBlockedWorkerRetainsSharedSlotUntilExit',
    'TestAssignedRouteLateCancelAndOrdinaryCancelCannotRevokeAnotherHandle',
    'TestAssignedRouteDeadlineCannotBeRenewedByReadbackOrStart',
    'TestAssignedRouteBusyOrdinaryOwnerCannotBeCancelledByRefusedDiagnostic',
    'TestAssignedRouteExpiredNativeBudgetCannotClaimCompletedProfile',
}

def verify(lines, required=REQUIRED, expected_package='io.syn443/engine-netbird'):
    state = {}
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line)
        assert isinstance(row, dict), 'Invalid native test record'
        action, package, test = (row.get(k) for k in ('Action', 'Package', 'Test'))
        assert isinstance(action, str) and isinstance(package, str), 'Invalid native test metadata'
        assert test is None or isinstance(test, str), 'Invalid native test name'
        if package != expected_package or test not in required or action not in {'run', 'pass', 'fail', 'skip'}:
            continue
        if action == 'run':
            assert test not in state, 'Duplicate required native test'
            state[test] = 'running'
        else:
            assert action == 'pass' and state.get(test) == 'running', 'Required native regression failed, skipped or missing its start'
            state[test] = 'passed'
    assert state == {name: 'passed' for name in required}, 'Missing required native regression outcomes'
    return len(state)


if __name__ == '__main__':
    modes = {
        (): (REQUIRED, 'io.syn443/engine-netbird'),
        ('--transport-matrix',): (TRANSPORT_REQUIRED, 'io.syn443/bridge'),
        ('--path-candidates',): (PATH_REQUIRED, 'io.syn443/bridge'),
        ('--route-graph',): ({'TestPublicCandidateSeparatesDeclaredExitFromGroupIntent'}, 'io.syn443/routegraph'),
        ('--trial-service',): (TRIAL_SERVICE_REQUIRED, 'io.syn443/bridge'),
        ('--trial-runtime',): (TRIAL_RUNTIME_REQUIRED, 'io.syn443/bridge'),
        ('--assigned-route',): (ASSIGNED_REQUIRED, 'io.syn443/bridge'),
        ('--retirement-stack',): (STOP_REQUIRED, 'io.syn443/bridge'),
    }
    mode = tuple(sys.argv[2:])
    assert mode in modes, 'Unsupported evidence mode'
    path = Path(sys.argv[1])
    assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Missing or unbounded native test evidence'
    with path.open(encoding='utf-8') as source:
        count = verify(source, *modes[mode])
    print(f'Native regressions: {count} actual passes, zero failed/skipped/missing cases')
