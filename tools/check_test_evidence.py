from pathlib import Path
import os,re,sys,xml.etree.ElementTree as ET
root=Path(__file__).resolve().parent.parent
mode=sys.argv[1]
if mode=="root-rotation":
    paths=[Path(os.environ['RUNNER_TEMP'])/'syn443-root-rotation-private/result.xml']
    minimum=1
elif mode=="jvm":
    paths=list((root/"core/decision/build/test-results/test").glob("TEST-*.xml"))
    minimum=21
elif mode=="emulator":
    paths=list((root/"app/build/outputs/androidTest-results").rglob("TEST-*.xml"))
    minimum=562
elif mode=="host":
    paths=list((root/"core/host-lifecycle/build/test-results/test").glob("TEST-*.xml"))
    minimum=23
elif mode=="recovery":
    paths=list((root/"core/recovery/build/test-results/test").glob("TEST-*.xml"))
    minimum=15
elif mode=="policy":
    paths=list((root/"core/policy/build/test-results/test").glob("TEST-*.xml"))
    paths.extend((root/"core/policy/build/test-results/measurementScopeInteropTest").glob("TEST-*.xml"))
    paths.extend((root/"core/policy/build/test-results/supportStatusInteropTest").glob("TEST-*.xml"))
    paths.extend((root/"core/policy/build/test-results/localTrialInteropTest").glob("TEST-*.xml"))
    paths.extend((root/"core/policy/build/test-results/subscriptionExpiryInteropTest").glob("TEST-*.xml"))
    minimum=31
elif mode=="observability":
    paths=list((root/"core/observability/build/test-results/test").glob("TEST-*.xml"))
    minimum=10
elif mode=="health":
    paths=list((root/"core/health/build/test-results/test").glob("TEST-*.xml"))
    minimum=23
elif mode=="identity":
    paths=list((root/"core/identity/build/test-results/test").glob("TEST-*.xml"))
    minimum=249
    from coverage_evidence import IDENTITY_CLASSES, verify_classes
    verify_classes(root/"core/identity/build/reports/jacoco/test/jacocoTestReport.xml", IDENTITY_CLASSES)
else: raise SystemExit("unknown evidence type")
assert paths,"No JUnit XML evidence produced"
cases=[]
for path in paths:
    doc=ET.parse(path).getroot()
    for case in doc.iter("testcase"):
        if not case.attrib.get("classname","").startswith("io.syn443."): continue
        assert not any(case.find(k) is not None for k in ("skipped","failure","error")),(path,case.attrib)
        cases.append(case)
assert len(cases)>=minimum,(mode,len(cases),minimum)
identities=[(c.get("classname"),c.get("name")) for c in cases]
assert len(identities)==len(set(identities)), "Duplicate actual test outcomes"
if mode == "identity":
    assert ("io.syn443.identity.BootstrapTrustTest", "registeredTransferPinsTheDeviceAndRequiresBothLoginAndNewSession") in identities
if mode == "host":
    from native_dispatch_owner import verify as verify_native_dispatch_owner
    verify_native_dispatch_owner(root, identities)
if mode in ("identity", "emulator"):
    from renewed_activation_evidence import verify as verify_renewed_activation
    verify_renewed_activation(root, mode, identities)
if mode == "emulator":
    from native_dispatch_owner import verify_emulator as verify_native_dispatch_emulator
    verify_native_dispatch_emulator(root, identities)
    from collect_public_emulator import require_failover
    require_failover(cases)
ROOT_ROTATION_REQUIRED = ('io.syn443.android.EnrolledVpn', 'enrolledApkRootRotationRetainsBindingAndRejectsRetiredInvitation')
if mode == "root-rotation":
    assert identities == [ROOT_ROTATION_REQUIRED], "Missing exact installed APK root migration outcome"
    raw = ET.parse(paths[0]).getroot()
    assert raw.tag == 'testsuite' and len(list(raw.iter('testcase'))) == 1, "Unexpected root migration report cases"
    assert {key: raw.get(key) for key in ('tests', 'failures', 'errors', 'skipped')} == {
        'tests': '1', 'failures': '0', 'errors': '0', 'skipped': '0'}, "Incomplete root migration report counters"
if mode == "emulator":
    codec_cleanup = {
        ("io.syn443.android.ChatCodecShutdownTest", "terminalCompletionOrErrorIsNeverCancelledAgain"),
        ("io.syn443.android.ChatCodecShutdownTest", "startupCancellationYieldsToTerminalCallbackWithoutChangingTheJobResult"),
        ("io.syn443.android.ChatCodecShutdownTest", "stalledStartupAndActiveExportAreEachCancelledOnce"),
    }
    assert codec_cleanup <= set(identities), "Missing video cancellation cleanup outcomes"

if mode == "emulator":
    realm_journal = {
        ("io.syn443.android.RealmLoginJournalTest", "realmReceiptSwitchesBothSlotsAndRecreatesOnlyApprovedCapabilities"),
        ("io.syn443.android.RealmLoginJournalTest", "interruptedRealmSwitchKeepsOldOwnerAndBothOldFilesAcrossRestartAndRetry"),
        ("io.syn443.android.RealmLoginJournalTest", "realmTransferRejectsWrongIdentityBindingRootsFloorAndReplayBeforeWrites"),
        ("io.syn443.android.RealmLoginJournalTest", "corruptNewSlotNeverFallsBackToTheOldOwnerOrAnotherNamespace"),
        ("io.syn443.android.RealmLoginJournalTest", "oldApprovalCannotAuthorizeTheNewRealmWhenReceiptStorageFails"),
    }
    assert realm_journal <= set(identities), "Missing registered transfer or recovery outcomes"

if mode == "emulator":
    expressive_controls = {
        ("io.syn443.android.AccountNavigationTest", "restartingCannotLaunchThePreviousBrowserRequest"),
        ("io.syn443.android.AccountNavigationTest", "stalledLoginReleasesBothActionsWithoutSubmittingTwice"),
        ("io.syn443.android.ExpressiveNavigationTest", "expressiveDarkThemeAndBackButtonRespectTheNavigationGuard"),
        ("io.syn443.android.ExpressiveNavigationTest", "compactHomeLinksTargetDistinctActivitiesAndNeverStartIncidentOrPairing"),
        ("io.syn443.android.ExpressiveNavigationTest", "scannerPreviewAndBackRemainReachableWhileInstructionsWrap"),
        ("io.syn443.android.ExpressiveNavigationTest", "compactUpdatesExposeOnlyPermittedStepsAndRecoverAfterCancellation"),
        ("io.syn443.android.HomeDestinationRoundTripTest", "homeDestinationsOpenRealScreensAndBackReturnsToTheSameHome"),
        ("io.syn443.android.MobileDestinationsTest", "selectedDeviceIsInViewAndBackReturnsToTheInventory"),
        ("io.syn443.android.MobileDestinationsTest", "invalidSearchExplainsWhySubmissionIsDisabled"),
        ("io.syn443.android.MobileDestinationsTest", "chatBackProtectsTextAndReturnsToTheInbox"),
        ("io.syn443.android.MobileDestinationsTest", "compactChatKeepsHistoryAndSendReachable"),
        ("io.syn443.android.MobileDestinationsTest", "queuedMessageRemovalRequiresCurrentConfirmation"),
        ("io.syn443.android.MobileDestinationsTest", "restoredArchiveCanRetryWithoutCollectingOrExporting"),
        ("io.syn443.android.MobileDestinationsTest", "operatorRevocationCannotBecomeAGrantAfterTheReceiptChanges"),
        ("io.syn443.android.AccountNavigationTest", "cachedPolicyShowsUpdateFailureOnlyWhileOfflineAccessIsAuthorized"),
        ("io.syn443.android.AccountNavigationTest", "lateAccountSnapshotsKeepConnectionMountedUntilScreenRemoval"),
        ("io.syn443.android.AccountNavigationTest", "signedServiceKeepsPortalSeparateFromDeviceLoginAndRevokesItsShortcut"),
        ("io.syn443.android.AccountLifecycleTest", "recreatedAccountIgnoresLatePortalGrantUntilANewGrantArrives"),
        ("io.syn443.android.AccountLifecycleTest", "resumedAccountWaitsForFreshReadBeforeReenablingUnchangedPortal"),
        ("io.syn443.android.AccountLifecycleTest", "managedSubscriptionExpiryFollowsOnlyTheCurrentAccountReply"),
        ("io.syn443.android.AccountStatusUpdatesTest", "identicalPayloadKeepsCompositionAndFailureRevokesPermissions"),
        ("io.syn443.android.AccountNavigationTest", "largeTypePreservesStartCancelAndDisconnectActions"),
    }
    assert expressive_controls <= set(identities), "Missing Material 3 navigation and action outcomes"

if mode == "emulator":
    realm_transitions = {
        ("io.syn443.android.ServiceEnrollmentTest", "changedRealmShowsBothIssuersAndOnlyExplicitConfirmation"),
        ("io.syn443.android.ServiceEnrollmentTest", "realmConfirmationCannotUseAnOrdinaryOrStaleReview"),
        ("io.syn443.android.BootstrapTrustStoreTest", "realmChangeRequiresAnExactNewerSignatureAndCannotUseNormalSelection"),
        ("io.syn443.android.BootstrapTrustStoreTest", "realmChangeExpiryAtCommitDoesNotAdvanceTheFloor"),
        ("io.syn443.android.InvitationControllerTest", "realmEligibilityRejectsAnyDeviceHistoryOrActivePolicy"),
        ("io.syn443.android.InvitationControllerTest", "signedRealmSwitchUsesOneFreshApprovalWithoutEnrollingOrOpeningTheBrowser"),
    }
    assert realm_transitions <= set(identities), "Missing signed realm transition checks"

if mode == "emulator":
    large_text = {
        "vpnPrimaryActionAtLargeTextKeepsStopReachable",
        "adminInventoryAtLargeTextKeepsExplicitNavigationReachable",
        "adminEditorAtLargeTextKeepsReviewedConfirmationReachable",
        "adminComparisonAtLargeTextKeepsLocalConfirmationReachable",
        "diagnosticBundleAtLargeTextKeepsExplicitExportReachable",
        "netbirdAtLargeTextKeepsDiagnosticsAndPagingReachable",
        "chatComposerAtLargeTextKeepsExplicitSendReachable",
    }
    owner = "io.syn443.android.LargeTextViewportTest"
    assert {(owner, name) for name in large_text} <= set(identities), "Missing exact scoped large-text viewport outcomes"
    path = root / "app/src/androidTest/kotlin/io/syn443/android/LargeTextViewportTest.kt"
    methods = re.findall(r"@Test\s+fun\s+(\w+)", path.read_text(encoding="utf-8"))
    assert len(methods) == len(set(methods)) == len(large_text) and set(methods) == large_text, "Large-text viewport test source inventory drift"
    minimum += len(large_text)
    assert len(identities) >= minimum, "Missing additive large-text viewport evidence"

ADAPTIVE_ADDRESS_FAMILY_REQUIRED = {
    "jvm": [
        ("io.syn443.decision.AdaptiveRuntimeTest", "terminalIPv4GuardRequiresOnlyReachableIPv4Exits"),
    ],
    "emulator": [
        ("io.syn443.android.AdaptiveEngineConfigTest", "adaptiveIpv6RoutesAndDetoursRequireEveryReachableExit"),
        ("io.syn443.android.AdaptiveEngineConfigTest", "adaptiveGroupsEnforceIPv6WithoutLiteralTargets"),
        ("io.syn443.android.TransportPathsTest", "invertedIpVersionChecksTheOppositeFamilyWithoutGuessingCidrScope"),
        ("io.syn443.android.TransportPathsTest", "automaticGroupProbesUseAllEffectiveExitsWithoutRouteChecks"),
        ("io.syn443.android.TransportPathsTest", "automaticUdpProbeRequiresCompatibleEffectiveExit"),
        ("io.syn443.android.TransportPathsTest", "automaticUdpProbeValidatesLiteralServerPortAndQuestion"),
        ("io.syn443.android.IPv4OnlyFinalTest", "renderGuardsOnlyUnsupportedDefaultAfterOrderedRules"),
        ("io.syn443.android.IPv4OnlyFinalTest", "renderKeepsDualStackAndDeclaredGuardsUnchanged"),
        ("io.syn443.android.IPv4OnlyFinalTest", "renderGuardsAdaptiveExitWithoutChangingSignedWire"),
    ],
}
if mode in ADAPTIVE_ADDRESS_FAMILY_REQUIRED:
    family_cases = set(ADAPTIVE_ADDRESS_FAMILY_REQUIRED[mode])
    assert len(family_cases) == {"jvm": 1, "emulator": 9}[mode] and family_cases <= set(identities), "Missing adaptive address family outcomes"
    minimum += len(family_cases)
    assert len(identities) >= minimum, "Missing additive adaptive IP family cases"

HTTPS_BODY_REQUIRED = {
    "health": [
        ("io.syn443.health.ChecksTest", "empty204RejectsAmbiguousFramingAndAnyTrailingByte"),
        ("io.syn443.health.ChecksTest", "empty204NeedsObservedEofWithinTheOriginalScope"),
        ("io.syn443.health.TlsTest", "tls204RequiresEmptyClosedResponseWithoutRetry"),
    ],
    "policy": [
        ("io.syn443.policy.HttpsBodyCheckTest", "exactBodyProofIsStrictForLegacyAndNamedChecks"),
        ("io.syn443.policy.PolicyTest", "bodyProofNeedsAnIndependentSignedCapability"),
    ],
    "identity": [
        ("io.syn443.identity.AssignmentsTest", "bodyProofRequiresConfirmedDeviceAvailability"),
        ("io.syn443.identity.CapabilityNegotiationTest", "bodyProofExtendsApprovedInventoryWithoutGrantingDetection"),
        ("io.syn443.identity.AuthProtocolTest", "httpsBodyOptInAndProposalsRespectServerSchemaAndDetectorApproval"),
    ],
    "emulator": [
        ("io.syn443.android.ManagedFailoverTest", "bodyProofBindsEverySelectorMemberAndRedactsDiagnostics"),
        ("io.syn443.android.LoginControllerTest", "bodyApprovalRestoresIndependentlyOfLegacyCredentials"),
        ("io.syn443.android.LoginControllerTest", "activeBodyPolicyWaitsForConfirmedCapabilityAfterReceiptDamage"),
    ],
}
if mode in HTTPS_BODY_REQUIRED:
    required = set(HTTPS_BODY_REQUIRED[mode])
    assert len(required) == len(HTTPS_BODY_REQUIRED[mode]) == {"policy": 2, "identity": 3, "emulator": 3, "health": 3}[mode]
    assert required <= set(identities), ("Missing HTTPS body verification outcomes", sorted(required - set(identities)))
    source = root / ("app/src/androidTest/kotlin" if mode == "emulator" else f"core/{mode}/src/test/kotlin")
    for owner, method in required:
        path = source / (owner.replace(".", "/") + ".kt")
        methods = re.findall(r"@Test\s+fun\s+(\w+)", path.read_text(encoding="utf-8"))
        assert methods.count(method) == 1, ("HTTPS body test source inventory drift", owner, method)
    minimum += len(required)
    assert len(identities) >= minimum, ("Missing additive HTTPS body evidence", mode, minimum)


SUPPORT_STATUS_ENROLLED_REQUIRED = (
    "io.syn443.android.EnrolledVpn", "enrolledSupportStatusRequiresPreviewThenSendsOneCorrelatedReceipt")
if mode == "emulator":
    assert SUPPORT_STATUS_ENROLLED_REQUIRED in identities, "Missing real enrolled foreground status round trip"
SUPPORT_RECONNECT_ENROLLED_REQUIRED = (
    "io.syn443.android.EnrolledVpn", "enrolledReconnectSuggestionDismissesPassivelyThenAcknowledgesOnceWhileOff")
if mode == "emulator":
    assert SUPPORT_RECONNECT_ENROLLED_REQUIRED in identities, "Missing real enrolled informational reconnect round trip"
if mode=="policy":
    assert ("io.syn443.policy.SupportStatusGoInteropTest",
            "verifiesExactGoIssuedPermitAndRejectsOtherDomainAndExpiredWindow") in identities, \
        "Required Go-issued support status case missing"
    assert ("io.syn443.policy.LocalTrialGoInteropTest",
            "verifiesExactGoIssuedLocalTrialAndRejectsForeignAuthorityAndExpiredWindow") in identities, \
        "Required Go-issued local trial case missing"
SUBSCRIPTION_EXPIRY_REQUIRED = {
    "policy": [
        ("io.syn443.policy.SubscriptionExpiryTest", "acceptsOnlyTheBoundConfigurationWithinTheWholeClockWindow"),
        ("io.syn443.policy.SubscriptionExpiryTest", "rejectsSignerAliasChangedKeyAndReissuedPolicy"),
        ("io.syn443.policy.SubscriptionExpiryTest", "rejectsChangedClaimsNoncanonicalDocumentsAndMalformedCompacts"),
        ("io.syn443.policy.SubscriptionExpiryTest", "rejectsUnboundReleaseAndFractionalExpiry"),
        ("io.syn443.policy.SubscriptionExpiryGoInteropTest", "acceptsExactGoSubscriptionExpiryOnlyInsidePolicyWindow"),
    ],
    "identity": [
        ("io.syn443.identity.AuthProtocolTest", "policyAcceptsSubscriptionExpiryOnlyForTheExactVerifiedReply"),
        ("io.syn443.identity.AuthProtocolTest", "subscriptionExpiryOptInSurvivesNonceRetryWithoutBorrowingFirstResponse"),
    ],
    "emulator": [
        ("io.syn443.android.LoginJournalTest", "subscriptionExpiryFollowsOnlyExplicitTransitionsOfTheSelectedEnvelope"),
        ("io.syn443.android.LoginJournalTest", "emptyDeliveryInvalidatesSubscriptionExpiryBeforeCleanupAndFencesLateCarry"),
        ("io.syn443.android.LoginJournalTest", "unreadableSubscriptionExpiryLeavesTheLegacyAssignmentUsable"),
        ("io.syn443.android.AccountLifecycleTest", "managedSubscriptionExpiryFollowsOnlyTheCurrentAccountReply"),
        ("io.syn443.android.AssignedPolicyRuntimeContinuityTest", "subscriptionExpiryUsesTrustedLowerBoundWithoutAuthorizingOrPublishingStatus"),
        ("io.syn443.android.AssignedPolicyRuntimeContinuityTest", "subscriptionExpiryRejectsMissingEvidenceReplacedPolicyOwnerAndClock"),
        ("io.syn443.android.AssignedPolicyRuntimeContinuityTest", "subscriptionExpiryRequiresSettledActiveAssignmentAndRejectsRollback"),
        ("io.syn443.android.LoginControllerTest", "committedSubscriptionExpiryUsesTrustedLowerBoundAndPrivateStatus"),
        ("io.syn443.android.LoginControllerTest", "samePolicyWithoutExpiryReceiptClearsSubscriptionNotice"),
    ],
}
if mode in SUBSCRIPTION_EXPIRY_REQUIRED:
    required = SUBSCRIPTION_EXPIRY_REQUIRED[mode]
    assert len(required) == {"policy": 5, "identity": 2, "emulator": 9}[mode]
    assert len(required) == len(set(required)) and all(identities.count(key) == 1 for key in required), \
        "Missing subscription expiry case"
    minimum += len(required)
    assert len(identities) >= minimum, "Missing additive subscription expiry evidence"

OVERLAY_ERASURE_REQUIRED = (
    ("io.syn443.android.LoginControllerTest", "periodicOverlayErasureRetryPreservesOperationAndBackoffWithoutPolicy"),
    ("io.syn443.android.LoginControllerTest", "coldOverlayErasureRetryYieldsToDuePolicyAndSurvivesItsFailure"),
    ("io.syn443.android.LoginControllerTest", "overlayErasureRetryHonorsDenialAndQueuedLogout"),
    ("io.syn443.android.LoginControllerTest", "overlayErasureThrottleSurvivesGrantChangeForSamePeer"),
    ("io.syn443.android.LoginControllerTest", "coldOverlayErasureWaitsThroughImmediatePolicyRefreshAfterThrottle"),
)
if mode == "emulator":
    assert len(set(OVERLAY_ERASURE_REQUIRED)) == 5
    assert all(identities.count(key) == 1 for key in OVERLAY_ERASURE_REQUIRED), \
        "Missing or duplicate managed overlay erasure retry"
    minimum += len(OVERLAY_ERASURE_REQUIRED)
    assert len(identities) >= minimum, "Missing additive managed overlay erasure evidence"

LOCAL_TRIAL_REQUIRED = {
    "policy": [
        ("io.syn443.policy.LocalTrialPermitTest", "sharedTrialVectorsMatchClosedPolicyModel"),
        ("io.syn443.policy.LocalTrialPermitTest", "signedTrialRequiresDistinctPurposeAndTrustedRoots"),
        ("io.syn443.policy.LocalTrialPermitTest", "trialRejectsIncompleteOrNoncanonicalSignedDocuments"),
        ("io.syn443.policy.LocalTrialPermitTest", "trialRequiresExactIndependentCurrentBinding"),
        ("io.syn443.policy.LocalTrialPermitTest", "trialEnforcesOriginalClockAndRestoreCeilings"),
        ("io.syn443.policy.LocalTrialPermitTest", "trialRejectsInvalidSignedDomainEvenWithMatchingExpected"),
        ("io.syn443.policy.LocalTrialPermitTest", "trialMatchesOnlyBoundedExactUtf8Candidate"),
    ],
    "recovery": [
        ("io.syn443.recovery.LocalTrialLifecycleTest", "consentAndPreflightBelongToOneCurrentTrial"),
        ("io.syn443.recovery.LocalTrialLifecycleTest", "onlyOneDurableClaimCanRetireTheOriginal"),
        ("io.syn443.recovery.LocalTrialLifecycleTest", "handoffRequiresTheExactOwnerAndAllReleaseProofs"),
        ("io.syn443.recovery.LocalTrialLifecycleTest", "managementLossRestoresOnlyAfterAFreshBaselineBatch"),
        ("io.syn443.recovery.LocalTrialLifecycleTest", "candidateSuccessAndTimeoutBothRequireRollback"),
        ("io.syn443.recovery.LocalTrialLifecycleTest", "cancelRestoresButStopNeverDoes"),
        ("io.syn443.recovery.LocalTrialLifecycleTest", "rebootAndProcessDeathNeverReplayTheCandidate"),
        ("io.syn443.recovery.LocalTrialLifecycleTest", "interruptedRestoreCannotBeDispatchedTwice"),
        ("io.syn443.recovery.LocalTrialLifecycleTest", "independentAuthorityAndOriginalCutoffsWin"),
        ("io.syn443.recovery.LocalTrialLifecycleTest", "networkChangesAndOwnerLossInvalidateTheRightPhase"),
        ("io.syn443.recovery.LocalTrialLifecycleTest", "failedIncompleteAndStaleBatchesCannotClaimSuccess"),
        ("io.syn443.recovery.LocalTrialLifecycleTest", "windowsAreBoundedWithoutOverflow"),
        ("io.syn443.recovery.LocalTrialLifecycleTest", "restorationFailurePreservesBothCauseAndExit"),
    ],
    "emulator": [
        ("io.syn443.android.LocalTrialJournalTest", "durableClaimsSurviveRestartWithoutReplayingEitherEffect"),
        ("io.syn443.android.LocalTrialJournalTest", "stopConsumesTheWindowAndFencesOldRequests"),
        ("io.syn443.android.LocalTrialJournalTest", "freshBootNeverReopensAPreviousClaim"),
        ("io.syn443.android.LocalTrialJournalTest", "elapsedCutoffsAndExactBindingsAreEnforced"),
        ("io.syn443.android.LocalTrialJournalTest", "corruptPartialAndMissingFilesNeverBecomePristine"),
        ("io.syn443.android.LocalTrialJournalTest", "staleFramesAndAmbiguousKeyRotationFailClosed"),
        ("io.syn443.android.LocalTrialJournalTest", "authenticatedMalformedRecordsCannotAuthorizeWork"),
        ("io.syn443.android.LocalTrialJournalTest", "concurrentConsumersCanWinEachClaimOnlyOnce"),
        ("io.syn443.android.LocalTrialJournalTest", "namespaceAndWorkerGuardsProtectLiveKeys"),
        ("io.syn443.android.LocalTrialSessionTest", "conservativeUpperBoundFixesBothExclusiveDeadlines"),
        ("io.syn443.android.LocalTrialSessionTest", "managementLossRequiresFreshAuthorizedRollbackProof"),
        ("io.syn443.android.LocalTrialSessionTest", "interruptedClaimRestoresOnceWithoutReplayingCandidate"),
        ("io.syn443.android.LocalTrialSessionTest", "staleConsentOrCandidateCannotCrossTheDispatchBoundary"),
        ("io.syn443.android.LocalTrialSessionTest", "changedIntentAndRegressedTimePreventRecovery"),
        ("io.syn443.android.LocalTrialSessionTest", "stopConsumesThePermitAndBlocksLaterCallbacks"),
        ("io.syn443.android.LocalTrialSessionTest", "repeatedReviewKeepsBothDeadlinesAndRequiresFreshPreflight"),
        ("io.syn443.android.LocalTrialSessionTest", "repeatedReviewShortensBothDeadlinesBeforeDurableClaim"),
        ("io.syn443.android.LocalTrialSessionTest", "repeatedReviewRejectsChangedBindingsAndContext"),
        ("io.syn443.android.LocalTrialSessionTest", "repeatedReviewRejectsRegressedProjectionAndExpiredWindow"),
        ("io.syn443.android.TrialEngineHostTest", "invalidTrialTransactionsCloseEveryDescriptorWithoutClaimingTheHost"),
        ("io.syn443.android.TrialEngineHostTest", "signedTrialHostCannotOutliveItsOriginalBootDeadline"),
        ("io.syn443.android.TrialEngineHostTest", "confirmedSessionRestoresOnlyAfterRemoteCandidateExit"),
        ("io.syn443.android.TrialEngineHostTest", "oneTunCarriesSignedBaselineCandidateAndRestoredBaseline"),
    ],
}
if mode in LOCAL_TRIAL_REQUIRED:
    assert set(LOCAL_TRIAL_REQUIRED[mode]) <= set(identities), "Missing verified trial lifecycle outcomes"
DIAGNOSTIC_WINDOW_REQUIRED = {
    "policy": [("io.syn443.policy.PolicyTest", "signedDiagnosticWindowRequiresExactPolicySignerSubjectAndWholeClock")],
    "identity": [
        ("io.syn443.identity.AuthProtocolTest", "diagnosticWindowPullIsExplicitAndRequiresTheAuthenticatedCurrentPolicy"),
        ("io.syn443.identity.BoundedHttpTest", "diagnosticUploadChecksConsentAgainBeforeItWritesAnyCounterBytes"),
        ("io.syn443.identity.ControlPlaneAdmissionTest", "cancelledOverlayFreesTheQueueForPolicyWhileTelemetryAndDiagnosticDnsRetire"),
    ],
    "emulator": [
        ("io.syn443.android.DiagnosticWindowPanelTest", "diagnosticWindowReviewRequiresExplicitCheckConsentAndRevocation"),
        ("io.syn443.android.DiagnosticWindowPanelTest", "leavingDiagnosticsRevokesTheOfferWithoutAcceptingOrRestartingOnReturn"),
        ("io.syn443.android.DiagnosticWindowPanelTest", "frozenPreviewRequiresSeparateExplicitSendAndShowsConfirmedReceipt"),
        ("io.syn443.android.DiagnosticWindowPanelTest", "foregroundLossClosesTheSendFenceAndNotifiesTheControllerWithoutPolling"),
        ("io.syn443.android.LoginControllerTest", "diagnosticWindowOwnerDeathFencesOldRequestsAndAdmitsANewOwner"),
        ("io.syn443.android.DiagnosticWindowCountersTest", "acceptanceCountsOnlyNewTypedLifecycleAndEngineEvents"),
        ("io.syn443.android.DiagnosticWindowCountersTest", "localDeviceSessionRefreshDoesNotEnterApprovedTelemetryWindow"),
        ("io.syn443.android.DiagnosticWindowCountersTest", "exactOwnerRetirementAndLeaseBoundaryDropCountersBeforeDisplay"),
        ("io.syn443.android.DiagnosticWindowCountersTest", "counterLimitSaturatesWithoutMutatingEarlierViewOrAcceptingUnknownFields"),
        ("io.syn443.android.LoginJournalTest", "diagnosticCounterFenceStopsAtAssignmentRewriteAndAccountRetirement"),
    ],
}
if mode in DIAGNOSTIC_WINDOW_REQUIRED:
    assert set(DIAGNOSTIC_WINDOW_REQUIRED[mode]) <= set(identities), "Missing signed diagnostic window review outcomes"
if mode=="recovery":
    assert {("io.syn443.recovery.LocalTrialRestoreCheckTest", name) for name in {
        "revokedNativeDispatchCannotAcknowledgeAHealthyBaseline",
        "freshCompleteBaselineCheckSucceedsOnceWithoutAPanelReply",
        "foreignAndCancelledBatchesCannotReplaceTheCurrentObservation",
        "ordinaryAuthorityBootNetworkAndElapsedClockMustStillMatch",
        "missingReadyAndSilentChecksExpireAtTheOriginalExclusiveCutoff",
        "aPartialMissingExtraOrFailedObservationCannotBeRetriedIntoSuccess",
        "observationLimitsRejectInvalidClockAndEmptyOrOversizedBatches",
    }} <= set(identities), "Missing restoration ownership, freshness or timeout checks"
    assert ("io.syn443.recovery.PhysicalNetworkSelectionTest","captiveCandidateCannotBeSelectedEvenWithPriorProof") in {
        (c.get("classname"),c.get("name")) for c in cases}, "Required captive network case missing"
    assert ("io.syn443.recovery.PhysicalNetworkSelectionTest",
            "capabilityChangesInvalidateProbeContextWithoutChangingPhysicalPath") in set(identities), \
        "Missing transport change with the same network handle and link properties"
    assert {("io.syn443.recovery.HandoverRecoveryProbeTest", name) for name in {
        "initialWifiSharesTheExistingTransportCooldown",
        "initialWifiDoesNotStealPendingOrSuccessfulHandover",
        "firstCellularResponsePreflightRequiresAnUnusedCurrentPath",
        "wifiFollowUpAlignsExistingTickWithoutAddingAnAttempt",
        "wifiTickUsesOnlyAnUnspentCurrentWindow",
        "wifiTickHandlesClockBoundariesWithoutPollingAnOverdueProbe",
        "oneClosedWifiHandshakeCanBeConfirmedAfterTheFirstSuccessOnly",
        "postSuccessConfirmationExpiresOnTimeReplacementOrAnyOtherResult",
        "oneEarlyConfirmationIsBoundToTheCurrentGenerationAndPath",
        "repeatedHandoverUsesOneEarlyConfirmationPerThirtySeconds",
        "aReplacedOrAlreadyConfirmedPathCannotDispatchItsPendingProbe",
        "wifiAndCellularKeepSeparateThirtySecondBudgets",
        "samePhysicalPathCarriesOnlyAnUnusedAllowanceToANewEpoch",
    }} <= set(identities), "Required handover confirmation retry cases missing"
    assert {("io.syn443.recovery.RequiredHealthBackoffTest", name) for name in {
        "repeatedProbeTimeoutsLeaveTheFirstEngineRetryAtItsOwnDeadline",
        "freshPathAndSustainedSuccessResetOnlyHealthBackoff",
        "reserveWakePreservesBackoffSpacingAndPeriodicDeadline",
        "cellularConfirmationUsesOnlyAnOrdinaryTickWithinBackoffBounds",
        "reserveWakeChargesDeliveryAndNativeTimeOnceOnTheUptimeClock",
        "capabilityWakeUsesLaterOfProbeGapAndExistingBackoff",
        "capabilityWakeDoesNotReplaceOrdinaryTickOrRenewAllowance",
        "firstWifiReserveKeepsOneHandoverAttemptUntilComparisonEnds",
        "wifiReservePreservesOriginalWakeAcrossCapabilityChanges",
    }} <= set(identities), "Required separate health backoff cases missing"
if mode=="jvm":
    assert {("io.syn443.decision.RouteGraphTest",name) for name in {
        "sharedGraphQueriesAndBoundsAgreeWithGo",
        "sharedMalformedGraphsNeverAcquirePartialAuthority",
        "graphFrontierEnumeratesOnlyBoundGroupPathsWithStableIDs",
        "graphWarmHintDoesNotBypassModeTemplateExpiryOrContext",
        "unknownUnderlayRequiresAllDeclaredModesForHintsGraphAndEnumeration",
        "exactCatalogueAndCandidateBoundaryCannotBeTruncated",
        "perIntentBoundDeduplicatesSharedTemplatesAndRejectsSplitOverflow",
        "utf8ByteLimitsAndOwnedMetadataSurviveCallerMutation",
    }} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required route graph conformance cases missing"
    from coverage_evidence import verify_classes
    verify_classes(root/"core/decision/build/reports/jacoco/test/jacocoTestReport.xml", {
        "io.syn443.decision.RouteGraph", "io.syn443.decision.RouteGraph.Companion",
    })
    assert {("io.syn443.decision.RouteFrontierTest",name) for name in {
        "boundedCursorCoversSparseGraphWithoutDuplicateOrWrongExitPaths",
        "allHopsAndEdgesSatisfyModeAndFullPathCapabilityRequirements",
        "warmHintComesFirstOnlyIfItStillBelongsToTheGraph",
        "oldOrExpiredCursorNeverResumes",
        "oversizedTemplateFailsInsteadOfReportingTruncatedCoverage",
    }} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required route search cases missing"
    assert {("io.syn443.decision.RouteHealthMemoryTest",name) for name in {
        "pathFailuresQuarantineThenDemandFreshEvidence",
        "commonFailuresAndAnotherTrafficClassCannotPoisonPath",
        "authorizationFailureWaitsForContextAndRejectsLateCompletion",
        "capacityCannotEvictAnActiveQuarantineOrConfigurationFence",
    }} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required route health cases missing"
    assert {("io.syn443.decision.FailoverAdmissionTest",name) for name in {
        "negotiatedProgramKeepsBothConfirmationAndMinimumIntervalLimits",
        "independentFailuresAndCurrentVerifiedReservePermitOneSwitch",
        "conservativeRevisionRequiresThreeIndependentBatchesAndSixtySecondsBetweenSwitches",
        "targetFailureAndWrongScopeDoNotCountTowardFailover",
        "staleOrDifferentCheckGroupCannotAuthorizeReplacement",
        "stabilityThenEnergyTakePriorityOverLatency",
        "reserveRankUsesLatencyBandsAndStableIdInEitherOrder",
        "reserveRankCapsStabilityBeforeEnergyLatencyAndConfidence",
        "confidenceExpiresAtTheContinuityBoundary",
        "newNetworkEpochStartsWithoutReserveHistory",
        "evidenceFromAnotherExitCannotAuthorizeAReplacementOrAdvanceFailureCount",
        "optionalReserveIsDeferredOnlyAfterIndependentFailuresAgainstHealthyComparator",
        "diagnosticCooldownDoesNotMoveTheAdmissionClockOrOpenTheFence",
    }} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required failover admission cases missing"
if mode=="emulator":
    assert {("io.syn443.android.PhysicalDnsQueriesTest", name) for name in (
        "handoverReleasesBothStaleWaitersAndKeepsTheNewOwner",
        "stopKeepsSlotsBoundedUntilPlatformCancellationReturns",
        "staleRegistrationAndCompletedRepliesCannotCrossOwnership",
        "timeoutAndPlatformErrorsAlwaysReturnCapacity",
        "burstWaitsInOrderWithoutExceedingTheActiveOrWaitingBudget",
        "queuedQueriesExpireBeforeDispatchAtTheAdmissionDeadline",
        "handoverAndStopWakeQueuedCallersWithoutRegisteringThem",
        "registrationAndCleanupShareTheOriginalMonotonicDeadline",
    )} <= set(identities), "Missing physical DNS cancellation and ownership checks"
    assert ("io.syn443.android.VpnLifecycleTest",
            "defaultVpnRoutesCaptureBothFamiliesAndExplicitIpv6DenialPreservesIpv4") in identities, "Missing dual-stack VPN policy outcome"
    assert {("io.syn443.android.ManualRouteExplanationTest", name) for name in (
        "explainsCompiledPathAndDnsWithoutReturningTheTarget",
        "selectedProxyMeasurementRequiresSuccessfulCurrentOwnerAndConfig",
        "adaptiveExplanationNeedsCommittedPathAndUsesEntryToExitGraphOrder",
        "openFormRetiresRuntimeEvidenceWithoutResendingTheEnteredTarget",
        "unknownPredicatesNeverClaimAFinalAndLiteralsUseNoDns",
        "onlyExplicitRequestsRunAndEditedOrDismissedInputsLeaveNoResult",
    )} <= set(identities), "Missing local route explanation outcomes"
    assert {
        ("io.syn443.android.RouteSnapshotTest", "terminalOmissionAndDeadlineClearOnlyMissingMeasurements"),
        ("io.syn443.android.RouteSnapshotTest", "passiveOverlayHealthUsesOnlyCurrentAssignedRouteAndPreservesPendingChecks"),
        ("io.syn443.android.RouteSnapshotTest", "incompleteAttemptDropsPathAttributionAndKeepsCompletedSibling"),
        ("io.syn443.android.RouteSnapshotTest", "preRequestTerminalSampleCannotProveReadinessOrReplaceFreshSibling"),
        ("io.syn443.android.RouteSnapshotTest", "preRequestRunningSampleDoesNotConsumeTheFreshRouteReceipt"),
    } <= set(identities), "Missing route measurement consistency outcomes"
    assert ("io.syn443.android.RouteSnapshotTest", "ordinaryHttpsAndConflictingCountryChecksCannotConfirmAnExitClass") in identities, "Missing measured exit-class provenance outcome"
    assert {("io.syn443.android.RouteSnapshotTest", name) for name in (
        "applicationDurationsCountDistinctSuccessesAndRetireOnLossOfRouteEvidence",
        "routeDurationWindowBoundsSamplesLifetimeAndPathIdentity",
    )} <= set(identities), "Missing route duration distribution outcomes"
    assert {("io.syn443.android.VerifiedUpdateTest", name) for name in (
        "updateScreenShowsInstalledBuildAndCannotInstallWithoutAnAcceptedOffer",
        "packageManagerRechecksRealPackageSignerSdkAndEmbeddedAbiHashes",
    )} <= set(identities), "Missing enrolled APK update checks"
    assert {("io.syn443.android.SystemVpnProtectionTest", name) for name in (
        "systemProtectionsRequireFreshBooleanEvidenceForEachSetting",
        "unavailableSettingsExplainManualAccessAndAllowRetry",
    )} <= set(identities), "Missing system VPN protection outcomes"
    assert {("io.syn443.android.EnrollmentAppLinkTest", name) for name in (
        "browsableColdLaunchShowsOnlyLocalReviewAndDropsTheCarrier",
        "redeliveredInvitationKeepsEditsAndDifferentLinkStartsItsOwnReview",
    )} <= set(identities), "Missing incoming enrollment link outcomes"
    assert {("io.syn443.android.InvitationScannerTest", name) for name in (
        "liveDecoderRecognizesBothPolaritiesAndRejectsForeignPayloads",
        "liveCameraReadsCleanFrameWhenTheOrdinaryFinderCannotLocateItsThirdMarker",
        "validCameraResultOnlyEnablesLocalInvitationReview",
        "canceledScannerKeepsPasteAndImageAvailable",
    )} <= set(identities), "Missing in-app invitation scanner outcomes"
    assert ("io.syn443.android.InvitationCameraPermission", "systemDenialReturnsToEnrollmentWithImageAndPaste") in identities
    assert {("io.syn443.android.NetBirdProfileStateTest", name) for name in (
        "runningProfileEvidenceRequiresAReadyCurrentOwnerAndSuppressesRetiredRows",
        "profileWithoutNetBirdHasOneExplanationAndConfiguredModuleKeepsItsControls",
        "plannedProvidersNeverInspectNetBirdAndReturnOnlyTheirAvailability",
        "overlayControlTransportRequiresMatchingNetBirdEvidenceAndNeverClaimsAPeerPath",
        "overlayHealthSeparatesControlPeerPathAndAssignedTargetWithoutIdentifiers",
        "overlayHealthRejectsStaleConflictingAndIncompleteEvidenceAtPageAndTimeLimits",
        "overlayHealthRechecksReadyOwnerGenerationEpochAndRevision",
        "overlayHealthSummaryLimitsClaimsToCurrentPageAndClearsRetiredPeers",
        "currentUpstreamAndRelayRequireMatchingProfileEvidence",
        "upstreamAndRelayWithdrawAndRecoverOnScreen",
        "mainConnectionUsesFreshScopedControlChannelsWithoutPromotingPeerResults",
        "primaryScreenShowsOverlayLimitationAlongsideRunningVPN",
    )} <= set(identities), "Missing NetBird profile-presence outcomes"
    assert {
        ("io.syn443.android.TransportPathsTest", "xhttpModesUseNativeWhitespaceAndKeepOriginalValues"),
        ("io.syn443.android.TransportPathsTest", "xhttpRejectsInvalidUploadAndDownloadModesBeforeImport"),
        ("io.syn443.android.AdaptiveEngineConfigTest", "adaptiveXhttpModesMatchTheNativeParserWithoutChangingTheCatalogue"),
    } <= set(identities), "Missing XHTTP import validation outcomes"
    assert {("io.syn443.android.PhysicalLinkDetailsTest", name) for name in (
        "familyFactsExcludeLinkLocalAndKeepAddressAndDefaultRouteSeparate",
        "lostPhysicalLinkRemovesFamilyFactsFromVisibleDiagnostics",
        "wifiFactsFollowOnlyTheirCurrentPhysicalLink",
        "wifiDetailsHideInvalidValuesAndDisappearOnTransportChange",
        "overlayOverlapOnlyAppearsForCurrentWifiAndBooleanEvidence",
        "overlayOverlapSummaryWarnsBeforeActivationWithoutActions",
        "overlayOverlapSummaryDropsStalePollsAndDetachedNetworks",
        "overlayOverlapSummaryRejectsInactiveAndMalformedSnapshots",
        "overlayOverlapDiagnosticsPreserveLegacyWarningWithoutDuplicates",
    )} <= set(identities), "Missing physical link diagnostic outcomes"
    assert {("io.syn443.android.NetBirdWifiRoutesTest", name) for name in (
        "renderedOverlayFollowsSelectorsAndKeepsHostAndSubnetBoundaries",
        "earlierUnconditionalRoutesShieldOnlyTheCoveredDestinations",
        "explicitDropShieldsOnlyItsOwnRangeAndTransport",
        "logicalDestinationsCombineByChildAndPreservePriority",
        "incompleteLogicalRulesCannotHideOverlapOrExceedTheSharedBudget",
        "boundedProjectionOmitsInvalidAndUnobservedDestinations",
        "epochAndTransportFenceTheRedactedWarning",
        "warningRequiresAdmittedProjectionAndSurvivesActualDispatch",
        "wifiMaskChangeRefreshesOnlyTheCurrentLinkAndEpoch",
        "wifiWarningDoesNotOverrideEarlierDirectRouteOrFollowCellular",
        "warningRejectsStaleStatusEvenBeforeBindingAndAfterStop",
        "oldWarningCannotFinishAcrossRevocationOrLinkReplacement",
    )} <= set(identities), "Missing NetBird Wi-Fi route overlap outcomes"
    assert {
        ('io.syn443.android.PhysicalLinkDetailsTest', 'homeProofStatusRequiresCurrentWiFiObservation'),
        ('io.syn443.android.HomeWiFiProofTest', 'actualTLSRequiresBoundSocketTrustedHostnameAndMatchingLeafPin'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'nativeHomeAdmissionNeedsTheExactLiveDeadlineAcrossRenewalAndExpiry'),
        ('io.syn443.android.HomeWiFiProofTest', 'staleHomeProofCannotCrossLinkAuthorityTimeOrRetryBudget'),
    } <= set(identities), "Missing signed home Wi-Fi proof outcomes"
    assert ("io.syn443.android.ChatUiTest", "existingChatAcceptsIncidentEntryAndDismissalSurvivesRecreation") in identities
    assert ("io.syn443.android.LoginControllerTest", "assignedActivationPersistsBeforeUseAndCommitsAcrossControllerRestart") in identities
    assert all(identities.count(("io.syn443.android.LoginControllerTest", name)) == 1 for name in (
        "missingRegisteredKeyBlocksCachedPolicyAndEnrollmentAfterRestart",
        "replacedRegisteredKeyBlocksReauthenticationAndEnrollmentAfterRestart",
        "missingRegisteredKeyRequiresExplicitLogoutAndFreshOwnerEnrollmentBeforePolicy",
    )), "Missing or duplicate device-key loss results"
    assert ("io.syn443.android.LoginControllerTest", "signedImplicitDirectCandidateCannotReplaceTheLastGoodPolicy") in identities
    assert {("io.syn443.android.OfflineSupportIncidentTest", name) for name in (
        "snapshotOnlyContainsClosedFactsAndDropsObsoleteEngineEvidence",
        "encryptedOfflineReportSurvivesReopenAndOnlyBindsOnceToSelf",
        "administratorLookupWillNotDisplayAWrongOrLateIncident",
        "previewRequiresExplicitSubmissionAndAllowsCancelWithoutAnAccount",
    )} <= set(identities), "Missing offline incident outcomes"
    assert {
        ("io.syn443.android.SupportStatusForegroundTest", "foregroundWriterLossRejectsBothDispatchEdgesEvenWithoutRevoke"),
        ("io.syn443.android.SupportStatusForegroundTest", "registeredOffDispatchRejectsReplacedVpnBootSessionOrRoute"),
        ("io.syn443.android.SupportStatusForegroundTest", "supportPreviewContainsOnlyCoarseRuntimeFacts"),
        ("io.syn443.android.SupportStatusPanelTest", "statusRequiresLookupPreviewAndSeparateSend"),
        ("io.syn443.android.SupportStatusPanelTest", "leavingStatusScreenDiscardsLateOfferAndDoesNotLookupOnReturn"),
        ("io.syn443.android.SupportStatusPanelTest", "missingSubmitReceiptRemainsUnconfirmedWithoutAutomaticRetry"),
        ("io.syn443.android.SupportStatusPanelTest", "reconnectForegroundRequiresExplicitLookupAndSendsOneDisposition"),
        ("io.syn443.android.SupportStatusPanelTest", "reconnectForegroundBackCancelsWithoutSubmittingOrReopening"),
    } <= set(identities), "Missing foreground support status outcomes"
    required_storage_outcomes = {
        ("io.syn443.android.AttachmentStorageFailureTest", "failedWritePreservesSourceAndReleasesScratchBeforeRetry"),
        ("io.syn443.android.AttachmentStorageFailureTest", "boundedOutboxFullRollsBackPartialFileAndAllowsRetry"),
        ("io.syn443.android.AttachmentStorageFailureTest", "localStorageAndUnsupportedCodecAreDistinctFromNetworkAndCancellation"),
        ("io.syn443.android.ChatAttachmentNoticeTest", "composerExplainsLocalStorageFailureAndClearsItForRetry"),
    }
    assert required_storage_outcomes <= set(identities), "Missing attachment storage recovery outcomes"
    assert ("io.syn443.android.RouteLifecycleTest", "firstUnlockedStatusPreservesTheAlreadyRecoveredVpnPhase") in identities, "Missing post-boot provider ownership evidence"
    history_cases = {
        "equalTimestampInboxPagesReachEveryConversationAndReturnToFirst",
        "deepMessagesNavigateBothDirectionsWithoutPollingOrSkippingHistory",
        "archiveButtonsReturnToLatestOrMoveOnePageAndRespectBusyState",
        "lateForeignOrHiddenPagesCannotAcknowledgeTheActiveConversation",
    }
    assert {("io.syn443.android.ChatHistoryWindowTest", name) for name in history_cases} <= set(identities), "Missing mobile chat navigation outcomes"
    assert ("io.syn443.android.RuntimeHeapTest", "actualArtHeapSupportsTheMandatoryStorageAndUiSuite") in {
        (c.get("classname"),c.get("name")) for c in cases}, "Required actual ART heap case missing"
    assert {
        ("io.syn443.android.PrototypeTest", "homeShowsVpnBeforeAccountAndKeepsToolsCollapsed"),
        ("io.syn443.android.PrototypeTest", "darkThemeByDefault"),
        ("io.syn443.android.PrototypeTest", "launchWindowUsesTheSameDarkSurfaceInBothSystemModes"),
        ("io.syn443.android.VpnPrimaryActionTest", "startRequiresKnownReadyStateAndStopDoesNotRequireReadiness"),
        ("io.syn443.android.VpnPrimaryActionTest", "foregroundPollRejectsThePriorReplyWhenStopAndStartShareAFrame"),
        ("io.syn443.android.VpnPrimaryActionTest", "foregroundPollStopsWithoutFramesAndDiscardsAnOldOpen"),
        ("io.syn443.android.VpnPrimaryActionTest", "homeOffUsesOneLiveHeadingAndKeepsPolicyAndEngineDetails"),
        ("io.syn443.android.VpnPrimaryActionTest", "statusRequiresCurrentEngineProofAndKeepsUnrecognizedIntentVisible"),
        ("io.syn443.android.VpnPrimaryActionTest", "tileDistinguishesPortalLoginAndUnknownIntentWithoutACommandGuess"),
        ("io.syn443.android.VpnPrimaryActionTest", "portalGuidanceTracksLivePortalAndRespectsAndroidLockdown"),
        ("io.syn443.android.VpnPrimaryActionTest", "tileRefreshTracksLiveVpnWithoutReopeningQuickSettings"),
        ("io.syn443.android.VpnPrimaryActionTest", "tileRefreshDropsLateReadsAcrossActionsAndListenerLifetimes"),
        ("io.syn443.android.VpnPrimaryActionTest", "tileRefreshRetriesUnappliedDisplayWhenAndroidTileAppears"),
        ("io.syn443.android.VpnPrimaryActionTest", "diagnosticsHideCachedResultsAndActionsUntilTheControllerRecovers"),
        ("io.syn443.android.VpnPrimaryActionTest", "diagnosticsDistinguishRollbackPermissionFromPanelReachabilityAndKeepFailuresVisible"),
        ("io.syn443.android.VpnPrimaryActionTest", "statusAcceptsOnlyTypedCurrentGenerationsOrExplicitLockedBoot"),
    } <= {(c.get("classname"),c.get("name")) for c in cases}, "Required VPN home UI cases missing"
    assert {("io.syn443.android.RouteSnapshotTest",name) for name in {
        "sshWithoutServerPinCannotBeImportedAssignedOrRendered",
        "insecureProxyAndDnsTlsCannotBeImportedAssignedOrRendered",
        "assignedMixedDirectFirstRequiresAnExplicitTypedDefaultRoute",
        "routeExitProofIsRequiredAndReportsMismatchWithoutExposingAddresses",
        "countryExitCheckKeepsStrictFieldsAndReportsMismatchPrivately",
        "savedEngineCheckpointCannotClaimAnUnownedLiveProcess",
    }} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required peer verification cases missing"
    assert {("io.syn443.android.ManagedFailoverTest",name) for name in {
        "twoSameScopeBatchesSelectOnlyTheVerifiedConcreteReserve",
        "conservativeRevisionRequiresThirdCurrentRouteBatch",
        "nativeSelectionPlanContainsOnlyConcreteChecksForTheExactConfig",
        "failoverMembersMustMatchSelectorHTTPMethodAndStatus",
        "sharedHttpTargetFailureNeverQuarantinesPathsWithoutAVerifiedComparator",
        "meteredMaintenanceKeepsRequiredChecksAndOnlyFullComparisonsCountTowardSwitch",
        "wifiInternalPlanCannotEnableDirectOrMismatchedCheckFallback",
        "routineBatchesDeferOnlyCoolingReserveAndKeepRequiredSelector",
        "firstValidatedManagedBatchBypassesCadenceOnceWithoutCancellingInFlightWork",
    }} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required managed Wi-Fi failover cases missing"
    assert {
        ("io.syn443.android.TechnicalTelemetryDiskTest","firstOrdinaryEventAfterEmptyOptInUsesTheExistingTickAndKeepsRetryLimits"),
        ("io.syn443.android.TechnicalTelemetryDiskTest","encryptedQueueRestartsWithoutExposingAnotherEnrollment"),
        ("io.syn443.android.TechnicalTelemetryDiskTest","legacyEncryptedQueueUpgradesAndPersistsLossesAfterRestartAndAcknowledgment"),
        ("io.syn443.android.TechnicalTelemetryDiskTest","sourceGapNeedsAnIntactRingAndCurrentConsentAcrossRestart"),
        ("io.syn443.android.TechnicalTelemetryDiskTest","sourceGapSurvivesLegacyAcknowledgmentAndInterruptedQueueReplacement"),
        ("io.syn443.android.TechnicalTelemetryDiskTest","productionNetworkTransitionsUseThePriorityEventVocabulary"),
        ("io.syn443.android.TechnicalTelemetryDiskTest","consentFenceDropsPriorEventsAndRawDiagnosticStrings"),
        ("io.syn443.android.TechnicalTelemetryDiskTest","onlyConfirmedRouteSelectionCarriesItsPolicyAndAlgorithmRevisions"),
        ("io.syn443.android.TechnicalTelemetryDiskTest","adaptiveAcknowledgementKeepsLifecycleAndAttributesOnlyCurrentSignedEvents"),
        ("io.syn443.android.PhysicalIdentityRouteTest","technicalTelemetryCannotUseMeteredWifiOrCellular"),
    } <= {(c.get("classname"),c.get("name")) for c in cases}, "Required technical telemetry device cases missing"
if mode=="policy":
    assert {("io.syn443.policy.PolicyTest",name) for name in {
        "signedActivationRejectsInvalidPortsAndPreservesExactTargets",
        "signedManagedOverlayCapabilityRetainsKeySignatureExpiryAndUnknownFeatureFences",
        "managedRouteChecksKeepTheirSignedBindingAndCapability",
        "reserveCooldownRequiresBoundConfigurationAndHasAnIndependentRollbackFingerprint",
        "exitCheckRequiresMatchingCapabilityOnKeyBoundConfiguration",
        "countryCheckRequiresItsOwnBoundCapabilityAndCannotReuseIpAuthority",
        "independentProgramIsBoundToTheLeaseAndItsSemanticHashSurvivesRenewal",
        "signedDecisionLoopIsRejectedBeforeStaging",
        "signedDecisionForbiddenActionIsRejectedBeforeStaging",
        "signedDecisionExecutableModuleIsRejectedBeforeStaging",
        "forgedDecisionSignatureInsideValidPolicyIsRejectedBeforeStaging",
        "decisionRevisionMustMatchKeyBoundFailoverCapability",
    }} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required signed managed-policy verifier case missing"
if mode=="health":
    assert {('io.syn443.health.ChecksTest',name) for name in {
        'positionalDiagnosticsKeepEachFailureSeparateFromLaterSuccessOrMismatch',
        'dnsResultsRequireAFailedResolutionAndNeverSurviveCancellation',
        'checksNeverStartedDoNotInheritAStageOrNetworkFailure',
        'exceptionalDnsCompletionAtBatchDeadlineIsNotAFailedProbe',
        'exceptionalDnsCompletionAtCheckDeadlineIsTimeoutWithoutRcode',
        'oneAdmissionRetryUsesFreedCapacityAndRunsTheProbeOnlyOnce'}} <= {(c.get('classname'),c.get('name')) for c in cases}, 'Required per-check diagnostic cases missing'
    required={('io.syn443.health.AddressFallbackTest',name) for name in {
        'unavailableFirstFamilyFallsBackWithoutExtraWorkersOrLeakedSockets',
        'connectionFailureTriesOnlyFourDistinctAddressesAndKeepsFailureAttribution',
        'emptyDnsResultDoesNotAllocateSocketAndRemainsDnsFailure',
        'cancellationClosesCurrentAttemptAndCannotStartAnAlternative',
        'releasingAnOldOrForeignSocketCannotDetachTheCurrentAttempt',
        'unexpectedConnectionFailureClosesOnlyItsSocketAndNeverStartsAnAlternative'}}
    required.add(('io.syn443.health.TlsTest','certificateFailureDoesNotTryAnotherAddressOrWeakenTrust'))
    required.update(('io.syn443.health.TlsTest', name) for name in {
        'activationPreservesExplicitAuthorityAndEscapedPathAndQuery',
        'invalidActivationPortsNeverReachDnsOrSocketCreation',
        'closedHandshakeRetriesOnceOnTheSameAddressBeforeOneHttpRequest',
        'closedHandshakeUsesTheNextAddressFromOneLookupAndHonorsTheSocketLimit',
        'repeatedOrDisabledHandshakeClosureCannotOpenAnotherSocket',
        'optInNeverRetriesTrustHostnamePinOrResponseFailures',
        'onlyProvenHandshakeEofDelaysTheSingleRetry',
        'repeatedTlsEofRequiresTwoProvenClosuresInOneMandatoryCheck',
        'repeatedTlsEofCannotDescribeAnUnrelatedObservation',
        'dualStackTlsTimeoutFallsBackWithinTheOriginalCheck',
        'dualStackConnectTimeoutKeepsTheSingleLookupAndSocketBudget',
        'timedOutHandshakeFallbackRequiresBudgetAndPlainTransportTimeout',
        'handshakePauseCannotExtendTheOriginalDeadline',
        'cancellingTheHandshakePauseWakesTheWorkerWithoutAdmittingAnotherSocket',
    })
    assert required <= {(c.get('classname'),c.get('name')) for c in cases}, 'Required bounded address fallback cases missing'
    informational = {('io.syn443.health.ChecksTest', name) for name in {
        'informationalResponsesRequireCompleteFinal204',
        'protocolSwitchAndNon204FinalCannotPassAfterInformational',
        'informationalOrIncompleteFinalHeadersNeverPass',
        'informationalHeaderByteBudgetIsSharedWithTheFinalResponse',
        'informationalResponseCountIsBounded',
    }}
    informational.add(('io.syn443.health.TlsTest', 'informationalTlsHeadersBeforeFinal204Pass'))
    assert informational <= {(c.get('classname'), c.get('name')) for c in cases}, 'Required informational HTTPS cases missing'
if mode=="identity":
    control_family={("io.syn443.identity.BoundedHttpTest",name) for name in {
        "capturedAddressSelectionKeepsFirstChoiceAndLateAlternateInsideFourAttempts",
        "capturedAddressSelectionPreservesSingleFamilyDuplicatesAndEmptyResults",
        "capturedAddressSelectionStopsOnceFourUniqueAndEarliestAlternateAreKnown",
        "actualTlsUsesTrustAndHostnameVerificationAndDoesNotFollowRedirects",
        "capturedRouteRetriesTcpAddressesWithFreshBoundSocketsAndRejectsLateReplies",
        "absoluteDeadlineAndExplicitCancelCloseAStalledTlsSocket",
        "stalledHandshakeFallsBackBeforeWritingOneAuthenticatedPost",
        "invalidTlsIdentityNeverTriesAnotherAddress",
        "timeoutAfterHttpDispatchNeverReplaysOnAnotherAddress",
    }}
    assert control_family <= set(identities), "Required captured control-route address family outcomes missing"
    chat_recovery={("io.syn443.identity.ChatRefreshGateTest",name) for name in {'cancellationAndBusyDoNotInventAPathOrAccumulateFailureBackoff', 'healthyPollingAndManualActionsHaveIndependentBoundedIntervals', 'authorityFailureNeedsAnExplicitRetryAndANewAccountStartsFresh', 'serverThrottlingCannotBeBypassedByTheRetryButton', 'repeatedOfflineFailuresBackOffWithoutPollingOrDroppingTheTail', 'concurrentRefreshRequestsAdmitExactlyOneOwnedAttempt', 'staleCompletionsAndInvalidClocksCannotReleaseANewerWorker'}}
    chat_recovery.add(("io.syn443.identity.AuthProtocolTest","disabledChatSelfIsUnavailableWithoutBorrowingAnotherEndpointOrSession"))
    assert chat_recovery <= {(c.get("classname"),c.get("name")) for c in cases}, "Required bounded chat recovery outcomes missing"
    runtime_required={("io.syn443.identity.RuntimeObservationTest",name) for name in {
        "wireIsClosedSmallRedactedAndCompatibleWithAllSupportedPhases",
        "invalidNumbersPhasesAndContradictoryEvidenceNeverProduceARequest",
        "exactPendingRetrySurvivesSerializationWithoutRefreshingItsTimestamp",
        "oldOrChangedFactsReserveANewSequenceBeforeTheNextUpload",
        "acknowledgmentAndConsentWithdrawalKeepTheCursorAndRejectSubstitution",
        "samplesUseOnlyTheTrustedTimeWindowAndRefuseUnboundedUncertainty",
        "durableAttemptAndErrorBudgetsSurviveRestartAcknowledgmentConsentAndClockUncertainty"}}
    runtime_required.update({("io.syn443.identity.AuthProtocolTest",name) for name in {
        "runtimeObservationBindsTheExactRetryBodyAndRequiresAnEmptyAcknowledgment",
        "optionalRuntimeFailuresDoNotReplaceAuthorityAndReauthenticationIsStillRequired"}})
    assert runtime_required <= {(c.get("classname"),c.get("name")) for c in cases}, "Runtime wire/queue evidence missing"
    assert {
        ("io.syn443.identity.AuthProtocolTest","technicalTelemetryIsProofBoundAndDisabledEndpointDoesNotAcknowledge"),
        ("io.syn443.identity.AuthProtocolTest","telemetryRetryAdviceAcceptsOnlyOneBoundedDeltaOnPressureResponses"),
        ("io.syn443.identity.TelemetryTest","acknowledgmentRemovesOnlyTheOriginalPrefixAndNeverAnotherScope"),
        ("io.syn443.identity.TelemetryTest","queueCapsBatchesAndExpiresOldEvidenceWithoutReordering"),
        ("io.syn443.identity.TelemetryTest","protectedEventsDisplaceTheOldestLowerPriorityWithoutReordering"),
        ("io.syn443.identity.TelemetryTest","refusedCaptureIsCountedOnceAndAcknowledgmentPreservesItsLocalMetadata"),
        ("io.syn443.identity.TelemetryTest","sourceGapIsLocalBoundedAndCommittedWithTheCaptureCursor"),
        ("io.syn443.identity.TelemetryTest","captureExpiresBeforeEvictionAndKeepsTheSevenDayAndClockBoundaries"),
    } <= {(c.get("classname"),c.get("name")) for c in cases}, "Required telemetry queue or wire cases missing"
    assert ("io.syn443.identity.BootstrapTrustTest", "enrollmentCannotSupplyAnEngineLocationOrExecutableModule") in {
        (c.get('classname'),c.get('name')) for c in cases}, 'Executable enrollment fields must be rejected'
    assert ('io.syn443.identity.BootstrapTrustTest','appLinkUnwrapsOnlyAnExactHttpsCarrierAndRetainsInstallationTrust') in {
        (c.get('classname'),c.get('name')) for c in cases}, 'Required HTTPS enrollment carrier case missing'
    assert ('io.syn443.identity.BootstrapTrustTest','installationProfileIsBoundedAndHasNoImportedRotationHistory') in {
        (c.get('classname'),c.get('name')) for c in cases}, 'Required installation profile case missing'
    assert ('io.syn443.identity.BootstrapTrustTest','installationUpgradeRequiresClosedVersionAndAdjacentDistinctRoots') in {
        (c.get('classname'),c.get('name')) for c in cases}, 'Required installation upgrade profile case missing'
    assert {('io.syn443.identity.AuthProtocolTest','administrationHintIsBoundedAndOlderServersDenyNavigation'),
        ('io.syn443.identity.AuthProtocolTest','sourceFetchUploadBindsTheCompleteBinaryFrameToTheDeviceProof'),
        ('io.syn443.identity.AuthProtocolTest','conditionalSourceLeaseSignsMetadataAndFallsBackOnOldServers'),
        ('io.syn443.identity.AuthProtocolTest','emptyProviderResultsSignOnlyTheStatusMarkerAndOptionalQuota'),
        ('io.syn443.identity.AuthProtocolTest','subscriptionHtmlSignsOnlyMarkerAndOptionalQuotaAndRejectsLegacy'),
        ('io.syn443.identity.AuthProtocolTest','subscriptionHtmlRejectsAmbiguousHeadersBeforeSubmission'),
        ('io.syn443.identity.BoundedHttpTest','subscriptionHtmlUsesOnlyCompleteDecodedRepresentations'),
        ('io.syn443.identity.BoundedHttpTest','subscriptionHtmlLeavesProfilesEmptyAndNotModifiedFramesIntact'),
        ('io.syn443.identity.BoundedHttpTest','emptyProviderTlsReportsExpiryAndRejectsPayloadOnNoContent'),
        ('io.syn443.identity.BoundedHttpTest','subscriptionTlsPreservesQueryAndBoundsDecodedGzip'),
        ('io.syn443.identity.BoundedHttpTest','subscriptionTlsEnforcesPerRequestWireAndInflatedLimits'),
        ('io.syn443.identity.SubscriptionDownloadTest','subscriptionByteLimitCannotExceedDeviceBudget'),
        ('io.syn443.identity.SubscriptionDownloadTest','strictSubscriptionAdmitsOnlyTheFirstHttpWrite'),
        ('io.syn443.identity.BoundedHttpTest','conditionalProviderLengthDoesNotCreateBodyOrRelaxIdentityFraming'),
        ('io.syn443.identity.SubscriptionDownloadTest','strictOriginStopsBeforeAnyRedirectAndClearsItsBody'),
        ('io.syn443.identity.SubscriptionDownloadTest','subscriptionResponsePreservesJsonAndRejectsDuplicateQuotaInStrictMode'),
        ('io.syn443.identity.SubscriptionDownloadTest','virtualClientLeasePreservesLegacyEncodingAndRedactsIdentity'),
        ('io.syn443.identity.SubscriptionDownloadTest','virtualClientRedirectsDropIdentityAndCustomAcceptPermanently'),
        ('io.syn443.identity.SubscriptionDownloadTest','virtualClientRefusalNeverRetriesWithAnotherIdentity'),
        ('io.syn443.identity.SubscriptionDownloadTest','virtualClientRejectsMalformedIdsAndHeaderOverridesBeforeDispatch'),
        ('io.syn443.identity.SubscriptionLimitsTest','ambiguousMalformedAndOverflowingLimitsNeverDiscloseInput'),
        ('io.syn443.identity.SubscriptionLimitsTest','confirmedExhaustionUsesUnsignedCountersAndZeroMeansUnlimited'),
        ('io.syn443.identity.SubscriptionLimitsTest','missingOrZeroExpiryKeepsTheLastDeadlineUntilExplicitRenewal'),
        ('io.syn443.identity.SubscriptionProjectionTest','bothRejectPrivateAddressesAndAmbiguousNames'),
        ('io.syn443.identity.SubscriptionProjectionTest','cachedRequiresExactTypedUniqueExitSet'),
        ('io.syn443.identity.SubscriptionProjectionTest','directKeepsAllNonHostBytesAndSupportsBothBase64Alphabets'),
        ('io.syn443.identity.SubscriptionProjectionTest','directRejectsMissingChangedOrDuplicateSlots'),
        ('io.syn443.identity.SubscriptionProjectionTest','projectionBoundsUtf8AndSlotCountWithoutLeakingInput'),
        ('io.syn443.identity.SubscriptionDownloadTest','privateAddressesRequireExplicitScopeAndNeverAllowMetadataOrLoopback'),
        ('io.syn443.identity.SubscriptionDownloadTest','validatorsAreScopedToTheOriginalRepresentationEvenOnSameOriginRedirect'),
        ('io.syn443.identity.SubscriptionDownloadTest','redirectRechecksResolvedAddressesAndNeverRestoresRemovedCredentials')} <= {
        (c.get('classname'),c.get('name')) for c in cases}, 'Required device source transport cases missing'
    assert {('io.syn443.identity.AssignmentsTest','activationReportPersistsOnlyFinalCurrentEnvelopeDecisions'),
        ('io.syn443.identity.AuthProtocolTest','activationReportBindsBodyToCurrentDeviceProofAndSupportsOlderServers')} <= {
        (c.get('classname'),c.get('name')) for c in cases}, 'Required activation reporting cases missing'
    logout_required={('io.syn443.identity.AuthProtocolTest',name) for name in {
        'expiredAccessLogoutRefreshesInRamAndRevokesOnlyTheSameDeviceWithCurrentProof',
        'freshAccessLogoutDoesNotRotateAndExpiredRefreshOrBootCannotDispatch',
        'uncertainExpiredLogoutRefreshNeverReenrollsOrSendsAnOldRevocationCredential',
        'substitutedOrCancelledLogoutRefreshCannotReachRevocation'}}
    assert logout_required <= {(c.get('classname'),c.get('name')) for c in cases}, 'Required expired-access logout cases missing'
    enrollment_refresh_required = {('io.syn443.identity.AuthProtocolTest', name) for name in {
        'deviceSessionRejectsCollisionsBetweenAccessRefreshAndNonce',
        'refreshRejectsAnyPreviousCredentialInEveryNewSessionRole',
        'refreshReplayAcceptsChallengeNonceMatchingTheAlreadyRotatedSession',
        'enrollmentRefreshProofFitsBothDeployedVerifierEdgesWithUnixRoundingAndDelay',
        'enrollmentRefreshRejectsUnboundedServerTimeBeforeSendingCredentials',
        'enrollmentRefreshNonceRetryRecomputesIssuedTimeAndPreservesRequestBytes',
        'enrollmentRefreshDoesNotDispatchAfterSlowSigningOrRetryAfterExpiry',
        'enrollmentRefreshAcceptsValidRotationAtExistingResponseDateBoundary',
        'enrollmentRefreshChecksElapsedAndOwnerAfterPotentiallySlowBootRead',
        'onlyTerminalEnrollmentRefreshRepliesProveHttpRefusal',
        'onlySpecificTemporaryRefreshFailuresAllowAnEarlyPoll',
    }}
    enrollment_refresh_required.add(('io.syn443.identity.BoundedHttpTest',
        'enrollmentRefreshDispatchDeadlineStopsBeforeAuthorizationHeadersReachTlsPeer'))
    enrollment_refresh_required.add(('io.syn443.identity.BoundedHttpTest',
        'dispatchScopeRechecksCancellationAfterTheAdmissionCallback'))
    enrollment_refresh_required.update({
        ('io.syn443.identity.AuthProtocolTest', 'refreshAtWriteRequiresAdmissionAndCommitsOnceAcrossNonce'),
        ('io.syn443.identity.AuthProtocolTest', 'refreshAtWriteRechecksProofAndCancellationAfterCommit'),
        ('io.syn443.identity.BoundedHttpTest', 'refreshWriteCannotStartDuringDnsTcpOrFailedTls'),
        ('io.syn443.identity.BoundedHttpTest', 'refreshWriteCommitsBetweenTlsAndHeadersAndFencesTheBody'),
        ('io.syn443.identity.LoginRecoveryTest', 'firstRefreshWritePreservesThePreparedOperationAndNeverRestartsReplay'),
    })
    assert enrollment_refresh_required <= set(identities), 'Required enrollment refresh proof cases missing'
    renewal_required={('io.syn443.identity.AssignmentsTest',name) for name in {
        'identicalExecutionRenewsDurablyWithoutCandidateActivationOrLossOfFailureHistory',
        'freshSignedLeaseCanAuthorizeKnownExpiredExecutionButNeverReviveItsExpiredReader',
        'renewalOfAuthorizedRollbackKeepsFailedCandidateQuarantinedAndOtherFallbackLeaseUnextended',
        'renewalDoesNotBypassChangedAuthorityCapabilitiesGateOrPendingActivation',
        'shorterRenewedLeaseTightensDeadlineAndNeverMakesAnUnrelatedActiveSnapshotGood'}}
    assert renewal_required <= {(c.get('classname'),c.get('name')) for c in cases}, 'Required lease renewal cases missing'
    capability_required={('io.syn443.identity.CapabilityNegotiationTest',name) for name in {
        'canonicalAvailabilityAndOperationAreStableWithoutMutatingAnOldRequest',
        'malformedUnknownAndInconsistentHistoryCannotBecomeAvailability',
        'pendingAndApprovedRepliesAreBoundToExactOperationAndExpectedHead',
        'xmuxExtendsSixteenCapabilitiesToVersionFourteenWithoutDowngrade',
        'cellularAvailabilityReadsEighteenAtRevisionFifteenWithoutDeclaringIt',
        'newEnrollmentUsesLegacyWireAndKeepsPersistedXmuxBodiesExact'}}
    capability_required.update({('io.syn443.identity.AuthProtocolTest',name) for name in {
        'deviceCapabilitiesReusePendingBytesAndRecoverAnUnknownApprovalAck',
        'independentlyApprovedCapabilitiesAreConfirmedBeforeBecomingProtectedMetadata',
        'oldCapabilitySchemaDoesNotAdmitAnXmuxProposalAndStillRecognizesApprovedAvailability',
        'sameKeyEnrollmentOnlyRepeatsAnAlreadyApprovedXmuxDeclaration',
        'authenticatedDeviceObservesOnlyTheExactDetectorExtensionWithoutPosting',
        'oidcCapabilityApprovalRetainsTheOriginalDurableEnrollmentOperation',
        'capabilityErrorsUnknownModulesCancellationAndMalformedApprovalDoNotGrantAccess'}})
    capability_required.update({('io.syn443.identity.LoginRecoveryTest',name) for name in {
        'recordedCapabilitiesPreserveActivationGenerationSessionAndOverlayClaims',
        'legacyInterruptedRefreshExpiresOnlyInItsBootAndClearsAtomicallyOnExplicitLogin',
        'legacyEnrollmentCanBeSupersededOnlyAfterItsBoundAcknowledgement'}})
    capability_required.add(('io.syn443.identity.LoginPayloadTest','confirmedCapabilitiesAreProtectedCanonicalAndAbsentFromLegacyBytes'))
    capability_required.add(('io.syn443.identity.LoginPayloadTest','detectorAvailabilityBelongsOnlyToTheBoundInMemorySession'))
    capability_required.add(('io.syn443.identity.LoginPayloadTest','detectorPolicyApprovalRequiresReaderSupportAndTheExactBoundInventory'))
    capability_required.update({('io.syn443.identity.AuthProtocolTest', name) for name in (
        'markedPolicyRecoversExactApprovedDetectorWithoutPosting',
        'cellularPolicyRecoveryIgnoresMissingAmbiguousOrUnrelatedHints',
        'cellularPolicyRecoveryDoesNotRetryAfterOfflineUnapprovedOrUnstoredHead',
        'cellularPolicyRecoveryFencesSessionNonceRetryAndExpiry',
    )})
    capability_required.add(('io.syn443.identity.AssignmentsTest','adaptiveXmuxNeedsPersistedApprovalAcrossColdStartAndReauthentication'))
    assert capability_required <= {(c.get('classname'),c.get('name')) for c in cases}, 'Required capability negotiation cases missing'
    assert ("io.syn443.identity.AuthProtocolTest","localReplayExpiryBlocksRefreshNonceRetryAfterFirstDispatch") in {(c.get("classname"),c.get("name")) for c in cases}, "Required expired refresh pre-dispatch fence case missing"
    assert ("io.syn443.identity.OverlayEnrollmentTest","newCapabilityAdvertisementPreservesExactLegacyEnrollmentAndInvitationRetries") in {(c.get("classname"),c.get("name")) for c in cases}, "Required capability migration case missing"
    assert {("io.syn443.identity.OverlayEnrollmentTest",name) for name in {"interruptedRegistrationErasesSetupBeforeKeylessProbeAndNeedsNativeProof","keylessProbeCannotBorrowAnotherIdentityOrInventFreshEnrollment"}} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required keyless reconciliation ledger cases missing"
    login_overlay_required={'namespaceClaimSurvivesRefreshAndCancelUntilActualErasureCompletes','namespaceClaimsRejectUnsafePathsUnboundedSetsAndUnprovisionedAuthority','recoveryMetadataBeforeManagedOverlaysRetainsEmptyOwnershipClaims'}
    assert {("io.syn443.identity.LoginRecoveryTest",name) for name in login_overlay_required} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required managed namespace recovery cases missing"
    assert ("io.syn443.identity.AuthProtocolTest","overlayConsumptionKeepsItsOperationAfterCurrentReferenceAndEpochRefresh") in {(c.get("classname"),c.get("name")) for c in cases}, "Required expired-operation cleanup case missing"
    assert {("io.syn443.identity.OverlayEnrollmentTest",name) for name in {"grantReplacementKeepsIdentityButRequiresErasureAndANewAddressedReference","confirmedIdentityCannotDiscardItsGrantToSilentlyRegisterAgain"}} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required grant replacement cases missing"
    overlay_required={('io.syn443.identity.OverlayEnrollmentTest', 'pendingAuthorityCannotSwitchAccountKeyDeviceEpochReferenceOrGeneration'), ('io.syn443.identity.OverlayAssignmentsTest', 'unmanagedInlineSecretPathUnknownFieldsAndDuplicateIdentityAreRejected'), ('io.syn443.identity.OverlayAssignmentsTest', 'assignedIdentityDerivesOnlyFromLocalScopeAndSignedMetadata'), ('io.syn443.identity.OverlayEnrollmentTest', 'cancellationWithdrawsEveryPhaseAndCannotBeReactivated'), ('io.syn443.identity.OverlayEnrollmentTest', 'durableFlowRetainsOperationAndErasesBeforeAcknowledgment'), ('io.syn443.identity.OverlayEnrollmentTest', 'boundedOperationsAndCorruptJournalAreRejected'), ('io.syn443.identity.AuthProtocolTest', 'overlayCannotAcceptUnsignedSecretCrossScopeOrFalseConsumption'), ('io.syn443.identity.AuthProtocolTest', 'addressedOverlayDeliveryBindsProofBodySessionAndIndependentEnvelope')}
    assert overlay_required <= {(c.get("classname"),c.get("name")) for c in cases}, "Required addressed overlay state/protocol cases missing"
    overlay_binding_cases = {
        ("io.syn443.identity.ManagedOverlayTest", "sharedServerAndClientNamespaceVectorsAgree"),
        ("io.syn443.identity.ManagedOverlayTest", "futureProvidersAndForeignEnginesCannotAdoptAnExistingIdentity"),
        ("io.syn443.identity.ManagedOverlayTest", "namespaceSeparatesEveryAuthorityAndNeverAliasesOperatorOrPhysicalNetworkState"),
        ("io.syn443.identity.ManagedOverlayTest", "malformedNamespacesFutureProvidersAndAmbiguousManagementOriginsFailClosed"),
        ("io.syn443.identity.OverlayAssignmentsTest", "oneAssignedNetworkOnlyEvenWhenTheSecondHasAnotherProviderOrNetwork"),
        ("io.syn443.identity.OverlayAssignmentsTest", "reservedProviderNamesAndAliasedLocalFieldsCannotBypassAssignmentChecks"),
    }
    assert overlay_binding_cases <= set(identities), "Missing typed overlay binding outcomes"
    assert {"manualClaimConfirmationAndCompletionConvergeOnNormalBoundSession",
        "sameProtectedPendingCanResumeAndThenUseExistingLoginPolicyLifecycle",
        "stateSubstitutionClockRollbackAndNumericCoercionFailClosed",
        "malformedOperationsStatesAndWrongKeyNeverReachNetwork",
        "transportCancellationAndServerErrorsRemainDistinct",
        "previousProtectedOidcPayloadWithoutInvitationVariantKeepsItsBinding"} <= {c.get("name") for c in cases}
if mode=="emulator":
    assert ('io.syn443.android.EnrollmentAppLinkTest','repeatViewIntentsPreviewOnlyAndClearTheirCarrier') in {
        (c.get('classname'),c.get('name')) for c in cases}, 'Required enrollment intent lifecycle case missing'
    assert ('io.syn443.android.LoginControllerTest','activationDeliveryUsesDurableDecisionAndCannotChangeLoginOnFailure') in {
        (c.get('classname'),c.get('name')) for c in cases}, 'Required Android activation reporting case missing'
    assert {('io.syn443.android.PolicyCheckSnapshotTest',name) for name in {
        'reserveAdmissionIsCurrentSingleUseAndNeverAHealthSuccess',
        'handshakeRetryIsVisibleOnlyInCurrentInternetChecks',
        'diagnosticsArePositionalBoundedAndReturnedAsIndependentCopies',
        'changedOwnerIntentNetworkActivationOrStoppedVpnCannotRelabelEvidenceAsCurrent',
        'staleOrBackwardClockKeepsHistoryWithoutClaimingCurrentHealth',
        'currentInternetDiagnosticsDistinguishDnsTcpTlsAndResponseFailures'}} <= {(c.get('classname'),c.get('name')) for c in cases}, 'Required fenced policy diagnostic cases missing'
    assert {('io.syn443.android.LoginControllerTest',name) for name in {
        'logoutAfterAccessExpiryRotatesOnlyInRamRevokesAndErasesTheProtectedSession',
        'lostLogoutRefreshKeepsRecoveryTombstoneWithoutRestoringSecretsOrRetryingEnrollment'}} <= {(c.get('classname'),c.get('name')) for c in cases}, 'Required Android expired-session retirement cases missing'
    assert {("io.syn443.android.InitialWifiProbeDelayTest", name) for name in (
        "waitsOnlyForNewUnvalidatedWifiOfALiveOwner",
        "validationEndsTheHoldWithoutShorteningTheProbeGap",
        "repeatsAndClockChangesCannotRenewTheHold",
        "retirementOrReplacementCannotReuseTheWindow",
    )} <= set(identities), "Missing initial Wi-Fi probe delay outcomes"
    assert {("io.syn443.android.LateWifiValidationTest", name) for name in (
        "validatesOnlyDelayedRecentSingleTimeout",
        "rejectsChangedPathOrAuthority",
        "consumesFirstValidationDespiteFlapping",
        "cooldownSurvivesPathChanges",
        "rejectsClockAndOwnerBoundaries",
    )} <= set(identities), "Missing late Wi-Fi validation fences"
    assert {("io.syn443.android.FinalTcpRecheckTest", name) for name in (
        "firstWifiOnlyBindsOneExplicitFreshStart",
        "firstWifiRetryRequiresOneVerifiedHttpsTimeout",
        "firstWifiRetryRequiresCurrentOwnerAndUnexpiredBudget",
        "firstWifiRetryCannotAccelerateNativeReserve",
        "startupProofCannotOvertakeANewerPathOrAuthorizeStaleWork",
        "reserveProofOnlyNamesOneExactRequiredHttpsCheck",
        "onlyAFreshSuccessfulRequiredResponseCanArmEarlyStreams",
        "earlyStreamAuthorityExpiresWithTheAppliedNetwork",
        "firstCellularResponseTimeoutUsesOneOrdinaryTickBeforeSuccess",
        "firstCellularResponseTimeoutRejectsUnownedOrChangedChecks",
        "firstCellularResponseTimeoutCannotRaceNativeComparison",
        "cellularConfirmationNeedsTheSameVerifiedTargetAndNoNativeAdmission",
        "cellularConfirmationRejectsChangedOwnersAndNonEofResults",
        "cellularConfirmationIsSingleUseAndRateLimitedAcrossPaths",
        "pairedTlsEofCanOnlyRequestOneFreshVerifiedReserve",
        "twoDistinctCurrentFailuresRequestOnlyTheAppliedPath",
        "successMixedIncompleteOrUnsafeResultsBreakTheSeries",
        "activationDebugCaptiveAndUnownedChecksAreIneligible",
        "ownerChangesAndLateResultsCannotJoinTwoFailures",
        "capabilityChangesAndRetirementCannotRenewDispatchBudget",
    )} <= set(identities), "Missing final TCP recheck ownership or admission outcomes"
    assert ("io.syn443.android.HealthChecksTest", "validatedWifiHandoverRequiresProofFromEveryFailedMandatoryCheck") in identities, "Missing validated Wi-Fi handover proof"
    assert ('io.syn443.android.HealthChecksTest','platformDnsResponsesReachOnlyCurrentInternetDiagnostics') in identities, 'Missing DNS health outcome'
    assert ('io.syn443.android.HealthChecksTest','androidDnsRetainsBoundedDistinctAddressesForFallbackAndStillCancelsQuery') in {(c.get('classname'),c.get('name')) for c in cases}, 'Required Android DNS fallback case missing'
    assert {('io.syn443.android.LoginControllerTest',name) for name in {
        'expiredRefreshFamilyRequiresLoginWithoutContactingTheServer',
        'expiredRefreshFamilyPreservesAnAuthorizedOfflinePolicy',
        'repeatKeycloakLoginKeepsDevicePolicyAndFencesPreviousResults',
        'repeatKeycloakLoginRejectsWrongOwnerAndDifferentDevice',
    }} <= {(c.get('classname'),c.get('name')) for c in cases}, 'Required expired refresh family cases missing'
    assert ('io.syn443.android.LoginControllerTest','assignedLeaseRenewalPersistsWithoutNewActivationAndRetainsDeviceIdentityAcrossRestart') in {(c.get('classname'),c.get('name')) for c in cases}, 'Required durable Android lease renewal case missing'
    assert {('io.syn443.android.LoginControllerTest',name) for name in {
        'legacyCapabilityApprovalSurvivesRestartWithoutChangingAssignedPolicyOrDeviceIdentity',
        'oldServerColdLoginKeepsTheSameSignedClassicAssignmentWithoutAnOversizeProposal',
        'legacyPendingApprovalStillLetsEnrollmentAndPolicyAdjudicateTheSameKey',
        'corruptAdaptiveApprovalKeepsLegacyCredentialsAndColdStartReobservesServerApproval',
        'alreadyApprovedDetectorRestoresVersionOneWithoutChangingSealedCredentialWire',
        'lostCapabilityAckAndUnavailableEndpointKeepCurrentAssignmentAndStopStillWins',
        'oldEnrollmentAckCreatesANewPersistedRequestAndPendingApprovalCanPoll',
        'confirmedCapabilitiesSurviveRefreshAndCannotBecomePublicStatusMetadata'}} <= {(c.get('classname'),c.get('name')) for c in cases}, 'Required capability lifecycle cases missing'
    assert ("io.syn443.android.OverlayVaultTest","changedSecurityEpochProbesSameIdentityWithoutBorrowingGrantOrAcknowledgingBeforeNativeProof") in {(c.get("classname"),c.get("name")) for c in cases}, "Required changed-authority keyless recovery case missing"
    assert ("io.syn443.android.LoginControllerTest","periodicManagedCredentialRetryUsesSameOperationWithoutFetchingPolicyOrBypassingBackoff") in {(c.get("classname"),c.get("name")) for c in cases}, "Required independent overlay retry case missing"
    assert ("io.syn443.android.HostProcessTest","rejectedForeignBindingCannotRetireTheCurrentDiagnosticSession") in {(c.get("classname"),c.get("name")) for c in cases}, "Required diagnostic binding ownership case missing"
    assert {("io.syn443.android.LoginControllerTest",name) for name in {"managedControllerClaimsNamespaceBeforeFetchAndRestoresProtectedMaterialWithoutRefetch","managedControllerNativeReceiptErasesGrantAndRecoversKeylessWhileConsumptionIsOffline","managedControllerLogoutFencesALateCredentialAndKeepsNoRuntimeMaterial","managedControllerRejectsSignedWrongAddressAndRetriesTheSameReservedOperation","managedCredentialOutageKeepsBasePolicyAndRetriesSameOperationBeforeEnrollment","managedGrantFailureNeverUsesAKeyAndAuthenticationDenialWithdrawsBaseAuthority","interruptedManagedRegistrationExpiresIntoKeylessProbeUntilCurrentNativeProof","interruptedManagedAttemptRecoversActiveAndCandidateWithOneProof","expiredManagedAttemptRecoversOnSupervisorTickWithoutFetchingPolicy"}} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required managed controller integration cases missing"
    assert ("io.syn443.android.LoginControllerTest","activePendingIdentityAndFreshCandidateNeverConsumeEachOthersGrant") in {(c.get("classname"),c.get("name")) for c in cases}, "Required active/candidate same-identity fence missing"
    login_overlay_required={'persistedOverlayClaimsSurviveRestartAndRetireBeforeDeviceKey','unreadableOwnedOverlayKeepsLogoutPendingUntilTheSameCleanupCanResume'}
    assert {("io.syn443.android.LoginControllerTest",name) for name in login_overlay_required} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required controller SDK retirement cases missing"
    overlay_storage_required={
        'startedMarkerRequiresExactPrivateInitializedOwner',
        'startedMarkerRejectsLinksAndForeignManifestBeforeRetirement',
        'ownedNamespaceRetiresUnderLockAndLeavesEverySiblingAndOperatorFileUntouched', 'wrongEvidenceUnclaimedSDKAndAmbiguousManifestNeverAuthorizeErasure', 'symlinkAndOversizedTreesFailBeforeDeletingAnyOwnedFile', 'heldNativeOwnershipPreventsAllDeletionAndCancellationCannotBorrowIt', 'nativeOwnershipIsHeldThroughoutCleanupAndMainThreadCannotErase', 'interruptedDeletionKeepsOwnershipUntilTheSameRetirementCompletes'}
    assert {("io.syn443.android.ManagedOverlayStorageTest",name) for name in overlay_storage_required} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required owned SDK retirement cases missing"
    assert ("io.syn443.android.OverlayVaultTest","expiredPendingGrantCanBeReplacedOnlyAfterErasureAndServerAckWithoutTouchingSdkIdentity") in {(c.get("classname"),c.get("name")) for c in cases}, "Required grant erasure/replacement case missing"
    assert {("io.syn443.android.OverlayVaultTest",name) for name in {"managedProvisionerPersistsBeforeFetchAndErasesBeforeIndependentConsumption","managedProvisionerRenewalRetriesLostAckAndNeverResetsSdkKeys","managedProvisionerRejectsLateFetchAndNativeProofAfterCancellation"}} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required managed provisioning orchestration cases missing"
    assert {("io.syn443.android.OverlayVaultTest",name) for name in {"runtimeMaterialRendersOnlyItsSignedConfigAndLocallyDerivedOwnedDirectory","keylessMaterialCannotAdoptInlineKeysPathsOtherNamespacesOrCoercedMetadata","waitingMaterialKeepsSignedMetadataAndNeverCreatesCredentialOrSDKStorage","expiredUnconfirmedGrantErasesBeforeExistingIdentityProbeAndNeverFetchesAReplacement","interruptedRecoveryErasureFinishesWithoutBorrowingTheOldCiphertext"}} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required RAM material localization cases missing"
    overlay_vault_required={
        'attemptedManagedPeerRecoversWithoutASecondGrantOrPrematureAck',
        'startedManagedPeerErasesValidGrantBeforeLiveProof',
        'startedManagedPeerKeepsOldOperationAcrossCandidateAndActive',
        'startedManagedPeerFencesReplacementAndLateDelivery',
        'perGrantKeyCiphertextAndDurableOperationSurviveProcessObjectsThenEraseBeforeAck', 'aLateCredentialCannotBeCachedOrBorrowedAfterTheTrustedUpperDeadline', 'missingKeyTamperingUnknownJournalAndOrphanCipherNeverResetEnrollment', 'cancellationRejectsLateAndQueuedCryptoAndWaitsForConfirmedOwnerRelease', 'interruptedCacheCommitRetainsReservedOperationAndCannotCrossStorageArea', 'mainThreadCannotEncryptDecryptOrMutateEnrollmentButMayPersistCancellation', 'retiredMetadataIsRemovedOnlyAfterConfirmedCredentialAndSdkErasure'}
    assert {("io.syn443.android.OverlayVaultTest",name) for name in overlay_vault_required} <= {(c.get("classname"),c.get("name")) for c in cases}, "Required overlay Keystore/retirement cases missing"
    route_activation_required={"assignedActivationWaitsForCandidateRoutesAndIgnoresOptionalFailure",
        "assignedFinishRechecksLocalProofAfterEncryptedPreparation",
        "assignedActivationCannotReusePriorScopeOrIncompleteRouteProof",
        "enrolledAssignedRoutesCommitWithOptionalFailure",
        "enrolledRequiredRouteFailureCannotCommitThroughHealthyInternet",
        "enrolledStopFencesPendingCandidateRouteSuccess","enrolledStoppedTelemetryUsesScheduledWorkWithoutRevivingVpn","enrolledVersionUpgradeRetainsBindingPolicyAndRealTun"}
    live_engine_required={"savedEngineCheckpointCannotClaimAnUnownedLiveProcess"}
    route_required={"independentRoutesKeepOptionalFailureAndUnconfiguredUnknown","replacedPolicyCannotShowAnotherBatchPendingOrFailed","routeLateNetworkAndEngineResultsCannotOverrideStop","duplicateRouteHeartbeatCannotRefreshAgeAndNewBatchCanReplaceResult","routeProfilesRejectUnsupportedTargetsDuplicatesAndWrongTypes","routeClientMetadataNeverReachesNativeConfiguration","lockedBootStatusHasUnknownIntentAndNoCredentialFields","routesAndSystemPolicyHaveVisibleControlsWithoutChangingIntent","routeChecksUseActualOutboundsAndSelectedProxy","requiredRouteFailureDegradesWithoutRestartAndRecovers","physicalWiFiLossInvalidatesRoutesAndRecoversPayloadWithoutNewIntent","stopCancelsPendingRouteChecksAndRejectsLateSuccess","packageUpdatePreservesConfigIntentAndOffAcrossSystemCallback","rebootBeforeUnlockDoesNotReadCredentialStateThenReconciles","rebootWithOffIntentCannotStartOrSpendBudget","actualAlwaysOnLockdownRespectsNewerStop","forceStopThenPackageUpdateCannotResumeWithoutUserConnect"}
    account_telemetry_cases = {
        ("AccountExitControlsTest", "registeredExitCanBeDismissedAndStaleConfirmationDisappears"),
        ("AccountExitControlsTest", "pendingLoginCanBeCancelledAndUnreadableAccountHasNoUnlinkAction"),
        ("LoginControllerTest", "staleReviewedLogoutCannotStopVpnOrRetireAnEnrolledDevice"),
        ("LoginControllerTest", "expiredFirstBrowserLinkCanRenewOnceWithoutRetiringItsKey"),
        ("LoginControllerTest", "expiredRegisteredBrowserKeepsOriginalDeviceOnRenewedLogin"),
        ("LoginPilotTest", "browserReservationAndCancellationPreserveVpnAndDeleteTheKey"),
        ("TechnicalTelemetryDiskTest", "criticalAndFullTelemetryBatchesUseOnlyCurrentConsentedEvents"),
        ("TechnicalTelemetryDiskTest", "urgentAttemptHonorsPersistentSpacingExactHeadAndConsent"),
        ("TechnicalTelemetryDiskTest", "serverQuotaSurvivesRecreationAndCannotDelayAnotherConsentSession"),
        ("TechnicalTelemetryDiskTest", "stoppedTelemetryRequiresPositiveObservationThatEngineAndIntentAreOff"),
    }
    observed = {(case.get("classname"), case.get("name")) for case in cases}
    assert {("io.syn443.android." + suite, name) for suite, name in account_telemetry_cases} <= observed, "Account/telemetry evidence missing"
    photo_cases = {
        ("io.syn443.android.ChatStorageTest", "chatPngPhotoDownscalesAndPreservesOriginal"),
        ("io.syn443.android.ChatStorageTest", "chatWebpPhotoDownscalesAndPreservesOriginal"),
        ("io.syn443.android.ChatStorageTest", "chatPhotoRejectsOverLimitPixelsAndCleansScratch"),
    }
    assert photo_cases <= observed, "Missing chat photo format or pixel-limit evidence"
    assert ("io.syn443.android.LoginControllerTest", "cachedPolicyRefreshUsesTheSignedDeadlineOrFiveMinuteLimit") in {(c.get("classname"),c.get("name")) for c in cases}, "Signed refresh deadline coverage missing"
    route_required.add("adbLocalConfigPreviewDoesNotWriteAndApplyFencesStaleBase")
    assert ("io.syn443.android.RouteLifecycleTest", "retainedTunUnderLockdownStopsAndRestoresDnsAndIpv6ForAnotherUid") in set(identities), "Missing actual lockdown DNS and IPv6 outcome"
    assert ("io.syn443.android.RouteLifecycleTest", "adbRouteCheckTargetsOnlyTheSelectedOutbound") in set(identities), "Missing targeted ADB probe evidence"
    route_required.add("assignmentQuotedStringStreamingMatchesReferenceDefaultsEscapesAndUnicode")
    fatal_required={"competingVpnOwnsTunAndRevokesOriginalWithoutRetryFight","fatalCommandsCannotStartAnOffNativeOwner","uncaughtJavaFaultRecoversRealTunAndRetainsIntent","uncaughtNativeFaultRecoversRealTunAndRetainsIntent","fatalCrashSeriesPreservesRestartBudgetAndStopFencesLateRecovery",
        "exitSnapshotFiltersRolesBoundsAndSortsWithoutIdentifiers","exitCategoriesAreFixedAndUnknownReasonCannotBecomeCrash","exitReadFailureAndInvalidQueryReturnUnavailableWithoutText","exitPidFilterRejectsStaleFutureAndForeignRecords","exitMetadataReadsRealPlatformWithoutChangingIntent","emptyExitHistoryIsAvailableAndDoesNotInventSuccess","engineExitHistoryHasVisibleOnDemandControls"}
    chat_required={"chatSqlOutboxPersistsCiphertextAndFencesAccountGeneration","chatSqlChunksPreserveTwentyFiveMiBAndRejectOversize","chatOutboxQuotaAndLogoutEraseTheOwnedKey","chatPhotoCompressionAppliesOrientationAndStripsGps","chatTextAndDocumentBoundariesDoNotAcceptInvalidMedia","supportChatHasVisibleTitleAndConnectionStatus","supportChatKeepsItsRootAcrossRepeatedRecreation","supportChatResumesAfterRepeatedBackgroundTransitions"}
    chat_required |= {"invalidUnicodeCannotReplaceOrCreateEncryptedChatDrafts",
                      "composingChatInputRequiresExplicitSendAfterCommit"}
    chat_required.add("chatReadinessRejectsMissingRootTitleAndStatus")
    chat_required |= {"chatRestartReclaimsUnsentFilesButPreservesDraftAttachments","chatVideoCompressionProducesBoundedMp4AndStripsLocation","chatSquareVideoFillsTheExportedFrame","chatRotatedSmallVideoRetainsDisplayOrientationAndSize","chatCancellingActiveVideoExportRemovesPrivateTemporaryFiles"}
    chat_required |= {"sendReceiptPreservesPendingBytesAcrossWrongRepliesAndStorageFailure",
                      "visiblePendingMessagesStayInTheSelectedConversationUntilAcknowledged"}
    chat_required |= {"chatReplyIsPrivateAndDenialDoesNotWithdrawAssignedPolicy","cancelledQueuedChatNeverTransmitsAndDoesNotPoisonNextRequest"}
    chat_required |= {"chatCancelledImportRollsBackPartialSqlAndCanBeRetried"}
    chat_required |= {"chatDecoderSelectionPreservesPhysicalCodecsAndExcludesBrokenVirtualDecoder"}
    chat_required |= {"chatResumesPersistedRefreshAfterTransportLossWithoutManualLogin"}
    chat_required |= {"chatCannotResumeRefreshFromAnObsoleteBootOrBypassRecoveryAdmission"}
    chat_required |= {"expiredPublicationReceiptRequiresReauthenticationInsteadOfPermanentProvisioning"}
    identity_required={"keystoreIdentityPersistsSignsAndCannotExportPrivateMaterial", "identityKeysAreIndependentAndCannotDeleteUnrelatedAliases"}
    identity_required |= {"cancellationOrdersDeletionAfterInFlightCreationAndFencesQueuedCreation",
        "protectedStatePersistsWithoutPlaintextAndCallbackIsConsumedOnce",
        "cancelErasesSecretsAndLateEncryptionCannotResurrectThem",
        "interruptedIntentCiphertextPairFailsClosedAndCanStillBeCancelled",
        "authenticatedCiphertextCannotBeMovedAcrossNamespaceGenerationOrAuthority",
        "malformedOversizedOrMissingPublicIntentNeverBecomesSignedOut",
        "atomicBackupRecoveryAndBoundedCiphertextRejectTruncation",
        "cryptoIsWorkerOnlyAndPreparedPayloadsCannotCrossJournalsOrBeReusedAfterClose"}
    required=fatal_required | route_required | live_engine_required | {"selectionAndStaleNetworkResult", "explicitStopRejectsLateCompletion", "darkThemeByDefault",
              "workerRunsInSeparateProcessAndStops", "wedgedWorkerCanBeTerminatedAndRebound",
              "foreignSessionCannotTerminateHost", "realTunTrafficAndExplicitStop",
              "nativeCrashRecoversButNewerStopWins", "fullyFrozenNativeProcessIsKilledOutsideItsControlLoop",
              "idleFaultClientClosesWithoutFalseHealthOrEscapingItsWorker",
              "resetReadinessIsReadOnlyAndCannotAuthorizeAnActiveOwner",
              "closingActivityDoesNotStopVpn", "lostNetworkCannotRemainSelectedFromAStaleSystemSnapshot",
              "networkLossDuringNativeBindWaitsWithoutSpendingRestartBudget",
              "staleSelectedUnderlayWaitsForNetworkObservationBeforeAndAfterBind",
              "policyExpiryDuringUnderlayWaitReturnsToPolicySupervisor",
              "runningOwnerReceivesRecoveredInterfaceWithoutAnotherCallback",
              "stopDiscardsPendingInterfaceUpdateBeforeNewNativeOwner",
              "uiProcessDeathKeepsRealTunTraffic", "controllerDeathRetiresFrozenNativeAndPreservesIntent",
              "stopDuringForegroundServiceStartupNeverCrashesController", "twoHopTunTrafficCrossesBothProxies",
              "ingressFailureRecoversWithoutNativeRestart", "egressFailureRecoversWithoutNativeRestart",
              "controllerRestartBudgetSurvivesOwnerDeath", "notificationStopRetiresAFullyFrozenNativeHost",
              "unavailableOptionalOverlayDoesNotBlockVpnOrLeakPrivateRoute",
              "forceStopWaitsForForegroundReopenAndPreservesIntent"}
    required |= {"signedPolicyBootstrapsCurrentConfig", "invalidPolicyAndImportCannotReplaceActive",
                 "failedNativeCandidateRollsBackAndCannotReplay", "requiredRegressionRollsBack",
                 "baselineOutageCanCommitDegraded", "stopFencesPendingPolicy",
                 "controllerDeathDuringApplyRollsBackOffline", "expiredLeaseBlocksWithoutDirectFallback",
                 "offlineControlPlaneRetainsAuthorizedPath"}
    required.add("duplicateEngineFieldsCannotReplaceConfiguration")
    required.add("nativeOwnerRecreationKeepsIntentAndRejectsOldCallbacks")
    required.add("signedManagementReleasePreservesLocalState")
    required.add("externalConnectExtraCannotTurnVpnOn")
    required.add("healthyChangedCandidateCommits")
    required |= {"revocationDrainsNativeBeforeFinalOffAndSurvivesControllerDeath",
                 "revocationDrainPreservesNewerConnectAndRetiresFrozenOldOwner"}
    required.add("intentSentinelIsNonWakeupAndCancelledByStop")
    required.add("localRestartBudgetDoesNotPoisonHealthyRenewal")
    required.add("missingVpnConsentPreservesIntentWithoutStartingForegroundService")
    required |= {"resourceRequestsAreBoundedRedactedAndDoNotChangeIntent", "resourceSnapshotIsExplicitAndVisible"}
    required |= {"slowAndroidSocketReadHasAnAbsoluteDeadline", "cancelledAndroidBatchCannotBecomeAFalseBaseline",
                 "androidDnsLiteralNeverStartsPlatformQuery", "androidDnsCallbacksKeepFailuresDistinctAndCancelQuery",
                 "androidDnsDeadlineCancelsQueryAndRejectsLateSuccess", "androidDnsCancellationReleasesWorkersForNextPolicyCheck"}
    required |= identity_required | chat_required | route_activation_required
    required |= {"qrImageReturnsOnlyASyntacticallyBoundedInvitation",
        "floorsPersistAcrossRecreationAndCorruptionNeverResetsToInstallationRoot",
        "installationUpgradeCommitsBothSignaturesAndKeepsTheRevisionFloor",
        "administrationEntryUsesTrustedMetadataAndCannotOutliveItsLoginGeneration",
        "olderIdentityServerKeepsAdministrationHiddenWithoutChangingLogin",
        "subscriptionRouteRequiresValidatedWifiAndNeverUsesCellular",
        "manualInvitationStaysLocalUntilConfirmationAndThenUsesOrdinarySession",
        "cancelledClaimCannotCompleteOrResurrectItsRetiredKey",
        "signedServiceCanPrepareKeycloakWithoutClaimingTheInvitation",
        "expiredManualApprovalRequiresActionInsteadOfPollingForever"}
    required |= {"browserReservationAndCancellationPreserveVpnAndDeleteTheKey",
        "controllerRestartResumesSameBrowserGenerationWithoutANewKey",
        "exactErrorCallbackIsSingleUseAndNeverConnectsVpn"}
    required |= {"acceptedCommandIsBusyBeforeExecutorAdmissionAndCancellationDrainsItExactlyOnce",
        "fullQueueAndDiscardedCommandsCannotRemainBusyOrRunAfterCancellation",
        "actualControllerRegistersOnceAcrossRestartAndRevokesBeforeDeletingItsKey",
        "lostEnrollmentReplyRetriesExactPersistedBodyAndKeyAfterControllerRestart",
        "cancelledCommittedEnrollmentCannotReturnAndFreshOwnerLoginCleansItsOrphan",
        "unreadableJournalStillCancelsNetworkAndRetiresTheOwnedPrivateKey"}
    required |= {"assignmentJournalIsSeparateEncryptedAndCancellationFencesLateStorage",
        "adaptiveApprovalMatchesOnlyTheCurrentProtectedDeviceSession",
        "adaptiveApprovalWriteFailureLeavesProtectedCredentialsUsable",
        "detectorReceiptIsIndependentOfVersionOneAndFailsClosedAfterCredentialCommit",
        "assignmentCiphertextCannotCrossNamespaceGenerationDeviceKeyOrTrustScope",
        "assignmentBoundsOrphansMissingReceiptsAndWrongThreadFailClosed",
        "assignmentEscapedByteOverflowLeavesItsPreviousCiphertextAndReceiptIntact",
        "assignmentLargeCanonicalSnapshotsRoundTripWithoutFullStringBuffers",
        "assignmentStreamingCiphertextKeepsItsLegacyV1EncodingAndCanonicalUnicode",
        "verifiedAssignmentPersistsAcrossControllerDeathAndIsErasedOnLogout",
        "wrongKeyAssignmentNeverGetsAReceiptOrUsableConfiguration",
        "rotatedSessionReplyLossRetriesItsPersistedOperationWithoutLosingThePolicy"}
    required |= {"physicalIdentityUsesOneEligibleNetworkForDnsAndEverySocket", "physicalIdentitySocketBypassesTheRunningVpnProxy",
        "identityRouteLossOrChangedLinkRejectsWorkWithoutSwitchingNetworks",
        "physicalIdentityRejectsMissingDuplicateAndOversizedInventory",
        "androidPhysicalBindingDoesNotChangeProcessDefaultNetwork"}
    required |= {"managedOverlayWithoutItsCredentialNamespaceCannotBecomeARuntimeCandidate", "assignedRuntimeViewIsWorkerPreparedAndCannotOutliveLogout"}
    required |= {"assignedActivationPersistsBeforeUseAndCommitsAcrossControllerRestart",
        "missingRegisteredKeyBlocksCachedPolicyAndEnrollmentAfterRestart",
        "replacedRegisteredKeyBlocksReauthenticationAndEnrollmentAfterRestart",
        "missingRegisteredKeyRequiresExplicitLogoutAndFreshOwnerEnrollmentBeforePolicy",
        "assignedFailedReplacementRollsBackAndRejectsStaleActivationResults",
        "preparedRollbackPreflightRequiresTheExactActiveLeaseAndStaysReadOnly",
        "preparedRollbackPreflightCannotConfirmAnActiveLeaseShorterThanTheTrial",
        "assignedInterruptedActivationIsPoisonedBeforeRecoveryCanPublishIt",
        "assignedAbortAndLogoutFenceAcceptedButNotYetQueuedTransitions"}
    required |= {"assignedTransportOutageRetainsLeaseButConfirmedDenialWithdrawsIt",
        "logoutCannotAcknowledgeRetirementWhileTheNativeOwnerLockIsHeld",
        "withdrawnOrUnreadableAssignmentRejectsRuntimeCommandsWithoutCrashing",
        "enrolledSignedAssignmentStartsRealTun", "enrolledControllerDeathRecoversAuthorizedCache",
        "enrolledCandidateRegressionRollsBack", "enrolledRevocationStopsNativeWithoutLocalFallback",
        "enrolledLogoutRetiresFrozenNativeBeforeAcknowledging", "enrolledRejectedUpdatesRetainAuthorizedTunnel",
        "enrolledNegotiatedFailoverAutonomouslySwitchesWorkingTun", "enrolledOperatorModeKeepsTrafficOnTheObservedWiFiPath",
        "enrolledManagementOutageRetainsTunnelThroughControllerDeath",
        "enrolledDiagnosticWindowSendsFrozenCountersOnce",
        "enrolledSupportStatusRequiresPreviewThenSendsOneCorrelatedReceipt",
        "pendingPollFencesStaleGenerationAndCannotReviveLogout",
        "enrolledPendingAssignmentRetriesWhileVisible"}
    required |= {"encryptedRuntimeRetrySurvivesRestartAndConsentWithdrawalRetainsOnlyItsCursor",
        "runtimeQueueRejectsCiphertextSubstitutionTruncationAndOversizeWithoutReplacingIt",
        "runtimeCaptureNeverTurnsCachedOnlineOrAnUnboundEngineIntoPositiveEvidence",
        "runtimeQueueRejectsMainThreadStorageAccess",
        "runtimeTransportReportsOnlyTheSelectedPhysicalNetworkAndFencesItsClassChanges",
        "runtimeUploadNeedsExplicitConsentAndCannotBorrowAnArtificialVpnOnHint",
        "runtimeAttemptBudgetSurvivesEncryptedRestartAndCannotBeResetByConsentOrRetry"}
    assert required <= {case.attrib.get("name") for case in cases}, "Required UI/process cases missing"
print(f"{mode}: {len(cases)} SYN443 test cases passed, zero skipped/failures/errors")


# Closed managed runtime outcomes are mandatory even if the aggregate count is green.
SLOW_ENGINE_STOP_REQUIRED = {
    'emulator': [
        ('io.syn443.android.SlowEngineStopTest', 'onlyOneOwnedStopFrameInsideTheCaptureWindowCanReachTheSnapshot'),
        ('io.syn443.android.SlowEngineStopTest', 'lateOrUnavailableStopSampleCannotNameAComponentOrExposeText'),
        ('io.syn443.android.SlowEngineStopTest', 'onlyOpenedDiagnosticsRenderTheBoundedStageAndNeverDispatchActions'),
        ('io.syn443.android.VpnLifecycleTest', 'notificationStopRetiresAFullyFrozenNativeHost'),
    ],
}
if mode in SLOW_ENGINE_STOP_REQUIRED:
    assert set(SLOW_ENGINE_STOP_REQUIRED[mode]) <= set(identities), "Missing slow engine stop outcomes"

SPLIT_DNS_TUN_REQUIRED = {
    'emulator': [('io.syn443.android.VpnLifecycleTest',
                  'unavailableNetBirdKeepsSplitDnsPrivateAndAssignedHttpReachableForAnotherUid'),
                 ('io.syn443.android.DnsFixtureReceiptTest', 'arrivalCannotTurnAnUnanswerableQuestionIntoAReply'),
                 ('io.syn443.android.DnsFixtureReceiptTest', 'assertionMetadataAcceptsOnlyOneBoundedFixtureCode')],
}
if mode in SPLIT_DNS_TUN_REQUIRED:
    assert set(SPLIT_DNS_TUN_REQUIRED[mode]) <= set(identities), "Missing split DNS and assigned HTTP device evidence"
    minimum += 3
    assert len(identities) >= minimum, "Missing additive split DNS device outcome"

RETAINED_TUN_REQUIRED = {
    'emulator': [
        ('io.syn443.android.VpnLifecycleTest', 'retainedTunStopsAndRestoresDnsAndIpv6ForAnotherUid'),
    ],
}
if mode in RETAINED_TUN_REQUIRED:
    assert set(RETAINED_TUN_REQUIRED[mode]) <= set(identities), "Missing retained TUN DNS and IPv6 outcome"

MANAGED_NETWORK_MODE_REQUIRED = {
    'emulator': [
        ('io.syn443.android.ManagedNetworkModeTest', 'userChoicePrecedesAssignmentAndExpiresAtTheExactMonotonicBoundary'),
        ('io.syn443.android.ManagedNetworkModeTest', 'changedPhysicalNetworkAuthorityOrExpiredLeaseRetireTheChoiceAndItsCommands'),
        ('io.syn443.android.ManagedNetworkModeTest', 'screenShowsAssignedSourceAndAcceptsOnlyThePermittedDurationAndMode'),
        ('io.syn443.android.ManagedNetworkModeTest', 'operatorModeReceiptRequiresCurrentAllowedChoiceAndFreshObservation'),
        ('io.syn443.android.ManagedNetworkModeTest', 'durationOnlyEditsPreserveAssignedHomeAndAutomaticRestrictedCellularModes'),
        ('io.syn443.android.ManagedNetworkModeTest', 'unavailableCurrentChoiceRequiresExplicitSelectionAndCancelDropsTheDraft'),
        ('io.syn443.android.ManagedNetworkModeTest', 'detectorChangeAndNetworkReplacementDismissStaleDialogsAndRejectLateCommands'),
        ('io.syn443.android.ManagedNetworkModeTest', 'clearingManualCellularChoiceIgnoresInvalidDraftAndRestoresDetection'),
    ],
}
if mode in MANAGED_NETWORK_MODE_REQUIRED:
    assert set(MANAGED_NETWORK_MODE_REQUIRED[mode]) <= set(identities), "Missing managed network mode outcomes"

DIRECT_RETURN_REQUIRED = {
    'policy': [
        ('io.syn443.policy.RestrictedNetBirdPolicyTest', 'localHoldMarkersNeverAuthorizeTheirOwnLaunch'),
        ('io.syn443.policy.RestrictedNetBirdPolicyTest', 'optionalDirectReturnBindsCanonicalDnsOriginAndPublicIPv4'),
        ('io.syn443.policy.RestrictedNetBirdPolicyTest', 'directReturnRejectsPrivateMalformedAndNonIPv4Targets'),
        ('io.syn443.policy.RestrictedNetBirdPolicyTest', 'directReturnRejectsAmbiguousOriginsAndNonDnsNames'),
        ('io.syn443.policy.RestrictedNetBirdPolicyTest', 'directReturnMarkerCannotEscapeItsManagedRestrictedOutbound'),
        ('io.syn443.policy.AdaptivePolicyTest', 'signedDirectReturnRequiresRestrictedPlanAndKeepsAdmissionDisabled'),
    ],
    'emulator': [
        ('io.syn443.android.RestrictedOverlayRenderTest', 'directReturnPermissionIsNeverProjectedIntoEitherSdkBranch'),
        ('io.syn443.android.TransportPathsTest', 'directReturnPermissionCannotEnterLocalConfigOrAnUnrelatedTransport'),
        ('io.syn443.android.OverlayHandoffTest', 'aSuccessfulReturnObservationStillRequiresASeparateSignedTarget'),
    ],
}
if mode in DIRECT_RETURN_REQUIRED:
    assert set(DIRECT_RETURN_REQUIRED[mode]) <= set(identities), 'Missing explicit direct management target outcomes'

RESTRICTED_NETBIRD_REQUIRED = {
    'policy': [
        ('io.syn443.policy.AdaptivePolicyTest', 'signedRestrictedNetBirdRequiresExactCapabilitiesWithoutEnablingAdmission'),
        ('io.syn443.policy.RestrictedNetBirdPolicyTest', 'onlyOneManagedDirectNodeCanNameTheRestrictedPath'),
        ('io.syn443.policy.RestrictedNetBirdPolicyTest', 'bothTagsAndSignedIdentityHaveExactTypesAndBounds'),
        ('io.syn443.policy.RestrictedNetBirdPolicyTest', 'rawMarkerCannotHideBehindAliasesDuplicatesOrForeignObjects'),
        ('io.syn443.policy.RestrictedNetBirdPolicyTest', 'legacyEnginesKeepTheirOwnLimitsAndMarkerValuesAreNotFields'),
    ],
    'emulator': [
        ('io.syn443.android.TransportPathsTest', 'restrictedNetBirdChecksEveryVlessExitAndKeepsDirectPolicyIntact'),
        ('io.syn443.android.TransportPathsTest', 'restrictedNetBirdRejectsLocalMixedAndAliasedAssignments'),
        ('io.syn443.android.TransportPathsTest', 'restrictedNetBirdCountsCachedDepthAndFourHopBudgetIncludingDownload'),
        ('io.syn443.android.TransportPathsTest', 'restrictedNetBirdRejectsAdaptivePrefixesIncludingSplitDownload'),
        ('io.syn443.android.TransportPathsTest', 'restrictedNetBirdCannotImportOrLaunchAsDirectEvenWithCurrentMaterial'),
    ],
}
if mode in RESTRICTED_NETBIRD_REQUIRED:
    assert set(RESTRICTED_NETBIRD_REQUIRED[mode]) <= set(identities), 'Missing negotiated NetBird detour outcomes'

STATUS_SELECTION_PROOF_REQUIRED = {
    'policy': [
        ('io.syn443.policy.RouteSelectionProofTest', 'statusCodesRemainDiagnosticAndDoNotSubstituteForAnExactResponse'),
        ('io.syn443.policy.RouteSelectionProofTest', 'optionalEvidenceCannotQualifyStatusButAnIndependentRequiredStageCan'),
        ('io.syn443.policy.RouteSelectionProofTest', 'quorumMustForceAtLeastOneStrongObservationWithoutRequiringASingleFixedLeaf'),
        ('io.syn443.policy.RouteSelectionProofTest', 'mandatoryEvidenceQualifiesAllAlternativesWithoutBypassingCountryIntent'),
        ('io.syn443.policy.RouteSelectionProofTest', 'depthFourAlternativeCannotHideAWeakBranch'),
        ('io.syn443.policy.RouteSelectionProofTest', 'requiredRowsCannotBorrowProofFromAnotherOutbound'),
    ],
    'emulator': [
        ('io.syn443.android.ManagedFailoverTest', 'statusOnlyCannotAuthorizeFailoverWithoutIndependentProof'),
        ('io.syn443.android.ManagedFailoverTest', 'failoverMembersMustMatchSelectorHTTPMethodAndStatus'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'statusOnlyCannotAuthorizeAdaptiveSelection'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'namedStatusAlternativeCannotBypassMandatoryAdaptiveProof'),
        ('io.syn443.android.RouteCheckPlanTest', 'requiredStatusCannotActivateOrRestoreWorkingWithoutApplicationProof'),
    ],
}
if mode in STATUS_SELECTION_PROOF_REQUIRED:
    assert set(STATUS_SELECTION_PROOF_REQUIRED[mode]) <= set(identities), 'Missing independent status selection outcomes'

MIXED_PRIORITY_REQUIRED = {
    'emulator': [
        ('io.syn443.android.RouteSearchStatusTest', 'mixedOptionalAndManualChecksLeaveTheFirstSlotForAdaptiveRecovery'),
        ('io.syn443.android.RouteSearchStatusTest', 'mixedRequiredCheckPrecedesExplorationWithoutLosingTheAdaptiveCandidate'),
        ('io.syn443.android.RouteSearchStatusTest', 'mixedStaticTurnYieldsToAdaptiveManualWorkAndCanUseAnEmptyFrontierPage'),
    ],
}
if mode in MIXED_PRIORITY_REQUIRED:
    assert set(MIXED_PRIORITY_REQUIRED[mode]) <= set(identities), 'Missing mixed route priority outcomes'

ARCHIVE_AND_EXIT_REQUIRED = {'emulator': [('io.syn443.android.ManagedAdaptiveRoutesTest', 'healthyStaticDirectCannotReplaceAnUnavailableManagedProxyOrChain'),
              ('io.syn443.android.ManagedAdaptiveRoutesTest', 'adaptiveCatalogueCannotExpressAZeroHopOrDisguisedDirectRoute')],
 'jvm': [('io.syn443.decision.DecisionTest', 'explicitPathMetricsRankByHistoryEnergyLatencyConfidenceThenId'),
         ('io.syn443.decision.DecisionTest', 'cheapDirectMetricsCannotOverridePolicyEvidenceOrExit')],
 'policy': [('io.syn443.policy.SupportArchivePermitTest', 'archivePolicyVerifiesSharedVectorsAndRedactsAuthority'),
            ('io.syn443.policy.SupportArchivePermitTest', 'archiveOfferRequiresExactPostRouteAndCanonicalEnvelope'),
            ('io.syn443.policy.SupportArchivePermitTest', 'archivePermitRejectsWrongRootsSignaturesAndCrossPurpose'),
            ('io.syn443.policy.SupportArchivePermitTest', 'archivePermitRequiresFreshExactDeviceAuthority'),
            ('io.syn443.policy.SupportArchivePermitTest', 'archivePermitEnforcesOriginalCommandAndConservativeDeadline')],
 'identity': [('io.syn443.identity.RemoteSupportArchiveTest', 'allFiveProjectionsRoundTripWithExactManifestAndOwnedBytes'),
              ('io.syn443.identity.RemoteSupportArchiveTest', 'hiddenNestedFieldFailsWithFreshCrcManifestAndArchiveHashes'),
              ('io.syn443.identity.RemoteSupportArchiveTest', 'unsupportedMembersAndAlteredZipStructureFailClosed'),
              ('io.syn443.identity.RemoteSupportArchiveTest', 'closedProjectionRejectsUnexpectedTypesAndContradictoryCounts'),
              ('io.syn443.identity.RemoteSupportArchiveTest', 'boundedInputsRejectAmbiguousJsonAndPreserveNoFailureDetails'),
              ('io.syn443.identity.RemoteArchiveUploadTest', 'sharedFrameIsExactButEmptyWireExampleIsNotAnApprovedArchive'),
              ('io.syn443.identity.RemoteArchiveUploadTest', 'androidArchiveIsByteExactAndReusesOnlyTheReviewedDeclaration'),
              ('io.syn443.identity.RemoteArchiveUploadTest', 'receiptIsBoundToBodyAndOriginalTrustedWindowOnEveryRetry')]}
if mode in ARCHIVE_AND_EXIT_REQUIRED:
    assert set(ARCHIVE_AND_EXIT_REQUIRED[mode]) <= set(identities), 'Missing approved archive or explicit path cases'

MEASURED_CHAIN_REQUIRED = {'emulator': [('io.syn443.android.VerifiedRoutePathTest', 'selectedGroupsShowOnlyEntryToExitAndLoseProofAfterOwnerChange'),
              ('io.syn443.android.VerifiedRoutePathTest', 'adaptivePathRequiresVerifiedCurrentMeasurementAndHidesUnsafeValues'),
              ('io.syn443.android.VerifiedRoutePathTest', 'mixedRouteNeverBorrowsAnIndependentAdaptiveCommit'),
              ('io.syn443.android.VerifiedRoutePathTest', 'sameDialAdaptiveGroupRequiresOnlySelectorsAndOneTerminalAdaptiveNode'),
              ('io.syn443.android.ManagedAdaptiveRoutesTest', 'onlySameDialCommitCanIdentifyTheSelectedGroupExit'),
              ('io.syn443.android.ManagedAdaptiveRoutesTest', 'selectorDialWitnessRequiresEveryDeclaredMemberOfThePath'),
              ('io.syn443.android.ManagedAdaptiveRoutesTest', 'tcpRepliesRequireCurrentSelectionAndFreshOwner'),
              ('io.syn443.android.ManagedAdaptiveRoutesTest', 'aRepeatedOrOlderSelectionCannotConfirmTheSamePathAgain'),
              ('io.syn443.android.ManagedAdaptiveRoutesTest', 'adaptiveDialIdentityRequiresBoundedDistinctHopsAndExactSelection')]}
if mode in MEASURED_CHAIN_REQUIRED:
    assert set(MEASURED_CHAIN_REQUIRED[mode]) <= set(identities), 'Missing selected route and actual exit cases'

ARCHIVE_DELIVERY_REQUIRED = {
    'identity': [
        ('io.syn443.identity.SupportArchiveTransportTest', 'archiveTransportBindsExactBodyAndFreshAuthorityOnEveryNonceRetry'),
        ('io.syn443.identity.SupportArchiveTransportTest', 'archiveAuthorityRejectsMalformedForeignAndExpiredReplies'),
        ('io.syn443.identity.SupportArchiveTransportTest', 'archiveOfferRejectsMissingOrMalformedAuthorityAndPermit'),
        ('io.syn443.identity.SupportArchiveTransportTest', 'archiveSubmissionRequiresOneCurrentReviewedPreview'),
        ('io.syn443.identity.SupportArchiveTransportTest', 'archiveUploadFencesRevokedAuthorityAndSessionBeforeEveryWrite'),
        ('io.syn443.identity.SupportArchiveTransportTest', 'archiveUploadRejectsExpiredLostOrUncorrelatedReceipt'),
        ('io.syn443.identity.SupportArchiveTransportTest', 'archiveOwnerLossCancellationAndPolicyChangesRetireTheReview'),
        ('io.syn443.identity.SupportArchiveHttpTest', 'archiveProofBindsBinaryOnlyToAuthenticatedExactPost'),
        ('io.syn443.identity.SupportArchiveHttpTest', 'archiveTransportRejectsInvalidScopeTypeAndBoundsBeforeDns'),
        ('io.syn443.identity.SupportArchiveHttpTest', 'archivePrivateCopyHasOneWriterAndIsErasedEvenOnFailure'),
        ('io.syn443.identity.SupportArchiveHttpTest', 'archiveTlsPreservesMaximumUploadAndBoundsTheReceipt'),
        ('io.syn443.identity.SupportArchiveHttpTest', 'archiveTlsCancellationAndLostRoutePreventDispatch'),
    ],
    'emulator': [
        ('io.syn443.android.SupportArchivePanelTest', 'archiveNeedsExplicitLookupPreparationReviewAndSend'),
        ('io.syn443.android.SupportArchivePanelTest', 'archiveRejectsHiddenFieldsAndChangedBytesBeforeSend'),
        ('io.syn443.android.SupportArchivePanelTest', 'archiveDiscardsPreparedBytesAndLateReplyOnPause'),
        ('io.syn443.android.SupportArchivePanelTest', 'archiveCancelAndExpiryPreventSubmission'),
        ('io.syn443.android.SupportArchivePanelTest', 'archiveMissingReceiptDoesNotRetry'),
        ('io.syn443.android.SupportArchiveForegroundTest', 'archiveOwnerCannotReuseStatusOrReconnectRights'),
        ('io.syn443.android.SupportArchiveForegroundTest', 'archivePreviewContainsOnlyDeclaredVersionAndHealthFields'),
        ('io.syn443.android.SupportArchiveForegroundTest', 'archiveDispatchRejectsPhysicalChangeOrLostOwner'),
        ('io.syn443.android.SupportArchiveForegroundTest', 'archiveBodyBudgetAppliesOnlyToItsExactPosts'),
    ],
}
if mode in ARCHIVE_DELIVERY_REQUIRED:
    assert set(ARCHIVE_DELIVERY_REQUIRED[mode]) <= set(identities), 'Missing foreground archive delivery outcomes'

DEVICE_UNLINK_REQUIRED = {
    'emulator': [
        ('io.syn443.android.LoginControllerTest', 'lostUnlinkReplyIsNotConfirmationAndAnotherOwnerSeesNoCleanup'),
        ('io.syn443.android.AccountExitControlsTest', 'unlinkSeparatesLocalRemovalRegistrationAndExternalAccess'),
        ('io.syn443.android.LoginControllerTest', 'actualControllerRegistersOnceAcrossRestartAndRevokesBeforeDeletingItsKey'),
        ('io.syn443.android.LoginControllerTest', 'lostLogoutRefreshKeepsRecoveryTombstoneWithoutRestoringSecretsOrRetryingEnrollment'),
        ('io.syn443.android.LoginControllerTest', 'cancelledCommittedEnrollmentCannotReturnAndFreshOwnerLoginCleansItsOrphan'),
        ('io.syn443.android.AccountExitControlsTest', 'registeredExitCanBeDismissedAndStaleConfirmationDisappears'),
    ],
}
if mode in DEVICE_UNLINK_REQUIRED:
    assert set(DEVICE_UNLINK_REQUIRED[mode]) <= set(identities), 'Missing device unlink evidence'

RESTRICTED_OWNER_REQUIRED = {
    'emulator': [
        ('io.syn443.android.RestrictedReplacementTest', 'replacementCannotMoveTheVoteAcrossAnUnrelatedNetworkOrLease'),
        ('io.syn443.android.RestrictedReplacementTest', 'releasedPeerUsesOneStampedRenderAndOneReadyDispatch'),
        ('io.syn443.android.RestrictedReplacementTest', 'uncertainExitOrCancellationCannotPublishOrResume'),
        ('io.syn443.android.RestrictedReplacementTest', 'delayedBindAndReadyRequireOriginalPathAndObservationDeadline'),
        ('io.syn443.android.RestrictedReplacementTest', 'badLaunchBytesAndStaleMaterialFailClosedBeforeBinding'),
        ('io.syn443.android.OverlayHandoffTest', 'oneRoutineGrantDrivesProbeAndConsumptionOffHandler'),
        ('io.syn443.android.OverlayHandoffTest', 'lateGrantAndRequiredRecoveryCannotDispatchOrRefund'),
        ('io.syn443.android.OverlayHandoffTest', 'cancelledProbeNeverCallsBinderFromHandlerOrPublishesLateResults'),
        ('io.syn443.android.OverlayHandoffTest', 'missingOrLateStorageCallbackCannotRechargeAnAcceptedRequest'),
        ('io.syn443.android.OverlayHandoffTest', 'refusalDoesNotSpendAnotherStartForTheSameObservation'),
        ('io.syn443.android.OverlayHandoffTest', 'successfulWorkerCannotPublishAfterOwnerOrObservationChanges'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'restrictedProbeNeedsFreshConfirmedNativeScopeAndModeDeadline'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'restrictedProbeDiscardsCorruptBusyAndStaleReplies'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'restrictedProbeFencesPolicyActivationAndPhysicalOwnership'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'restrictedProbeWaitsForCurrentEpochAfterInvalidation'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'restrictedProbeWaitsForRouteCompletionAndIgnoresForeignResults'),
    ],
}
if mode in RESTRICTED_OWNER_REQUIRED:
    assert set(RESTRICTED_OWNER_REQUIRED[mode]) <= set(identities), 'Missing confirmed owner and probe scheduling outcomes'

RESTRICTED_RECEIPTS_REQUIRED = {
    'emulator': [
        ('io.syn443.android.LoginControllerTest', 'visibleOverlayRefreshUsesOnlyApprovedInventoryAndPersistsSeparateReceipts'),
        ('io.syn443.android.LoginJournalTest', 'restrictedApprovalRequiresEveryIndependentReceiptAndKeepsTheCredentialBlob'),
        ('io.syn443.android.LoginJournalTest', 'restrictedReceiptCannotCrossInstallationSessionKeyOrRetirement'),
    ],
}
if mode in RESTRICTED_RECEIPTS_REQUIRED:
    assert set(RESTRICTED_RECEIPTS_REQUIRED[mode]) <= set(identities), 'Missing restricted peer receipt outcomes'

RESTRICTED_AUTH_REQUIRED = {
    'identity': [
        ('io.syn443.identity.AssignmentsTest', 'restrictedAssignmentsRequireCompleteAvailabilityAndBoundAuthority'),
        ('io.syn443.identity.AssignmentsTest', 'fullInventoryPreservesOrdinaryManagedAndCellularAssignments'),
        ('io.syn443.identity.AssignmentsTest', 'restrictedJournalRenewalAndRollbackRecheckTheLiveApproval'),
        ('io.syn443.identity.AssignmentsTest', 'offlineReauthenticationDoesNotRecoverRestrictedApprovalFromTheJournal'),
        ('io.syn443.identity.AuthProtocolTest', 'restrictedPolicyUsesBothOptInsOnlyForTheBoundDeviceRead'),
        ('io.syn443.identity.AuthProtocolTest', 'approvedInventoryCannotBeRetainedAcrossAnExpiredReadOrDispatch'),
        ('io.syn443.identity.AuthProtocolTest', 'restrictedPolicyCannotDowngradeOrBorrowAnOrdinaryApproval'),
        ('io.syn443.identity.AuthProtocolTest', 'restrictedPolicyRechecksTheOwnerAndDeadlineAtDispatchAndReceipt'),
        ('io.syn443.identity.CapabilityNegotiationTest', 'restrictedAvailabilityRequiresTheExactImmutableApprovedInventory'),
        ('io.syn443.identity.LoginPayloadTest', 'restrictedInventoryIsBoundToALiveSessionAndNeverAcceptedOnDisk'),
    ],
}
if mode in RESTRICTED_AUTH_REQUIRED:
    assert set(RESTRICTED_AUTH_REQUIRED[mode]) <= set(identities), 'Missing bound restricted assignment outcomes'

RESTRICTED_POLICY_REQUIRED = {
    'policy': [
        ('io.syn443.policy.AdaptivePolicyTest', 'signedRestrictedBoundAdmitsOnlyTheExplicitReaderAndKeepsOrdinaryPolicies'),
        ('io.syn443.policy.AdaptivePolicyTest', 'signedRestrictedBoundRequiresTargetDetectorAndExactCapabilities'),
        ('io.syn443.policy.AdaptivePolicyTest', 'signedRestrictedBoundRetainsSignatureLeaseAndInstallationBinding'),
        ('io.syn443.policy.AdaptivePolicyTest', 'signedRestrictedBoundKeepsTheSixteenCapabilityLimit'),
    ],
}
if mode in RESTRICTED_POLICY_REQUIRED:
    assert set(RESTRICTED_POLICY_REQUIRED[mode]) <= set(identities), 'Missing restricted signed plan outcomes'

RESTRICTED_INVENTORY_REQUIRED = {
    'identity': [
        ('io.syn443.identity.CapabilityNegotiationTest', 'restrictedInventoryExtendsOnlyApprovedSubsetsThroughRevisionNineteen'),
        ('io.syn443.identity.CapabilityNegotiationTest', 'restrictedOperationBindsCanonicalBytesToScopeAuthorityAndPreviousApproval'),
        ('io.syn443.identity.CapabilityNegotiationTest', 'restrictedOperationRejectsLossInvalidHistoryAndLegacyWidening'),
        ('io.syn443.identity.AuthProtocolTest', 'restrictedInventoryRequiresTheExactExtendedHeadAndKeepsLegacyNegotiationSeparate'),
        ('io.syn443.identity.AuthProtocolTest', 'restrictedInventoryProposalBindsDeviceGenerationAndRetriesIdenticalBytes'),
        ('io.syn443.identity.AuthProtocolTest', 'restrictedInventoryNeverDowngradesOrAcceptsAnUnconfirmedHead'),
        ('io.syn443.identity.AuthProtocolTest', 'restrictedInventoryChecksSessionCancellationAndExpiryAtEveryWrite'),
    ],
}
if mode in RESTRICTED_INVENTORY_REQUIRED:
    assert set(RESTRICTED_INVENTORY_REQUIRED[mode]) <= set(identities), 'Missing approved extended inventory outcomes'

LIVE_LATENCY_REQUIRED = {
    'jvm': [('io.syn443.decision.DecisionTest', 'latencyPromotionRequiresLowerBandAndBothMargins')],
    'emulator': [
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'cheaperSingleHopCannotBypassEntryExitOrCapabilityFilters'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'malformedProbeTimingCannotStartOrSteerASelection'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'latencyBandTieKeepsTheMoreConfidentIncumbent'),
    ],
}
if mode in LIVE_LATENCY_REQUIRED:
    assert set(LIVE_LATENCY_REQUIRED[mode]) <= set(identities), 'Missing adaptive latency and hard filter outcomes'

CHAT_RESUME_DIGEST_REQUIRED = {
    'emulator': [
        ('io.syn443.android.ChatPauseTest', 'resumeRejectsChangedStatusDigestAndRequiresExplicitReacquisition'),
    ],
}
if mode in CHAT_RESUME_DIGEST_REQUIRED:
    assert set(CHAT_RESUME_DIGEST_REQUIRED[mode]) <= set(identities), 'Missing resumed attachment digest outcomes'

OWNER_REVIEW_REQUIRED = {
    'identity': [('io.syn443.identity.AuthProtocolTest', 'restrictedInventoryRechecksTheForegroundOwnerBeforeEveryWriteAndAfterReplies')],
    'emulator': [
        ('io.syn443.android.LoginControllerTest', 'restrictedInventoryRequiresCurrentRegisteredOverlayAndFreshTicket'),
        ('io.syn443.android.LoginControllerTest', 'restrictedInventoryExplicitApprovalKeepsDeviceAndEnrollment'),
        ('io.syn443.android.LoginControllerTest', 'restrictedInventoryPendingAndLostReplyRecoverWithReadOnlyConfirmation'),
        ('io.syn443.android.LoginControllerTest', 'restrictedInventoryLogoutRejectsOldSessionTicket'),
        ('io.syn443.android.RestrictedInventoryControlsTest', 'proposalRequiresFreshConfirmationAndPendingOnlyChecks'),
        ('io.syn443.android.RestrictedInventoryControlsTest', 'unchangedOwnerWaitsForNewVisitBeforeReadingAvailabilityOnce'),
        ('io.syn443.android.RestrictedInventoryControlsTest', 'staleOrExpiredReviewCannotSubmitAfterOwnerOrVisibilityChanges'),
        ('io.syn443.android.RestrictedInventoryControlsTest', 'hiddenMalformedAndBusyStatesNeverStartRemoteWork'),
        ('io.syn443.android.RestrictedInventoryControlsTest', 'declinedAndRetryNeedExplicitConsentAfterEachAttempt'),
        ('io.syn443.android.RestrictedInventoryControlsTest', 'transientWorkerRetriesLocalReadOnceWithoutSubmitting'),
        ('io.syn443.android.RestrictedInventoryControlsTest', 'transientWorkerRetryIsCancelledOnOwnerOrEligibilityChange'),
    ],
}
if mode in OWNER_REVIEW_REQUIRED:
    assert set(OWNER_REVIEW_REQUIRED[mode]) <= set(identities), 'Missing restricted device review outcomes'

CHAT_HISTORY_MATCH_REQUIRED = {
    'emulator': [
        ('io.syn443.android.ChatReadReceiptsTest', 'lostSendRetryAndHistoryOnlyMarkReadAfterPeerCursorAdvances'),
        ('io.syn443.android.ChatPauseTest', 'historyMatchesOnlyTheExactDispatchedAttachmentSetAndOwner'),
    ],
}
if mode in CHAT_HISTORY_MATCH_REQUIRED:
    assert set(CHAT_HISTORY_MATCH_REQUIRED[mode]) <= set(identities), 'Missing chat history and retry outcomes'

INVENTORY_REPLY_REQUIRED = {
    'emulator': [
        ('io.syn443.android.LoginControllerTest', 'restrictedInventoryRetryRequiresReadAfterGraceAndNewConsent'),
        ('io.syn443.android.LoginControllerTest', 'restrictedInventoryDeclinesOnlyWhileTicketIsCurrent'),
        ('io.syn443.android.LoginControllerTest', 'restrictedInventoryLogoutDropsLateConfirmationRead'),
    ],
}
if mode in INVENTORY_REPLY_REQUIRED:
    assert set(INVENTORY_REPLY_REQUIRED[mode]) <= set(identities), 'Missing time-bound inventory replies outcomes'

WIFI_RESERVE_ACK_REQUIRED = {
    'recovery': [
        ('io.syn443.recovery.RequiredHealthBackoffTest', 'wifiReserveAckShortensOnlyOneMatchingWake'),
        ('io.syn443.recovery.RequiredHealthBackoffTest', 'acknowledgedSteadyReserveKeepsCellularBackoffIndependent'),
        ('io.syn443.recovery.RequiredHealthBackoffTest', 'acknowledgedSteadyReserveCannotConsumeAnotherPath'),
        ('io.syn443.recovery.RequiredHealthBackoffTest', 'lateCellularAdmissionReleasesOnlyTheExistingTick'),
        ('io.syn443.recovery.RequiredHealthBackoffTest', 'lateTickCannotReplaceAnotherReserveOrIndependentBackoff'),
        ('io.syn443.recovery.RequiredHealthBackoffTest', 'wifiReserveAckPreservesProbeGapAndIndependentBackoff'),
        ('io.syn443.recovery.RequiredHealthBackoffTest', 'wifiReserveAckRejectsStaleAndOverflowingTimes'),
        ('io.syn443.recovery.RequiredHealthBackoffTest', 'wifiReserveAckCannotReviveReplacedProtection'),
    ],
    'emulator': [
        ('io.syn443.android.FinalTcpRecheckTest', 'onlyTheOriginalAdmissionMayAdvanceThePendingWifiCheck'),
        ('io.syn443.android.FinalTcpRecheckTest', 'steadyConfirmationRespectsBothTransportsWithoutUsingHandoverAllowance'),
        ('io.syn443.android.FinalTcpRecheckTest', 'firstCellularHandoverCannotSpendAStablePathReceipt'),
        ('io.syn443.android.FinalTcpRecheckTest', 'lateCellularAdmissionAllowsOneOwnedTickAfterARecent204'),
        ('io.syn443.android.FinalTcpRecheckTest', 'lateCellularTickRejectsMissingReplacedOrExpiredProof'),
        ('io.syn443.android.FinalTcpRecheckTest', 'reserveAckCannotTransferAcrossOwnersOrCreateANewWake'),
    ],
}
if mode in WIFI_RESERVE_ACK_REQUIRED:
    assert set(WIFI_RESERVE_ACK_REQUIRED[mode]) <= set(identities), 'Missing Wi-Fi reserve receipt outcomes'

UNDERLAY_RETRY_REQUIRED = {
    'recovery': [
        ('io.syn443.recovery.PhysicalNetworkSelectionTest', 'liveReadDoesNotRequireAnUpgradeToValidated'),
        ('io.syn443.recovery.PhysicalNetworkSelectionTest', 'liveReadCannotSelectAPathOrIgnoreLostValidation'),
    ],
    'emulator': [
        ('io.syn443.android.VpnLifecycleTest', 'staleSelectedUnderlayWaitsForNetworkObservationBeforeAndAfterBind'),
        ('io.syn443.android.VpnLifecycleTest', 'policyExpiryDuringUnderlayWaitReturnsToPolicySupervisor'),
    ],
}
if mode in UNDERLAY_RETRY_REQUIRED:
    assert set(UNDERLAY_RETRY_REQUIRED[mode]) <= set(identities), 'Missing delayed interface recovery outcomes'

INVITATION_ACCOUNT_REQUIRED = {
    'identity': [
        ('io.syn443.identity.BootstrapTrustTest', 'invitationParserRejectsSubstitutionDuplicatesAndInvalidUtf8'),
        ('io.syn443.identity.BootstrapTrustTest', 'appLinkUnwrapsOnlyAnExactHttpsCarrierAndRetainsInstallationTrust'),
        ('io.syn443.identity.InvitationProtocolTest', 'stateSubstitutionClockRollbackAndNumericCoercionFailClosed'),
    ],
    'emulator': [
        ('io.syn443.android.LoginControllerTest', 'activeAccountRejectsInvitationsBeforeChangingItsSessionPolicyOrKeys'),
    ],
}
if mode in INVITATION_ACCOUNT_REQUIRED:
    assert set(INVITATION_ACCOUNT_REQUIRED[mode]) <= set(identities), 'Missing active invitation boundary outcomes'

PACKAGED_SHARED_ENTRY_REQUIRED = {
    'emulator': [
        ('io.syn443.android.PackagedSharedIngressTest', 'packagedSharedDnsFailureRecoversBothGroupsWithoutPathPenalty'),
        ('io.syn443.android.ManagedFailoverTest', 'sharedDnsFailureNeverQuarantinesPathsWithoutAVerifiedComparator'),
        ('io.syn443.android.PackagedSharedIngressTest', 'packagedSharedIngressRefusalRecoversBothGroupsWithoutExitPenalty'),
        ('io.syn443.android.PackagedSharedIngressTest', 'packagedSharedSshResponseRecoversWithoutExitPenalty'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'sharedSshBannerFailureKeepsVerifiedRecoveryWithoutPathPenalty'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'sharedSshBannerFailureRequiresOneMatchingTargetAndCause'),
    ],
}
if mode in PACKAGED_SHARED_ENTRY_REQUIRED:
    assert set(PACKAGED_SHARED_ENTRY_REQUIRED[mode]) <= set(identities), 'Missing packaged ingress recovery'

MESH_AND_ENROLLMENT_REQUIRED = {
    'emulator': [
        ('io.syn443.android.ResolverDependencyTest', 'netBirdResolverRejectsExplicitAndInheritedBootstrapCycles'),
        ('io.syn443.android.ResolverDependencyTest', 'netBirdResolverRequiresTheExactPeer'),
        ('io.syn443.android.ResolverDependencyTest', 'netBirdResolverKeepsNumericIndependentAndApplicationDnsValid'),
        ('io.syn443.android.NetBirdWifiRoutesTest', 'nestedLogicalDestinationsIntersectBeforeApplyingRoutePriority'),
        ('io.syn443.android.NetBirdWifiRoutesTest', 'mixedAddressGuardsKeepOnlyProvenIpv4Destinations'),
        ('io.syn443.android.NetBirdWifiRoutesTest', 'nestedUnsupportedOrOverBudgetGroupsNeverClaimAPrefix'),
        ('io.syn443.android.NetBirdWifiRoutesTest', 'meshAndUsesExplicitCidrsWithPortAndDomainConditions'),
        ('io.syn443.android.NetBirdWifiRoutesTest', 'conditionalRulesNeverInventRangesOrHideLaterMesh'),
        ('io.syn443.android.NetBirdWifiRoutesTest', 'conditionalMeshRejectsMalformedValuesAndSharesBudget'),
        ('io.syn443.android.InvitationControllerTest', 'manualEnrollmentScreenRetriesTransportAndServiceFailureWithTheOriginalKey'),
        ('io.syn443.android.InvitationControllerTest', 'abandonedInvitationCannotBindOrCompleteWithItsReplacementKey'),
    ],
}
if mode in MESH_AND_ENROLLMENT_REQUIRED:
    assert set(MESH_AND_ENROLLMENT_REQUIRED[mode]) <= set(identities), 'Missing mesh and manual enrollment outcomes'

RESOLVER_DEPENDENCY_REQUIRED = {
    'emulator': [
        ('io.syn443.android.ResolverDependencyTest', 'explicitResolversRejectSelfAndMutualDnsCycles'),
        ('io.syn443.android.ResolverDependencyTest', 'proxyAndGroupBootstrapRejectCyclesBeforeRendering'),
        ('io.syn443.android.ResolverDependencyTest', 'independentAndNumericBootstrapKeepSeparateTagSpaces'),
        ('io.syn443.android.ResolverDependencyTest', 'remoteDetoursAndDnsFinalDoNotImplyLocalResolution'),
        ('io.syn443.android.ResolverDependencyTest', 'missingAndAmbiguousResolverBindingsDoNotFallBackToPhysicalDns'),
    ],
}
if mode in RESOLVER_DEPENDENCY_REQUIRED:
    assert set(RESOLVER_DEPENDENCY_REQUIRED[mode]) <= set(identities), 'Missing explicit DNS dependency outcomes'

NETBIRD_RESOURCE_PREFIX_REQUIRED = {
    'emulator': [
        ('io.syn443.android.RouteSnapshotTest', 'netBirdResourcePrefixBelongsToOneCurrentCompleteObservation'),
        ('io.syn443.android.RouteSnapshotTest', 'netBirdResourcePrefixRejectsContradictoryCountsMethodsAndPaths'),
    ],
}
if mode in NETBIRD_RESOURCE_PREFIX_REQUIRED:
    assert set(NETBIRD_RESOURCE_PREFIX_REQUIRED[mode]) <= set(identities), 'Missing NetBird assigned resource prefix outcomes'

HELD_PEER_REQUIRED = {
    'emulator': [
        ('io.syn443.android.HeldOverlayRenderTest', 'heldLaunchLocalizesOnlyTheExactKeylessVlessPeer'),
        ('io.syn443.android.HeldOverlayRenderTest', 'heldLaunchRequiresBothSignedBranchesAndMatchingBytes'),
        ('io.syn443.android.HeldOverlayRenderTest', 'heldLaunchRejectsForeignPendingAndRevokedMaterial'),
        ('io.syn443.android.HeldOverlayRenderTest', 'holdCannotEnterThroughRawFieldsOrImports'),
        ('io.syn443.android.HeldOverlayRenderTest', 'ordinaryAndConfirmedLaunchesNeverInheritTheHold'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedNumericDnsRequiresEverySelectorBranch'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsRequiresAllQueryTypesBeforePublicFallback'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsUsesFirstMatchingPrivateNameCoverage'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsRejectsOverlappingBootstrapAndSdkAliases'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsValidatesBothRestrictedPathsWithoutRewriting'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsPreservesFullRouteBudgetAndTerminalDrop'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsRejectsExtraRoutesAndMalformedTerminalDrops'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsChecksLastOperatorRuleBeforeTerminalDrop'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsRuleProjectsOnlyTheResolverHost'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsFinalSurvivesDirectAndRejectRoutes'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsDistinguishesPossibleAndUnusedResolvers'),
        ('io.syn443.android.HeldOverlayRenderTest', 'restrictedDnsProjectsResolverDuringHoldAndBothHandoffs'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsFollowsOnlyActiveBootstrapLookups'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsLegacyFallbackUsesOnlyTheFirstTransport'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsRejectsBlankTagsAcrossTheWholeGraph'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsDistinguishesSelectorAndUrlTestDefaults'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsRequiresTypedDetoursBeforeRendering'),
        ('io.syn443.android.HeldOverlayRenderTest', 'managedDnsFollowsDirectWrappersWithoutGrantingOwnership'),
        ('io.syn443.android.ManagedPeerLaunchTest', 'heldPeerCannotSelectAnInitialPathFromAnUnknownOrManualMode'),
        ('io.syn443.android.ManagedPeerLaunchTest', 'initialProbeAndLiveReplacementHaveDifferentPermittedDirections'),
    ],
}
if mode in HELD_PEER_REQUIRED:
    assert set(HELD_PEER_REQUIRED[mode]) <= set(identities), 'Missing held peer launch outcomes'

WIFI_RETURN_REQUIRED = {
    'emulator': [
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'directReturnWifiOwnerRequiresExactTransportAndUntimedReport'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'directReturnHomeWifiOwnerRequiresSignedCurrentProof'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'directReturnHomeWifiOwnerRetiresPreviousAcknowledgement'),
        ('io.syn443.android.WifiReturnAdmissionTest', 'bothWifiModesRequireDirectReceiptAndConfirmedExit'),
        ('io.syn443.android.WifiReturnAdmissionTest', 'wifiCannotBorrowMissingStaleOrCellularEvidence'),
        ('io.syn443.android.WifiReturnAdmissionTest', 'wifiLossAndHomeExpiryRetirePendingDirectReceipt'),
        ('io.syn443.android.WifiReturnAdmissionTest', 'wifiReadyCannotResumeOnAnotherLinkOrLease'),
        ('io.syn443.android.WifiReturnEvidenceTest', 'oneBatchCreatesOneBoundedGrantWithoutRenewals'),
        ('io.syn443.android.WifiReturnEvidenceTest', 'failedDelayedOrReplayedBatchesCannotAuthorizeReturn'),
        ('io.syn443.android.WifiReturnEvidenceTest', 'homeDeadlineAndModeMustMatchExactly'),
        ('io.syn443.android.WifiReturnEvidenceTest', 'lossAndPathOrPolicyChangesRevokeTheOriginalProof'),
        ('io.syn443.android.WifiReturnEvidenceTest', 'freezePinsOnlyTheCurrentBatchAcrossConfirmedExit'),
        ('io.syn443.android.WifiReturnEvidenceTest', 'cellularAndWifiEvidenceCannotCrossTransports'),
        ('io.syn443.android.WifiReturnEvidenceTest', 'cellularDetectorRejectsWifiBeforeSchedulingOrCharging'),
        ('io.syn443.android.WifiReturnBatchTest', 'onlyTheSelectedValidatedIpv4LinkCanReturn'),
        ('io.syn443.android.WifiReturnBatchTest', 'newlyValidatedWifiNeedsAnAckOnlyForOptedInDetouredPeer'),
        ('io.syn443.android.WifiReturnBatchTest', 'batchCannotCrossEpochLoginOrManualChoice'),
        ('io.syn443.android.WifiReturnBatchTest', 'homeReceiptFollowsOnlyTheNewEngineWithoutExtendingItsLifetime'),
        ('io.syn443.android.WifiReturnBatchTest', 'homeRefreshOrFailedRevalidationPreventsAnOwnerTransfer'),
    ],
}
if mode in WIFI_RETURN_REQUIRED:
    assert set(WIFI_RETURN_REQUIRED[mode]) <= set(identities), 'Missing verified Wi-Fi management return outcomes'

CELLULAR_RETURN_REQUIRED = {
    'emulator': [
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'directReturnOwnerRequiresFreshAutomaticCellularReport'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'directReturnOwnerBindsStampPolicyAndPhysicalPath'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'directReturnOwnerRejectsMissingPermissionRestrictedAndWifiModes'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'directReturnOwnerWaitsForRouteCompletionAndNewEpoch'),
        ('io.syn443.android.RestrictedReplacementTest', 'confirmedOrdinaryCellularRestartsDirectOnceWithOriginalPeer'),
        ('io.syn443.android.RestrictedReplacementTest', 'directRestartRejectsMissingGrantStaleVoteAndWifi'),
        ('io.syn443.android.CellularModeDetectorTest', 'directResumeCannotReplayOrExtendFrozenCellularEvidence'),
        ('io.syn443.android.DirectReturnAdmissionTest', 'pairedReturnUsesOneBoundDescriptorAndConfirmedExit'),
        ('io.syn443.android.DirectReturnAdmissionTest', 'missingTargetSocketOrPairedObservationCannotSpendBudget'),
        ('io.syn443.android.DirectReturnAdmissionTest', 'staleGrantAndChangedOwnerCannotOpenDirectSocket'),
        ('io.syn443.android.DirectReturnAdmissionTest', 'failedHandoffCancelsReturnedHandleWithoutAnotherCharge'),
        ('io.syn443.android.DirectReturnAdmissionTest', 'onlyCurrentSuccessfulConsumptionCanPublishDirectPermit'),
        ('io.syn443.android.DirectReturnAdmissionTest', 'cancellationDuringBinderWaitDoesNotBlockController'),
        ('io.syn443.android.CellularModeEvidenceTest', 'cellularSocketHasLiveDescriptorBeforeProtectionAndClosesOnRefusal'),
    ],
}
if mode in CELLULAR_RETURN_REQUIRED:
    assert set(CELLULAR_RETURN_REQUIRED[mode]) <= set(identities), 'Missing direct return controller and retirement outcomes'

DIRECT_PROBE_REQUIRED = {
    'emulator': [
        ('io.syn443.android.DirectManagementSocketTest', 'onlySignedLiteralUsesProtectedBoundSocketOnce'),
        ('io.syn443.android.DirectManagementSocketTest', 'absentGrantForeignNetworkAndUnsafeThreadsHaveNoEffects'),
        ('io.syn443.android.DirectManagementSocketTest', 'delayedOrRewoundClockNeverReachesTheNextEffect'),
        ('io.syn443.android.DirectManagementSocketTest', 'cancellationAndRevocationFenceEveryEffect'),
        ('io.syn443.android.DirectManagementSocketTest', 'substitutedPeerOrFailedOperationClosesWithoutRetry'),
        ('io.syn443.android.DirectManagementSocketTest', 'cancellationClosesBlockedConnectOffCallerThread'),
        ('io.syn443.android.RestrictedManagementHostTest', 'directHostRejectsAndClosesDescriptorsBeforeAnyWorker'),
        ('io.syn443.android.RestrictedManagementHostTest', 'directHostRequiresCanonicalGrantAndCurrentIdentity'),
        ('io.syn443.android.RestrictedManagementHostTest', 'borrowedDescriptorSurvivesCancellationUntilWorkerRetires'),
    ],
}
if mode in DIRECT_PROBE_REQUIRED:
    assert set(DIRECT_PROBE_REQUIRED[mode]) <= set(identities), 'Missing direct socket and host outcomes'

OVERLAY_EXIT_REQUIRED = {
    'host': [
        ('io.syn443.host.OverlayExitWitnessTest', 'readyExitRequiresOriginalTokenAndReceipt'),
        ('io.syn443.host.OverlayExitWitnessTest', 'replacementPermanentlyRetiresBothExitWitnesses'),
        ('io.syn443.host.OverlayExitWitnessTest', 'abortedOrUnreadyDispatchCannotProveReadyExit'),
        ('io.syn443.host.OverlayExitWitnessTest', 'delayedIdentityReleaseCannotAuthorizeHandoff'),
    ],
    'emulator': [
        ('io.syn443.android.OverlayHandoffTest', 'exitNeedsAllThreeOwnersAndRejectsAnyInterveningLaunch'),
        ('io.syn443.android.OverlayHandoffTest', 'pendingTransitionCannotFreezeAnAmbiguousOrReplacedObservation'),
        ('io.syn443.android.OverlayHandoffTest', 'secondStopOrRotationDuringRenderCannotPublishTheReplacement'),
        ('io.syn443.android.LoginControllerTest', 'keylessOverlayLeaseRequiresCurrentOwnerAndMatchingExit'),
        ('io.syn443.android.LoginControllerTest', 'keylessOverlayLeaseRejectsRepeatedSessionAndLogout'),
        ('io.syn443.android.LoginControllerTest', 'keylessOverlayLeaseRejectsMaterialRenewalWithUnchangedConfig'),
        ('io.syn443.android.RestrictedOverlayObservationTest', 'bothBranchesPublishOnlyRenderedRoutesAndRedactedConfig'),
        ('io.syn443.android.RestrictedOverlayObservationTest', 'revocationDuringRenderingSuppressesBothObservations'),
        ('io.syn443.android.RestrictedOverlayObservationTest', 'failedOrReplayedHandoffCannotPublishFallbackObservations'),
        ('io.syn443.android.CellularModeEvidenceTest', 'handoffRequiresFreshConfirmationAfterConflictingOrInconclusiveRounds'),
        ('io.syn443.android.CellularModeEvidenceTest', 'frozenHandoffRejectsLateResultsUntilReset'),
        ('io.syn443.android.CellularModeEvidenceTest', 'frozenHandoffCancelsAnActiveRoundWithoutExtendingEvidence'),
    ],
}
if mode in OVERLAY_EXIT_REQUIRED:
    assert set(OVERLAY_EXIT_REQUIRED[mode]) <= set(identities), 'Missing overlay exit outcomes'

CHAT_LIFECYCLE_REQUIRED = {
    'emulator': [
        ('io.syn443.android.ChatOfflineQueueTest', 'coldOfflineChatShowsOnlyPendingCountAndRestoresItDuringBackoff'),
        ('io.syn443.android.ChatOfflineQueueTest', 'changedOrDeniedSessionCannotRevealOrDispatchOfflineDrafts'),
        ('io.syn443.android.ChatUiTest', 'supportChatRecreationRetainsPollThrottleAndAutomaticSendDelay'),
        ('io.syn443.android.ChatUiTest', 'supportChatGenerationChangeRejectsOldRetriesAndLateCompletions'),
        ('io.syn443.android.ChatUiTest', 'supportChatResumesAfterRepeatedBackgroundTransitions'),
    ],
}
if mode in CHAT_LIFECYCLE_REQUIRED:
    assert set(CHAT_LIFECYCLE_REQUIRED[mode]) <= set(identities), 'Missing chat lifecycle outcomes'
if mode == 'emulator':
    assert ('io.syn443.android.EnrolledVpn', 'enrolledChatRestoresMissingPartAcrossWifiLossWithoutRestartingVpn') in identities, 'Missing interrupted chat delivery outcome'

MARKUP_FILE_REQUIRED = {
    'emulator': [
        ('io.syn443.android.ChatReadReceiptsTest', 'chatUntrustedHistoryStaysLiteralUntilAnExplicitSave'),
        ('io.syn443.android.ChatStorageTest', 'chatMarkupImportsStayOpaqueAndPathFreeAcrossEncryptedReopen'),
        ('io.syn443.android.ChatIpcTest', 'chatMarkupDownloadsUseOnlyAttachmentIdAndVerifiedBytes'),
        ('io.syn443.android.ChatIpcTest', 'chatDeniedOrCorruptMarkupDownloadsErasePartialFiles'),
    ],
}
if mode in MARKUP_FILE_REQUIRED:
    assert set(MARKUP_FILE_REQUIRED[mode]) <= set(identities), 'Missing chat attachment safety outcomes'

ASSIGNED_DEGRADED_REQUIRED = {
    'emulator': [
        ('io.syn443.android.LoginControllerTest', 'signedOfflineNasRecoversNonRuAndNewRegressionRollsBackOnlyOnce'),
    ],
}
if mode in ASSIGNED_DEGRADED_REQUIRED:
    assert set(ASSIGNED_DEGRADED_REQUIRED[mode]) <= set(identities), 'Missing signed degraded assignment outcomes'

RESTRICTED_MANAGEMENT_REQUIRED = {
    'emulator': [
        ('io.syn443.android.RestrictedManagementHostTest', 'actualPrivateHostRejectsRequestsWithoutReadySession'),
        ('io.syn443.android.RestrictedManagementHostTest', 'validatesCanonicalTargetAndBoundedStartWindow'),
        ('io.syn443.android.RestrictedManagementHostTest', 'probeAndConsumeRunOffBinderAndOnlyOneTakeSucceeds'),
        ('io.syn443.android.RestrictedManagementHostTest', 'foreignUidCannotStartReadOrCancel'),
        ('io.syn443.android.RestrictedManagementHostTest', 'queuedOrLateNativeCreationCannotOpenAProbe'),
        ('io.syn443.android.RestrictedManagementHostTest', 'ownerLossAndLeaseChangesRevokeObservedOrPendingResult'),
        ('io.syn443.android.RestrictedManagementHostTest', 'expiryRetiresAbandonedCheckWithoutPolling'),
        ('io.syn443.android.RestrictedManagementHostTest', 'factoryProbeAndConsumeFailuresAreTerminal'),
        ('io.syn443.android.RestrictedManagementHostTest', 'cancellationRetainsSlotUntilBlockedWorkExits'),
        ('io.syn443.android.RestrictedManagementHostTest', 'competingTakesCanOnlyDeliverOneSuccess'),
        ('io.syn443.android.OverlayHandoffTest', 'nativeManagementReceiptNeedsExactOwnerAndConfirmedStopBeforeRender'),
        ('io.syn443.android.OverlayHandoffTest', 'staleOrManualDetectionAndInvalidAdmissionCannotStartManagement'),
        ('io.syn443.android.OverlayHandoffTest', 'failedProbeAndRevocationDuringConsumptionCannotProduceAPermit'),
    ],
}
if mode in RESTRICTED_MANAGEMENT_REQUIRED:
    assert set(RESTRICTED_MANAGEMENT_REQUIRED[mode]) <= set(identities), 'Missing restricted management admission outcomes'

ENGINE_MATRIX_REQUIRED = {
    'emulator': [
        ('io.syn443.android.EngineCompatibilityTest', 'packagedEngineMatchesCurrentHostBeforeOpeningATunnel'),
        ('io.syn443.android.EngineCompatibilityTest', 'missingIdentityOrVersionSubstitutionCannotStartTheEngine'),
    ],
}
if mode in ENGINE_MATRIX_REQUIRED:
    assert set(ENGINE_MATRIX_REQUIRED[mode]) <= set(identities), 'Missing packaged engine compatibility outcomes'

STABILITY_WINDOW_REQUIRED = {
    'jvm': [
        ('io.syn443.decision.PathStabilityHistoryTest', 'threeAndFourSuccessesRemainProvisionalAndTheFifthExpiresWithItsWindow'),
        ('io.syn443.decision.PathStabilityHistoryTest', 'everyFiveSampleHistoryUsesTheReferenceSteadyBoundaryIncludingFailures'),
    ],
    'emulator': [
        ('io.syn443.android.RouteSearchStatusTest', 'onlyFreshSelectedRoutesShowPassiveStabilityForTheirCurrentOwner'),
        ('io.syn443.android.OperatorReadConsentTest', 'stabilityProjectionRequiresExplicitOptInFreshEvidenceAndClosedFields'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'mixedTransportsUseLatencyInsteadOfInventingSetupCosts'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'recoveredSharedExitWithFewerProxySessionsNeedsThreeFreshSuccesses'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'cheaperIndependentExitNeedsThreeFreshConfirmedChecks'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'latencySwitchRequiresThreeFreshSignificantComparableSamples'),
    ],
}
if mode in STABILITY_WINDOW_REQUIRED:
    assert set(STABILITY_WINDOW_REQUIRED[mode]) <= set(identities), 'Missing full stability window outcomes'

INVENTORY_READ_REQUIRED = {
    'identity': [
        ('io.syn443.identity.AuthProtocolTest', 'extendedInventoryIsAnExplicitBoundReadWithoutFeatureOptIns'),
        ('io.syn443.identity.AuthProtocolTest', 'extendedInventoryRejectsAmbiguousUnsupportedOrInconsistentReplies'),
    ],
}
if mode in INVENTORY_READ_REQUIRED:
    assert set(INVENTORY_READ_REQUIRED[mode]) <= set(identities), 'Missing inventory read outcomes'

MOBILE_OIDC_REQUIRED = {
    'identity': [
        ('io.syn443.identity.IdentityTest', 'pkceBrowserRequestBindsExactIssuerCallbackStateNonceAndKey'),
        ('io.syn443.identity.IdentityTest', 'callbackRejectsWrongStateIssuerAndMixedCodeError'),
        ('io.syn443.identity.IdentityTest', 'callbackRejectsDuplicateEncodedMembersAndWrongSurface'),
        ('io.syn443.identity.IdentityTest', 'callbackRequiresExactRegisteredBytesForSuccessAndErrors'),
        ('io.syn443.identity.IdentityTest', 'oidcRequiresSignedIdentityAndSenderConstrainedAccess'),
        ('io.syn443.identity.IdentityTest', 'oidcRejectsIssuerAudienceAuthorizedPartyAndTimeErrors'),
        ('io.syn443.identity.IdentityTest', 'jwtRejectsUntrustedHeadersSignaturesAndDuplicateClaims'),
        ('io.syn443.identity.AuthProtocolTest', 'pinnedDiscoveryAndCodeExchangeVerifyActualRsaTokens'),
    ],
    'emulator': [
        ('io.syn443.android.LoginPilotTest', 'controllerRestartResumesSameBrowserGenerationWithoutANewKey'),
        ('io.syn443.android.LoginPilotTest', 'exactErrorCallbackIsSingleUseAndNeverConnectsVpn'),
    ],
}
if mode in MOBILE_OIDC_REQUIRED:
    assert set(MOBILE_OIDC_REQUIRED[mode]) <= set(identities), 'Missing mobile OIDC outcomes'

NETBIRD_PATH_REQUIRED = {
    'identity': [
        ('io.syn443.identity.NetBirdPeerPathTest', 'directAndRelayRequireConsistentPeerEvidence'),
        ('io.syn443.identity.NetBirdPeerPathTest', 'missingFlagsAndInactivePeersNeverProveAPath'),
    ],
    'emulator': [
        ('io.syn443.android.NetBirdProfileStateTest', 'peerRowsAndSummaryRejectConflictingOrRetiredPathEvidence'),
        ('io.syn443.android.NetBirdProfileStateTest', 'peerScreenWithdrawsContradictoryPathAndRestoresConfirmedRelay'),
        ('io.syn443.android.NetBirdProfileStateTest', 'registrationReceiptDoesNotOverrideAFailedOrStaleConnection'),
        ('io.syn443.android.NetBirdProfileStateTest', 'tcpPathNeedsFreshMatchingVlessAndRejectsDirect'),
        ('io.syn443.android.NetBirdProfileStateTest', 'tcpPathAndSelectedProxyChangeIndependentlyOnScreen'),
    ],
}
if mode in NETBIRD_PATH_REQUIRED:
    assert set(NETBIRD_PATH_REQUIRED[mode]) <= set(identities), 'Missing NetBird peer path outcomes'

CHAT_READ_REQUIRED = {
    'emulator': [
        ('io.syn443.android.ChatReadReceiptsTest', 'sentAndReadLabelsRequireTheExactSenderRegardlessOfRole'),
        ('io.syn443.android.ChatReadReceiptsTest', 'lazyListSkipsClippedTailAndNavigationAndCoalescesRepeatedRefreshes'),
        ('io.syn443.android.ChatReadReceiptsTest', 'leavingThePageCancelsInFlightReadWithoutConfirmingItsCursor'),
        ('io.syn443.android.ChatReadReceiptsTest', 'staleForeignAndFailedReadsDoNotConsumeTheCurrentPage'),
        ('io.syn443.android.ChatHistoryWindowTest', 'lateForeignOrHiddenPagesCannotAcknowledgeTheActiveConversation'),
    ],
}
if mode in CHAT_READ_REQUIRED:
    assert set(CHAT_READ_REQUIRED[mode]) <= set(identities), 'Missing visible chat receipt outcomes'

CHAT_PICKER_REQUIRED = {
    'emulator': [
        ('io.syn443.android.ChatComposerTest', 'changingRecipientDisposesFocusedComposerEvenInTheSameSession'),
        ('io.syn443.android.ChatPickerOwnershipTest', 'pickerResultIsSingleUseAndCannotConsumeANewerLaunch'),
        ('io.syn443.android.ChatPickerOwnershipTest', 'logoutSwitchAndReopeningTheSameDialogRejectStalePicksBeforeImport'),
        ('io.syn443.android.ChatPickerOwnershipTest', 'sessionChangeAfterImportRemovesOnlyThisRowAndPreservesNewComposer'),
        ('io.syn443.android.ChatPickerOwnershipTest', 'cancellationAfterFileCommitReclaimsRowWithoutPublishing'),
        ('io.syn443.android.ChatPickerOwnershipTest', 'delayedDraftCannotFollowNewRecipientOrClearReplacementText'),
        ('io.syn443.android.ChatPickerOwnershipTest', 'downloadNeverSuggestsRemotePathsOrControlCharacters'),
        ('io.syn443.android.ChatStorageTest', 'chatVideoBitrateRejectsUnsupportedDurationsAtTheActualBudgetBoundary'),
        ('io.syn443.android.ChatStorageTest', 'chatMalformedVideoCannotFallBackToOriginal'),
        ('io.syn443.android.ChatStorageTest', 'chatVideoEncoderStartFailureAndNoSpaceCleanUpBeforeRetry'),
        ('io.syn443.android.LoginControllerTest', 'logoutDuringUploadDropsLateSuccessAndIsolatesTheNextAccount'),
        ('io.syn443.android.LoginControllerTest', 'losingAdminDuringUploadRequiresReviewWithoutPublishingOrLoggingOut'),
        ('io.syn443.android.ChatStorageTest', 'chatRotatedVideoExportsAudioWithBoundedProgress'),
        ('io.syn443.android.ChatStorageTest', 'chatVideoLateExportFailureDiscardsLargeOriginalBeforeRetry'),
        ('io.syn443.android.ChatVideoResponsivenessTest', 'composerCancelsVideoWhileEncoderStartupIsBlocked'),
        ('io.syn443.android.ChatIpcTest', 'fullSlashHeavyPartCrossesRealControllerBinderBothWays'),
        ('io.syn443.android.ChatIpcTest', 'mailboxEnforcesBothUtf8BudgetsAndRejectsOversizePart'),
        ('io.syn443.android.ChatIpcTest', 'mailboxPollSendsOnlyGenerationAndNeverPublishesFailedBody'),
        ('io.syn443.android.ChatIpcTest', 'mailboxOwnDeadlineRemainsRetryableAndCallerCancellationDropsLateSuccess'),
        ('io.syn443.android.LoginControllerTest', 'fullBinaryChatPartSurvivesControllerAndSignedRequestBudget'),
        ('io.syn443.android.ChatPickerOwnershipTest', 'pickedNamesKeepWholeScalarsAndRoundTripTheDraftSnapshot'),
        ('io.syn443.android.ChatPickerOwnershipTest', 'committedChipRemovalSurvivesCancellationWithoutTouchingAnotherDialog'),
    ],
}
if mode in CHAT_PICKER_REQUIRED:
    assert set(CHAT_PICKER_REQUIRED[mode]) <= set(identities), 'Missing chat selection and export outcomes'

NATIVE_OWNER_REQUIRED = {
    'host': [
        ('io.syn443.host.NativeOwnerReceiptTest', 'onlyTheOriginalProcessInTheSameBootCanBeRetired'),
        ('io.syn443.host.NativeOwnerReceiptTest', 'invalidOwnershipEvidenceCannotAuthorizeTermination'),
        ('io.syn443.host.NativeBindGuardTest', 'repeatedConnectRetiresOnlyAfterExitProof'),
        ('io.syn443.host.NativeBindGuardTest', 'unchangedGenerationAllowsOriginalDispatch'),
        ('io.syn443.host.NativeBindGuardTest', 'lateCallbackCannotRetireReplacement'),
        ('io.syn443.host.NativeBindGuardTest', 'supersededReservationReleasesBeforeRegistration'),
        ('io.syn443.host.NativeBindGuardTest', 'pendingIdentityUsesOnlyTheOriginalStopWindow'),
        ('io.syn443.host.NativeBindGuardTest', 'deadBinderOrChangedProcessCannotAuthorizeTermination'),
        ('io.syn443.host.NativeLaunchGuardTest', 'unattachedExpiryFencesLateCreation'),
        ('io.syn443.host.NativeLaunchGuardTest', 'onlyExactServiceCanExpireBeforeStart'),
        ('io.syn443.host.NativeLaunchGuardTest', 'acceptedStartRejectsEveryLateOperation'),
        ('io.syn443.host.NativeLaunchGuardTest', 'attachAndUnattachedExpiryHaveOneWinner'),
        ('io.syn443.host.NativeLaunchGuardTest', 'concurrentStartsAndExpiryHaveOneWinner'),
        ('io.syn443.host.NativeRevocationFenceTest', 'requiresBothAcknowledgementsWithinOneBudget'),
        ('io.syn443.host.NativeRevocationFenceTest', 'deadlineDuringPeerCallCannotStartInvalidation'),
        ('io.syn443.host.NativeRevocationFenceTest', 'expiryAndClockReversalCannotAdmitDelayedWork'),
        ('io.syn443.host.NativeRevocationFenceTest', 'deadlineRetainsSlotUntilActualWorkerExit'),
        ('io.syn443.host.NativeRevocationFenceTest', 'failureRejectionAndInterruptionStayClosed'),
    ],
    'emulator': [
        ('io.syn443.android.VpnLifecycleTest', 'controllerDeathBeforeIdentityLockRetiresFrozenTunOwnerBeforeRestart'),
        ('io.syn443.android.VpnLifecycleTest', 'repeatedStopAfterControllerDeathRetiresFrozenTunOwnerWithoutRestart'),
        ('io.syn443.android.VpnLifecycleTest', 'fullyFrozenNativeProcessIsKilledOutsideItsControlLoop'),
    ],
}
if mode in NATIVE_OWNER_REQUIRED:
    assert set(NATIVE_OWNER_REQUIRED[mode]) <= set(identities), 'Missing native ownership recovery outcomes'

MEASURED_BASELINE_REQUIRED = {
    'policy': [
        ('io.syn443.policy.PolicyTest', 'baselineOutageCanDegradeButNeverHideRegression'),
        ('io.syn443.policy.PolicyTest', 'firstActivationCannotMistakeMissingEvidenceForAnOutage'),
        ('io.syn443.policy.PolicyTest', 'measuredBaselineCannotCrossIntentNetworkEngineOrSignedTarget'),
        ('io.syn443.policy.PolicyTest', 'offlineHomeCheckAllowsNonRuRecoveryButNeverANewRequiredFailure'),
    ],
    'identity': [
        ('io.syn443.identity.AssignmentsTest', 'missingAndRevokedBaselinesCannotAuthorizeDegradedAssignmentOrRetry'),
    ],
}
if mode in MEASURED_BASELINE_REQUIRED:
    assert set(MEASURED_BASELINE_REQUIRED[mode]) <= set(identities), 'Missing measured activation baseline outcomes'

HANDOFF_REQUIRED = {
    'policy': [
        ('io.syn443.policy.AdaptivePolicyTest', 'signedManagedAdaptiveCellularEnginePreservesFullRuleBudgetAndTerminalDrop'),
        ('io.syn443.policy.AdaptivePolicyTest', 'engineRuleBudgetRejectsExtraRoutesAndMalformedOrMisplacedGuards'),
    ],
    'identity': [
        ('io.syn443.identity.OverlayAssignmentsTest', 'managedIdentitySurvivesOnlyTheExactTerminalDropBeyondPortableRules'),
    ],
    'emulator': [
        ('io.syn443.android.RestrictedOverlayRenderTest', 'handoffProjectionPreservesIdentityAndOnlyDirectKeepsItsIceTimeout'),
        ('io.syn443.android.RestrictedOverlayRenderTest', 'handoffProjectionRejectsAliasesLocalMaterialAndForeignPathsWithoutDisclosure'),
        ('io.syn443.android.RestrictedOverlayRenderTest', 'handoffProjectionCannotRebindTheOriginalMaterialOrRenderThroughOrdinaryEntryPoints'),
        ('io.syn443.android.OverlayHandoffTest', 'directAndVlessRenderTheSamePeerOnlyAfterConfirmedStop'),
        ('io.syn443.android.OverlayHandoffTest', 'failedOrAmbiguousStopCannotResumeOrAuthorizeDirect'),
        ('io.syn443.android.OverlayHandoffTest', 'expiredReplacedOrReplayedProofCannotAuthorizeAHandoff'),
        ('io.syn443.android.OverlayHandoffTest', 'staleOwnerOrLostAdmissionFencesBothSidesOfRendering'),
        ('io.syn443.android.OverlayHandoffTest', 'onlyAutomaticCorroboratedDetectionAndExactExitAuthorizeChange'),
    ],
}
ROUTE_CONFIDENCE_REQUIRED = {
    'jvm': {
        ('io.syn443.decision.PathStabilityHistoryTest', 'confidenceRequiresStableComparableWindowsAndExactAttempt'),
        ('io.syn443.decision.PathStabilityHistoryTest', 'confidenceUsesMeasuredP95AndLatestBandWithoutBorrowingPastLosses'),
        ('io.syn443.decision.PathStabilityHistoryTest', 'confidenceIgnoresDuplicateStaleAndUntimedResultsAndExpiresAtTenMinutes'),
    },
    'emulator': {
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'confidenceTiePromotesFormerIncumbentOnlyAfterThreeLiveConfirmations'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'confidenceCannotOverrideLatencyBandUnknownCostOrInsufficientHistory'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'confidenceDoesNotLendConfirmationsToALatencySwitch'),
    },
}
if mode in ROUTE_CONFIDENCE_REQUIRED:
    assert ROUTE_CONFIDENCE_REQUIRED[mode] <= set(identities), 'Missing live route confidence or expiry checks'

if mode in HANDOFF_REQUIRED:
    required = set(HANDOFF_REQUIRED[mode])
    assert len(required) == len(HANDOFF_REQUIRED[mode]) == {'policy': 2, 'identity': 1, 'emulator': 8}[mode]
    assert required <= set(identities), 'Missing managed NetBird handoff outcomes'

CELLULAR_DETECTION_REQUIRED = {
    'policy': [
        ('io.syn443.policy.CellularDetectionPolicyTest', 'goGrantPreservesIndependentTargetsAndDefensiveMetadata'),
        ('io.syn443.policy.CellularDetectionPolicyTest', 'numericAddressAdmissionMatchesGoPublicExclusionsWithoutNameResolution'),
        ('io.syn443.policy.CellularDetectionPolicyTest', 'closedFieldsIntegerPinAndTargetShapeRejectMalformedWire'),
        ('io.syn443.policy.CellularDetectionPolicyTest', 'grantRawSizeAndRootExtractionRemainBounded'),
        ('io.syn443.policy.CellularDetectionPolicyTest', 'canonicalIPv6AliasesCannotMasqueradeAsIndependentTargets'),
        ('io.syn443.policy.AdaptivePolicyTest', 'signedCellularGrantRequiresExactCapabilityAndAdaptiveConfigure'),
        ('io.syn443.policy.AdaptivePolicyTest', 'signedCellularGrantRejectsRawDuplicatesAndMalformedTargets'),
    ],
    'identity': [
        ('io.syn443.identity.AuthProtocolTest', 'dormantCellularDetectorIsNeitherAdvertisedNorRequestedOnPolicyReads'),
        ('io.syn443.identity.AssignmentsTest', 'legacySignedXmuxAcceptsFullEighteenButPartialDetectorAvailabilityStaysClosed'),
    ],
    'health': [
        ('io.syn443.health.TlsTest', 'optionalPeerPinFollowsTrustAndPrecedesTheHttpRequest'),
    ],
    'emulator': [
        ('io.syn443.android.CellularDetectionBindingTest', 'verifiedCellularMetadataReachesPreparedBindingAndIsStrippedBeforeNative'),
        ('io.syn443.android.CellularDetectionBindingTest', 'seventeenCapabilityAssignmentCannotActivateDetectorOrReplaceItsCurrentBinding'),
        ('io.syn443.android.LoginControllerTest', 'reauthenticationRecoversApprovedCellularReceiptAndCommitsMarkedPolicy'),
        ('io.syn443.android.LoginControllerTest', 'reauthenticationWithUnapprovedCellularHeadKeepsPriorAssignment'),
        ('io.syn443.android.LoginControllerTest', 'signedXmuxAssignmentSurvivesFailedDetectorReceiptAndRestoresInOrder'),
        ('io.syn443.android.CellularModeEvidenceTest', 'restrictedEvidenceNeedsIndependentFailuresAndAControl'),
        ('io.syn443.android.CellularModeEvidenceTest', 'evidenceRequiresRepeatedRoundsAndCannotCrossScopeOrLease'),
        ('io.syn443.android.CellularModeEvidenceTest', 'missingStartDeadlineAndProtectionFailureCannotSendFurtherChecks'),
        ('io.syn443.android.CellularModeEvidenceTest', 'passiveModeStatusExpiresAtTheDetectorDeadlineBeforeTheNextTick'),
        ('io.syn443.android.CellularModeEvidenceTest', 'settledModeUsesFewerChecksAndANewObservationCanRestoreFastConfirmation'),
        ('io.syn443.android.CellularModeEvidenceTest', 'requiredChecksDeferDetectionAndFenceQueuedAttempts'),
        ('io.syn443.android.CellularModeEvidenceTest', 'lateCellularAdmissionCannotOutliveRecoveryPreemption'),
        ('io.syn443.android.CellularModeEvidenceTest', 'preemptedDetectorResumesAfterRequiredWindowWithoutPeriodicCollision'),
        ('io.syn443.android.CellularModeEvidenceTest', 'deniedOrLateStartCannotCountAsAnInconclusiveCellularRound'),
        ('io.syn443.android.CellularModeEvidenceTest', 'requiredCheckCancelsActiveCellularRoundWithoutRefund'),
    ],
}
if mode in CELLULAR_DETECTION_REQUIRED:
    assert set(CELLULAR_DETECTION_REQUIRED[mode]) <= set(identities), "Missing exact cellular detector outcomes"

RECOVERY_REPORT_REQUIRED = {
    "emulator": [
        ("io.syn443.android.ControllerAdmissionTest", "overlappingRecoveriesInvalidateQueuedTicketsUntilTheLastClose"),
        ("io.syn443.android.ControllerAdmissionTest", "recoveryCancelsOnlyTheCurrentTransportAndRejectsItsLateReply"),
        ("io.syn443.android.ControllerAdmissionTest", "cancellationDoesNotHoldTheAdmissionLock"),
        ("io.syn443.android.ControllerAdmissionTest", "periodicProbeDefersOnlyNewReportsForOneTick"),
        ("io.syn443.android.LoginControllerTest", "recoveryDefersTechnicalTelemetryWithoutAttemptOrAck"),
        ("io.syn443.android.LoginControllerTest", "recoveryDefersRuntimeObservationWithoutAttemptOrAck"),
        ("io.syn443.android.LoginControllerTest", "recoveryStillAllowsTrustedPolicyRefresh"),
        ("io.syn443.android.LoginControllerTest", "periodicProbeDeferralLeavesBothReportDeadlinesDue"),
        ("io.syn443.android.RequiredProbeDispatchTest", "queuedAndRunningChecksHoldBackBothChannelsUntilTheLastExit"),
        ("io.syn443.android.RequiredProbeDispatchTest", "rejectionWorkerFailureAndServiceShutdownNeverStrandTheNextReport"),
    ],
}
if mode in RECOVERY_REPORT_REQUIRED:
    assert set(RECOVERY_REPORT_REQUIRED[mode]) <= set(identities), "Missing recovery priority report outcomes"

TRIAL_PREFLIGHT_REQUIRED = {
    "emulator": [
        ("io.syn443.android.LocalTrialPreflightTest", "exactAnonymousGetRequiresTheCurrentSignedService"),
        ("io.syn443.android.LocalTrialPreflightTest", "foreignOwnersEpochsAndAttemptsCannotExchangeProofs"),
        ("io.syn443.android.LocalTrialPreflightTest", "requestAndTrialDeadlinesRemainExclusive"),
        ("io.syn443.android.LocalTrialPreflightTest", "rollbackNeedsCommittedLastGoodLeaseAndBothRestartSlots"),
        ("io.syn443.android.LocalTrialPreflightTest", "shortRestoreReserveAndExactBudgetBoundaryAreRejected"),
        ("io.syn443.android.LocalTrialPreflightTest", "workerBoundaryRejectsMainAndBinder"),
        ("io.syn443.android.TrialServiceHostTest", "validatesBoundedWindowAndCandidateBeforeEnqueue"),
        ("io.syn443.android.TrialServiceHostTest", "workerOwnsBytesAndOneTakeConsumesReply"),
        ("io.syn443.android.TrialServiceHostTest", "foreignUidCannotStartReadOrCancel"),
        ("io.syn443.android.TrialServiceHostTest", "rejectionInlineExecutorAndFailedDeathLinkAreTerminal"),
        ("io.syn443.android.TrialServiceHostTest", "cancellationBeforeWorkerDiscardsQueuedFactory"),
        ("io.syn443.android.TrialServiceHostTest", "latestStartAndDeadlineAreRecheckedAcrossFactory"),
        ("io.syn443.android.TrialServiceHostTest", "staleExchangeOrObservationCannotDeliverBytes"),
        ("io.syn443.android.TrialServiceHostTest", "invalidNativeResultsAreClearedAndRefused"),
        ("io.syn443.android.TrialServiceHostTest", "unknownNativeRetirementNeverReleasesSlot"),
        ("io.syn443.android.TrialServiceHostTest", "ownerDeathDuringFactoryRetainsSlotUntilLateHandleRetires"),
        ("io.syn443.android.TrialServiceHostTest", "cancellationDuringExchangeRetainsSlotUntilWorkerExits"),
        ("io.syn443.android.TrialServiceHostTest", "abandonedResultExpiresWithoutPolling"),
        ("io.syn443.android.TrialServiceHostTest", "cancellationBeforeExchangeWaitsForFinalRetirement"),
        ("io.syn443.android.TrialServiceHostTest", "runningAndPreflightRequireTheSameCanonicalTarget"),
        ("io.syn443.android.TrialServiceHostTest", "runningCheckExchangesWithoutCandidateAndSharesTheOneUseSlot"),
        ("io.syn443.android.TrialServiceHostTest", "runningCheckRejectsStaleWindowsOwnersAndLateAnswers"),
        ("io.syn443.android.TrialServiceHostTest", "runningCheckCancellationWaitsForNativeRetirement"),
        ("io.syn443.android.RunningTrialDispatchTest", "runningCheckReturnsOnlyTheExactRequestOnce"),
        ("io.syn443.android.RunningTrialDispatchTest", "runningCheckRechecksOwnerBeforeStartAndAfterCancellation"),
        ("io.syn443.android.RunningTrialDispatchTest", "runningCheckWipesRepliesOnOwnerLossOrTransportFailure"),
        ("io.syn443.android.RunningTrialDispatchTest", "runningCheckBoundsPollingAndMonotonicTime"),
        ("io.syn443.android.RunningTrialDispatchTest", "runningCheckPreservesInterruptionAndWorkerBoundary"),
        ("io.syn443.android.RunningTrialDispatchTest", "runningEngineUsesOnlyOriginalPlatformAndRequest"),
        ("io.syn443.android.RunningTrialDispatchTest", "runningEngineRejectsInvalidTargetOrHandoffBeforeBinder"),
        ("io.syn443.android.RunningTrialProofTest", "signedDescriptorConfirmsRunningCandidateOnlyOnce"),
        ("io.syn443.android.RunningTrialProofTest", "anotherSignedRevisionCannotConfirmRunningCandidate"),
        ("io.syn443.android.RunningTrialProofTest", "runningReplyExpiresAtRequestOrTrialDeadline"),
        ("io.syn443.android.RunningTrialProofTest", "networkAndServiceLossRetireRunningCandidate"),
        ("io.syn443.android.RunningTrialProofTest", "runningHashMustMatchBeforeAndAfterReply"),
        ("io.syn443.android.RunningTrialProofTest", "equalReplacementOwnerDropsSignedRunningReply"),
        ("io.syn443.android.RunningTrialProofTest", "directManagementReportCannotReplaceRunningProof"),
        ("io.syn443.android.RunningTrialProofTest", "runningProofAcceptsBoundedClockDrift"),
        ("io.syn443.android.RunningTrialProofTest", "runningProofRejectsEarlierProjectedCutoff"),
        ("io.syn443.android.RunningTrialProofTest", "prepaidProofUsesTwoLivePointsWithoutSpendingTheGrantOnControllerQueues"),
        ("io.syn443.android.RunningTrialProofTest", "prepaidPointRejectsStaleOwnersNetworksAndMidReadRevocation"),
        ("io.syn443.android.RunningTrialProofTest", "prepaidValidationCannotExtendTheOneSecondStartCutoff"),
        ("io.syn443.android.LocalTrialPreflightTest", "workerVerifiesSignedManifestBeforeConsent"),
        ("io.syn443.android.LocalTrialPreflightTest", "workerRejectsChangedCandidateBeforeDispatch"),
        ("io.syn443.android.LocalTrialPreflightTest", "workerCancelsOnTerminalReplyOrTransportFailure"),
        ("io.syn443.android.LocalTrialPreflightTest", "workerRejectsAnotherSignedManifest"),
        ("io.syn443.android.LocalTrialPreflightTest", "workerDropsReplyAfterOwnerOrDispatchLoss"),
        ("io.syn443.android.LocalTrialPreflightTest", "workerStopsAtDeadlineOrPollLimit"),
        ("io.syn443.android.LocalTrialPreflightTest", "workerCancelsWhenDetachedDuringPause"),
        ("io.syn443.android.LocalTrialPreflightTest", "workerRechecksLeaseDuringExchangeAndAtConsent"),
        ("io.syn443.android.LocalTrialPreflightTest", "workerRejectsRevokedConfirmation"),
        ("io.syn443.android.LocalTrialPreflightTest", "workerForbidsMainAndBinderBeforeDispatch"),
        ("io.syn443.android.AdaptiveProbeStoreTest", "trialWaitsOnlyForDurableInitializationWithoutSpendingAnAttempt"),
    ],
}
if mode in TRIAL_PREFLIGHT_REQUIRED:
    assert set(TRIAL_PREFLIGHT_REQUIRED[mode]) <= set(identities), "Missing trial preflight outcomes"

TRIAL_TRANSPORT_REQUIRED = {
    "identity": [
        ("io.syn443.identity.LocalTrialConfirmationTest", "confirmationUsesFreshProofsAndOnlyTheOriginalWitness"),
        ("io.syn443.identity.LocalTrialConfirmationTest", "confirmationRequiresTheExactSuccessfulDeliveryCallback"),
        ("io.syn443.identity.LocalTrialConfirmationTest", "confirmationRetiresOnCancellationOrAuthorityChange"),
        ("io.syn443.identity.LocalTrialConfirmationTest", "confirmationRejectsChangedReviewOrResignedPermit"),
        ("io.syn443.identity.LocalTrialConfirmationTest", "confirmationCarriesTheFinalClockAcrossChallenges"),
        ("io.syn443.identity.LocalTrialConfirmationTest", "confirmationFencesBothWritesAndConcurrentUse"),
        ("io.syn443.identity.LocalTrialReviewTest", "reviewRequiresIntersectingClocksAtOneElapsedInstant"),
        ("io.syn443.identity.LocalTrialReviewTest", "reviewAndDeliveryFenceLiveOwnershipAtTheHttpWrite"),
        ("io.syn443.identity.LocalTrialReviewTest", "reviewedDeliveryRevalidatesTheExactBindingAfterTheCallback"),
        ("io.syn443.identity.LocalTrialScopeTest", "transportGuardOwnsExactlyOneChildUntilReturn"),
        ("io.syn443.identity.LocalTrialScopeTest", "cancellationImmediatelyRetiresAChildAndItsParentOperation"),
        ("io.syn443.identity.LocalTrialScopeTest", "retiredChildCannotAuthorizeTransferEvenWhileItsParentIsAlive"),
        ("io.syn443.identity.LocalTrialIntentTest", "intentBuildsExactReviewAndVerifiesIndependentPolicyPermit"),
        ("io.syn443.identity.LocalTrialIntentTest", "intentRejectsForeignPreviewAndRecipient"),
        ("io.syn443.identity.LocalTrialIntentTest", "intentRequiresLiveAdministratorAndSingleAdmission"),
        ("io.syn443.identity.LocalTrialIntentTest", "intentRejectsReplacedEnrollmentAndBootstrap"),
        ("io.syn443.identity.LocalTrialIntentTest", "intentRequiresCommittedSignedBaselineAndStableActivation"),
        ("io.syn443.identity.LocalTrialIntentTest", "intentBindsEveryReviewCommitmentAndReceipt"),
        ("io.syn443.identity.LocalTrialIntentTest", "intentFencesClockAndRestorationBoundaries"),
        ("io.syn443.identity.LocalTrialAdmissionTest", "admissionBindsCanonicalWitnessAndOneFreshAdminProof"),
        ("io.syn443.identity.LocalTrialAdmissionTest", "admissionRequiresSignedFreshMobileMfa"),
        ("io.syn443.identity.LocalTrialAdmissionTest", "admissionFencesOwnerAndForegroundAtEveryWriteAndAfterReply"),
        ("io.syn443.identity.LocalTrialAdmissionTest", "admissionRejectsForeignWitnessAndDivergentOrExpiredClocks"),
        ("io.syn443.identity.LocalTrialAdmissionTest", "admissionRejectsMutatedReceiptsAndUnsafeFraming"),
        ("io.syn443.identity.LocalTrialAdmissionTest", "admissionNeverRetriesAfterLostOrRejectedResponse"),
        ("io.syn443.identity.LocalTrialReviewTest", "reviewedTrialUsesDifferentProofsBoundToTheSameWitness"),
        ("io.syn443.identity.LocalTrialReviewTest", "reviewRequiresExactCompactMetadataOnly"),
        ("io.syn443.identity.LocalTrialReviewTest", "reviewRejectsAmbiguousTransportBeforeDelivery"),
        ("io.syn443.identity.LocalTrialReviewTest", "reviewRechecksBothLiveOwnersBeforeSendingAnyBytes"),
        ("io.syn443.identity.LocalTrialReviewTest", "reviewCombinesAdministratorAndDeviceDeadlinesConservatively"),
        ("io.syn443.identity.LocalTrialReviewTest", "deliveryBindsReviewAndConsumesItEvenWhenRejected"),
        ("io.syn443.identity.LocalTrialReviewTest", "inspectionCannotOutliveThePreviewBaselineOrForeground"),
        ("io.syn443.identity.LocalTrialReviewTest", "inspectionAndDeliveryDiscardRepliesAfterDetachment"),
        ("io.syn443.identity.LocalTrialReviewTest", "sameSecondCreationAndSigningWaitForRealElapsedProgress"),
        ("io.syn443.identity.LocalTrialReviewTest", "timeBarrierRejectsUnboundedOrFrozenAndInterruptedClocks"),
        ("io.syn443.identity.LocalTrialReviewTest", "waitingForSignedTimeRechecksForegroundAndDoesNotHonorFutureOrInvalidPermits"),
        ("io.syn443.identity.LocalTrialTransportTest", "localTrialProofsBindBothPostsAndNonceRetries"),
        ("io.syn443.identity.LocalTrialTransportTest", "localTrialWitnessRejectsForeignDeviceServiceAndKeyBeforeSend"),
        ("io.syn443.identity.LocalTrialTransportTest", "localTrialReceiptRequiresClosedFreshNoStoreReply"),
        ("io.syn443.identity.LocalTrialTransportTest", "localTrialSessionGenerationAcceptsZeroAndSafeMaximumOnly"),
        ("io.syn443.identity.LocalTrialTransportTest", "localTrialDeliveryNeedsOriginalSessionAndLiveReceipt"),
        ("io.syn443.identity.LocalTrialTransportTest", "localTrialDispatchRechecksOwnershipOnBothLegs"),
        ("io.syn443.identity.LocalTrialTransportTest", "localTrialNonceCannotReplayModifiedBodyOrChallengeTwice"),
        ("io.syn443.identity.LocalTrialTransportTest", "localTrialDeliveryRejectsWireAndCandidateSubstitution"),
        ("io.syn443.identity.LocalTrialTransportTest", "localTrialDeliveryRequiresIndependentReviewAndRecoveryReserve"),
        ("io.syn443.identity.LocalTrialTransportTest", "localTrialCancellationDuringVerificationOrReviewCannotPublishResult"),
        ("io.syn443.identity.LocalTrialTransportTest", "localTrialReviewFailureStillErasesBuffers"),
        ("io.syn443.identity.LocalTrialWitnessTest", "matchesCanonicalControlPlaneWitnessAndKeepsBodyPrivate"),
        ("io.syn443.identity.LocalTrialWitnessTest", "bindsExactAdminReviewAndEnrollmentGrant"),
        ("io.syn443.identity.LocalTrialWitnessTest", "checksDeviceBootstrapAndSafeIntegerBounds"),
        ("io.syn443.identity.LocalTrialWitnessTest", "rejectsMalformedCommitmentsAndAmbiguousOrigins"),
        ("io.syn443.identity.LocalTrialDeliveryTest", "readsBoundedHttpFramingAndClearsBuffers"),
        ("io.syn443.identity.LocalTrialDeliveryTest", "acceptsExactLimitsAndRejectsOversizeFields"),
        ("io.syn443.identity.LocalTrialDeliveryTest", "rejectsAmbiguousHeadersBeforeUse"),
        ("io.syn443.identity.LocalTrialDeliveryTest", "rejectsNoncanonicalBodyAndCandidate"),
        ("io.syn443.identity.LocalTrialDeliveryTest", "sanitizesCallbackFailuresAndPreservesInterruption"),
    ],
    "emulator": [
        ("io.syn443.android.AdminEditorCoordinatorTest", "trialPreviewOnlyCapturesExactLiveReviewWithoutMutation"),
        ("io.syn443.android.AdminEditorCoordinatorTest", "trialPreviewCannotOutliveForegroundSessionOrDeadline"),
        ("io.syn443.android.AdminEditorCoordinatorTest", "trialPreviewRejectsInitialReplayAndChangedStoredRevision"),
        ("io.syn443.android.AdminTrialAccessTest", "trialScopeGrantsOneAdmissionAcrossWorkersAndClosesOnReturn"),
        ("io.syn443.android.AdminTrialAccessTest", "trialScopeRejectsExpiredOrDetachedResultsAndClearsBytes"),
        ("io.syn443.android.AdminTrialAccessTest", "trialScopeCancellationAndFailureCannotLeakIntoNextOperation"),
        ("io.syn443.android.LocalTrialLoginTest", "localTrialUsesOnlyCurrentWorkerAndOwnedRequest"),
        ("io.syn443.android.LocalTrialLoginTest", "localTrialLosesOwnerOnDetachCancellationOrRenewal"),
        ("io.syn443.android.LocalTrialLoginTest", "localTrialRequiresExactCommittedReportAndLiveTime"),
        ("io.syn443.android.LocalTrialRuntimeTest", "staticRuntimeChecksLiveOwnersWithoutReadingStorageAtWrite"),
        ("io.syn443.android.LocalTrialRuntimeTest", "onlyCompleteRealHttpsOnTheSamePathCanEstablishHealth"),
        ("io.syn443.android.LocalTrialRuntimeTest", "retiredDispatchOrReplacedAppliedOwnerCannotReviveAFrame"),
        ("io.syn443.android.LocalTrialRuntimeTest", "assignmentRepublishOrPendingActivationRetiresTheExactPermit"),
        ("io.syn443.android.LocalTrialRuntimeTest", "stopBootAndExclusiveLeaseLimitsAreRechecked"),
        ("io.syn443.android.LocalTrialRuntimeTest", "confirmationRechecksRecoveryAndOwnerAfterBlockingReads"),
        ("io.syn443.android.AdminEditorCoordinatorTest", "trialPreviewAllowsOneAttemptAcrossScreensUntilANewReview"),
        ("io.syn443.android.LocalTrialLaunchSignalTest", "launchSignalOwnsOnlyItsDuplicate"),
        ("io.syn443.android.LocalTrialLaunchSignalTest", "launchSignalRejectsInvalidOrWrongEndWithoutTakingOwnership"),
        ("io.syn443.android.LocalTrialLaunchSignalTest", "launchSignalRevokesOnEofOrDataWithoutConsumingIt"),
        ("io.syn443.android.LocalTrialLaunchSignalTest", "launchSignalEnforcesAbsoluteDeadlineAndRejectsClockRollback"),
        ("io.syn443.android.LocalTrialLaunchSignalTest", "launchSignalRetiresConcurrentReadersWithoutReopening"),
        ("io.syn443.android.LocalTrialControllerCallTest", "controllerPointRunsOnlyOnMainAndReturnsToWorker"),
        ("io.syn443.android.LocalTrialControllerCallTest", "controllerPointRefusesMainBinderAndWrongLooper"),
        ("io.syn443.android.LocalTrialControllerCallTest", "controllerPointRejectsLostOwnersAndExceptions"),
        ("io.syn443.android.LocalTrialControllerCallTest", "controllerPointExpiresBeforeDispatchAndDropsLateCallbacks"),
        ("io.syn443.android.LocalTrialControllerCallTest", "controllerPointPreservesInterruptAndRejectsLateDispatch"),
        ("io.syn443.android.LocalTrialJournalOwnerTest", "onlyControllerCanOpenTheApplicationJournal"),
        ("io.syn443.android.LocalTrialJournalOwnerTest", "isolatedOpenRequiresLocalWorkerAndCredentialStorage"),
        ("io.syn443.android.LocalTrialJournalOwnerTest", "coldOpenUsesApplicationRootAndResumesOnlyAnUnspentClaim"),
        ("io.syn443.android.LocalTrialJournalOwnerTest", "coldOpenPreservesBusyOrUnconfirmedStorage"),
        ("io.syn443.android.LocalTrialRestartTest", "restartSkipsFreshForEmptyClosedAndSpentRecords"),
        ("io.syn443.android.LocalTrialRestartTest", "restartRequiresFencedExitAfterTrialExpiryAndNewerEpoch"),
        ("io.syn443.android.LocalTrialRestartTest", "restartBlocksLostBaselineOwnerStopAndRegressingBounds"),
        ("io.syn443.android.LocalTrialRestartTest", "restartReturnsNoAuthorityOnReadOrWorkerFailure"),
        ("io.syn443.android.LocalTrialRestartTest", "restartAllowsOnlyOneOfTwoPendingRestorations"),
        ("io.syn443.android.LocalTrialRestartTest", "restartDropsPendingWhenAnotherReaderConsumesDuringInspection"),
        ("io.syn443.android.LocalTrialRestartTest", "startupWaitsForPublicationAndChecksTheSavedBindingAgain"),
        ("io.syn443.android.LocalTrialRestartTest", "startupReadinessNeverReplacesTheIndependentAssignmentRead"),
        ("io.syn443.android.LocalTrialRestartTest", "startupPublicationAtDeadlineOrAfterStopCannotGrantRestore"),
        ("io.syn443.android.LocalTrialRestartTest", "startupDoesNotSampleAnAlreadySpentClaimAfterWaiting"),
        ("io.syn443.android.LocalTrialRestartTest", "newWifiWaitsForValidationBeforeSpendingTheRestore"),
        ("io.syn443.android.LocalTrialRestartTest", "restrictedUnderlayMustRemainStableAndCannotExtendTheDeadline"),
        ("io.syn443.android.LocalTrialCandidateTest", "candidateClaimsOnlyCurrentConsentBytesAndFreshProof"),
        ("io.syn443.android.LocalTrialCandidateTest", "candidateRevocationClosesOnlyItsOwnClaim"),
        ("io.syn443.android.LocalTrialCandidateTest", "candidateDispatchesOneVerifiedCopyAndErasesIt"),
        ("io.syn443.android.LocalTrialCandidateTest", "candidateCannotPrepareAcrossOwnerChangeOrCancellation"),
        ("io.syn443.android.LocalTrialCandidateTest", "candidateStartRejectsReplaysLateEventsAndClosedOwners"),
        ("io.syn443.android.LocalTrialExitTest", "originalExitNeedsAllProofsAndExactReceiptBeforeOneCandidate"),
        ("io.syn443.android.LocalTrialExitTest", "originalExitHonorsTrialAndRestoreCutoffsAndLostBaseline"),
        ("io.syn443.android.LocalTrialExitTest", "interruptedExitRequiresNullReceiptAndOnlyRestores"),
        ("io.syn443.android.LocalTrialExitTest", "dispatchedExitUsesExactCandidateBeforeReadyOrAfterManagementLoss"),
        ("io.syn443.android.LocalTrialExitTest", "undispatchedCandidateRestoresOnlyOnceAfterConfirmedExit"),
        ("io.syn443.android.LocalTrialExitTest", "stoppedSessionRejectsLateOriginalAndCandidateExits"),
        ("io.syn443.android.LocalTrialWorkerTest", "lifecycleWorkRunsSeriallyAndDeliversOnMain"),
        ("io.syn443.android.LocalTrialWorkerTest", "lifecycleWorkerRefusesWrongThreadLooperAndOverflow"),
        ("io.syn443.android.LocalTrialWorkerTest", "lifecycleWorkerRecoversFromWorkAndCallbackExceptions"),
        ("io.syn443.android.LocalTrialWorkerTest", "closeFencesQueuedWorkWithoutInterruptingTheJournal"),
        ("io.syn443.android.LocalTrialWorkerTest", "closeDiscardsAPostedResultEvenAfterCallbackRemoval"),
        ("io.syn443.android.LocalTrialWorkerTest", "rejectedOrMisdeliveredHandlerDiscardsOnlyOnce"),
        ("io.syn443.android.LocalTrialRestoreEvidenceTest", "restoredCheckJobCommitsExactlyOneTerminalSessionResult"),
        ("io.syn443.android.LocalTrialRestoreEvidenceTest", "restorePinsMandatoryTargetsByIdentityOrderAndType"),
        ("io.syn443.android.LocalTrialRestoreEvidenceTest", "restoreRequiresEveryFinalResponseAndKeepsNegativeVerdicts"),
        ("io.syn443.android.LocalTrialRestoreEvidenceTest", "restoreRequiresFreshStartFinishAndExclusiveDeadline"),
        ("io.syn443.android.LocalTrialRestoreEvidenceTest", "restoreConsumesFirstBatchEvenIfSyntheticDetachedOrMissing"),
        ("io.syn443.android.LocalTrialResumeTest", "blockedRestoreNeedsPersistedManualResumeAndConfirmedExit"),
        ("io.syn443.android.LocalTrialResumeTest", "blockedCandidateClosesAfterExpiryRebootOrBaselineLoss"),
        ("io.syn443.android.LocalTrialResumeTest", "absentAndStaleSnapshotsCannotCloseReplacementClaims"),
        ("io.syn443.android.LocalTrialResumeTest", "blockedResumeRechecksOwnershipBeforeAndAfterCommit"),
        ("io.syn443.android.LocalTrialResumeTest", "blockedResumeRejectsWrongThreadInterruptAndDamagedStorage"),
        ("io.syn443.android.LocalTrialServiceViewTest", "retiredOwnerKeepsOnlyTheIndependentBaseline"),
        ("io.syn443.android.LocalTrialServiceViewTest", "ownerLossCannotBypassBaselineOrIntentChecks"),
        ("io.syn443.android.LocalTrialServiceViewTest", "retiredOwnerCannotConfirmAnOldRestoreBatch"),
        ("io.syn443.android.AdminTrialPendingTest", "pendingTrialTransfersOnlyOnceAndReleasesItsReader"),
        ("io.syn443.android.AdminTrialPendingTest", "pendingTrialRequiresExactReviewAndBinderIdentity"),
        ("io.syn443.android.AdminTrialPendingTest", "pendingTrialRejectsExpiredDelayedOrReversedClocks"),
        ("io.syn443.android.AdminTrialPendingTest", "pendingTrialLosesAuthorityWithForegroundOrOwner"),
        ("io.syn443.android.AdminTrialPendingTest", "pendingTrialReplacesDiscardsAndRejectsDuplicateOffers"),
        ("io.syn443.android.AdminTrialPendingTest", "pendingTrialExpiryOnlyRetiresTheObservedOffer"),
        ("io.syn443.android.AdminTrialPendingTest", "pendingTrialCancellationWinsDuringPutAndTake"),
        ("io.syn443.android.AdminTrialReplyTest", "trialReplyPreservesCanonicalCheckOnlyResults"),
        ("io.syn443.android.AdminTrialReplyTest", "trialReplyUsesBigEndianAbsoluteCutoffsWithoutExtension"),
        ("io.syn443.android.AdminTrialReplyTest", "trialReplyRejectsEveryUnknownTagAndWrongLength"),
        ("io.syn443.android.AdminTrialReplyTest", "trialReplyEnforcesBothIntervalsAndSafeElapsedBounds"),
        ("io.syn443.android.AdminTrialScreenPipeTest", "confirmationRequiresAnOpenScreenAndPriorPipe"),
        ("io.syn443.android.AdminTrialScreenPipeTest", "screenKeepsTwoIndependentReadersLiveUntilClose"),
        ("io.syn443.android.AdminTrialScreenPipeTest", "failedConfirmationDispatchCannotReopenEitherPipe"),
        ("io.syn443.android.AdminTrialScreenPipeTest", "concurrentConfirmationsYieldExactlyOneReader"),
        ("io.syn443.android.AdminTrialScreenPipeTest", "closingDuringConfirmationNeverLeavesALiveReader"),
        ("io.syn443.android.AdminTrialRouteTest", "trialRouteExplicitConfirmationKeepsSameOwnerUntilStop"),
        ("io.syn443.android.AdminTrialRouteTest", "trialRouteRejectedConfirmationImmediatelyReleasesOwner"),
        ("io.syn443.android.AdminTrialRouteTest", "trialRouteRevokesUnconfirmedOfferAcrossFocusLossAndPause"),
        ("io.syn443.android.AdminTrialRouteTest", "trialRouteFocusLossDuringCheckRetiresADeferredOffer"),
        ("io.syn443.android.LocalTrialProgressTest", "trialStatusCodesAreClosedAndDoNotConferSuccess"),
        ("io.syn443.android.LocalTrialProgressTest", "routeProofAndRestorationHaveDifferentMilestones"),
        ("io.syn443.android.LocalTrialProgressTest", "failedCandidateCanReturnWithoutClaimingRouteProof"),
        ("io.syn443.android.LocalTrialProgressTest", "interruptedBaselineNeverAcceptsLateProofOrSuccess"),
        ("io.syn443.android.LocalTrialProgressTest", "trialReadbackIsPrivateToOneBinderAndGeneration"),
        ("io.syn443.android.LocalTrialProgressTest", "staleTimeoutCannotClearASecondTrialVisit"),
        ("io.syn443.android.LocalTrialProgressTest", "readbackEndsAtExpiryOrReversedClockWithoutExtendingTrial"),
        ("io.syn443.android.LocalTrialProgressTest", "finalRestoreCheckSamplesTimeAfterOwnerPersistence"),
        ("io.syn443.android.LocalTrialProbeAdmissionTest", "threeTrialChecksWaitForSharedSpacingWithoutReplay"),
        ("io.syn443.android.LocalTrialProbeAdmissionTest", "rejectedReservationIsNeverRepeated"),
        ("io.syn443.android.LocalTrialProbeAdmissionTest", "focusOrOwnerLossStopsBeforeReservation"),
        ("io.syn443.android.LocalTrialProbeAdmissionTest", "expiredOrReversedClockCannotReserve"),
        ("io.syn443.android.LocalTrialProbeAdmissionTest", "staleAssignmentAfterWaitCannotSpendQuota"),
        ("io.syn443.android.LocalTrialProbeAdmissionTest", "unavailableBudgetAndInterruptedWaitStayBounded"),
        ("io.syn443.android.AdminTrialRouteTest", "trialProgressRestoresAcrossFirstDeadlineWithoutPublishing"),
        ("io.syn443.android.AdminTrialRouteTest", "trialProgressShowsUnverifiedAndStopsPolling"),
        ("io.syn443.android.AdminTrialRouteTest", "trialProgressRejectsLateReplyAfterFocusLoss"),
        ("io.syn443.android.AdminTrialRouteTest", "trialProgressExpiresAtOriginalReviewAndRejectsLateSuccess"),
        ("io.syn443.android.AdminTrialRouteTest", "trialProgressExpiresAtEarlierRestoreCutoff"),
        ("io.syn443.android.AdminTrialRouteTest", "trialProgressRejectsChangedGeneration"),
        ("io.syn443.android.AdminTrialRouteTest", "trialProgressDoesNotExtendALateConfirmation"),
        ("io.syn443.android.AdminTrialRouteTest", "trialRouteRevokesOfferWhenPublicationDialogLosesFocus"),
        ("io.syn443.android.LocalTrialServiceViewTest", "signedWitnessBuildsFreshEvidenceBeforeAndAfterRetirement"),
        ("io.syn443.android.LocalTrialServiceViewTest", "ordinaryRecoveryNeedsNoSessionOrRunningOwner"),
        ("io.syn443.android.LocalTrialServiceViewTest", "trialLossOrExceptionKeepsOnlyOrdinaryAuthority"),
        ("io.syn443.android.LocalTrialServiceViewTest", "descriptorReplacedDuringBaselineReadCannotAuthorizeAPreviousTrial"),
        ("io.syn443.android.LocalTrialServiceViewTest", "mismatchedWitnessCannotBorrowTheBaseline"),
        ("io.syn443.android.LocalTrialServiceViewTest", "networkSwitchKeepsOnlyAStableOrdinaryOwner"),
        ("io.syn443.android.LocalTrialServiceViewTest", "equivalentOwnerOrChangedRunningHashRejectsTheRead"),
        ("io.syn443.android.LocalTrialServiceViewTest", "stopReconnectAndRevocationFenceBothReads"),
        ("io.syn443.android.LocalTrialServiceViewTest", "missingLoginOrReadFailureReturnsNoAuthority"),
        ("io.syn443.android.LocalTrialServiceViewTest", "wrongClockOrInsufficientLeaseRejectsTheFrame"),
        ("io.syn443.android.LocalTrialDeviceStampTest", "deviceStampRequiresTheEntireOriginalSession"),
        ("io.syn443.android.LocalTrialDeviceStampTest", "deviceStampBindsAnchorDescriptorFloorAndAuthority"),
        ("io.syn443.android.LocalTrialDeviceStampTest", "deviceStampRetainsOnlyExpectedDigests"),
        ("io.syn443.android.LocalTrialDeviceStampTest", "serviceGrantUsesOriginalDeadlineAndClosesForeground"),
        ("io.syn443.android.LocalTrialBaselineReaderTest", "committedStaticBaselineSurvivesTrialDeadlineWithoutOwner"),
        ("io.syn443.android.LocalTrialBaselineReaderTest", "originalIntentRejectsChangedLoginBootActivationAndConnect"),
        ("io.syn443.android.LocalTrialBaselineReaderTest", "exactBaselineAndRequiredChecksCannotBeSubstituted"),
        ("io.syn443.android.LocalTrialBaselineReaderTest", "durableRecordMustMatchThePublishedAssignmentAndReport"),
        ("io.syn443.android.LocalTrialBaselineReaderTest", "revocationAndIdenticalRepublicationDuringDurableReadInvalidateTheSnapshot"),
        ("io.syn443.android.LocalTrialBaselineReaderTest", "adaptiveOrUncommittedPublicationCannotRestore"),
        ("io.syn443.android.LocalTrialBaselineReaderTest", "baselineLeaseMustOutlastTheFullRestoreBudget"),
        ("io.syn443.android.LocalTrialBaselineTimeTest", "baselineTimeProjectsWideSavedBoundsWithConservativeDrift"),
        ("io.syn443.android.LocalTrialBaselineTimeTest", "baselineTimeAllowsInterruptedRestoreOnlyBeforeBothCutoffs"),
        ("io.syn443.android.LocalTrialBaselineTimeTest", "baselineTimeRequiresOneCommonInstantAndKeepsTheLatestUpper"),
        ("io.syn443.android.LocalTrialBaselineTimeTest", "baselineTimeRejectsBootChangesFutureAndStaleAnchors"),
        ("io.syn443.android.LocalTrialBaselineTimeTest", "baselineTimeRejectsInconsistentDeadlinesAndOverflow"),
        ("io.syn443.android.LocalTrialBaselineTimeTest", "baselineTimeEnforcesFinalWidthAndObservationDeadline"),
        ("io.syn443.android.LocalTrialClockTest", "verifiedOwnerMayAdvanceTheClockBeforeTheComparison"),
        ("io.syn443.android.LocalTrialClockTest", "delayedOwnerNeverMovesComparisonToAFutureAnchor"),
        ("io.syn443.android.LocalTrialClockTest", "projectedReviewRetainsTheLargestUpperBoundIncludingDrift"),
        ("io.syn443.android.LocalTrialClockTest", "everyAnchorMustShareOneInstantBeforeDispatch"),
        ("io.syn443.android.LocalTrialClockTest", "reviewClockRefusesAnotherBootFutureAnchorsAndElapsedRollback"),
        ("io.syn443.android.LocalTrialDeviceIntentTest", "originalVpnIntentSurvivesProcessAndRecoveryBookkeeping"),
        ("io.syn443.android.LocalTrialDeviceIntentTest", "reconnectRebootReassignmentAndIdentityChangeCannotReuseIntent"),
        ("io.syn443.android.LocalTrialDeviceIntentTest", "markerAndCheckpointAreRecheckedAcrossStopOrReconnection"),
        ("io.syn443.android.LocalTrialDeviceIntentTest", "malformedStateMissingMarkerAndRetiredLoginAreRejected"),
        ("io.syn443.android.LocalTrialHandoffTest", "handoffWaitsForReleaseAndRetiresEveryCallback"),
        ("io.syn443.android.LocalTrialHandoffTest", "handoffRejectsRefusedEmptyDuplicateAndFailedWork"),
        ("io.syn443.android.LocalTrialHandoffTest", "handoffBoundsStartAndWholeAttemptWithoutRenewal"),
        ("io.syn443.android.LocalTrialHandoffTest", "handoffLossOfForegroundOrInterruptFencesLateResults"),
        ("io.syn443.android.LocalTrialHandoffTest", "handoffFrozenClockDropsUnstartedWork"),
        ("io.syn443.android.AdminEditorCoordinatorTest", "trialPreviewOffersOnlyOneSupportedRecipientAndRoundTripsTheWire"),
        ("io.syn443.android.AdminEditorCoordinatorTest", "trialPreviewOptionalReadFailureLeavesReviewIntactAndNeverAuthorizesACheck"),
        ("io.syn443.android.AdminTrialRouteTest", "trialRouteDispatchesOneBoundReviewAndWaitsForVerifiedResult"),
        ("io.syn443.android.AdminTrialRouteTest", "trialPauseRetiresOwnerAndRejectsLateReplyAfterNewPreview"),
        ("io.syn443.android.AdminTrialRouteTest", "trialRouteDiscardsResultsAfterGenerationChangeOrDisposal"),
        ("io.syn443.android.AdminTrialRouteTest", "trialRouteExpiresAndPreservesUnsentEditsAcrossPause"),
        ("io.syn443.android.AdminTrialUiTest", "trialCheckRequiresOneLiveRecipientAndOneExplicitTap"),
        ("io.syn443.android.AdminTrialUiTest", "trialProgressAndResultStaySeparateFromPublication"),
        ("io.syn443.android.AdminTrialUiTest", "trialReviewRefusesStaleBusyEditedAndExpiredActions"),
        ("io.syn443.android.AdminTrialIpcTest", "trialIpcCarriesOnlyCurrentReviewAndTransfersAnIndependentReader"),
        ("io.syn443.android.AdminTrialIpcTest", "trialIpcRejectsIneligibleAndMalformedRequestsBeforeStart"),
        ("io.syn443.android.AdminTrialIpcTest", "trialIpcRequiresLiveReadEndAndClosesRejectedTransfers"),
        ("io.syn443.android.AdminTrialIpcTest", "trialIpcOnlyCanonicalResultPassesAndAllBytesAreCleared"),
        ("io.syn443.android.AdminTrialConsentTest", "trialOfferNeedsVerifiedCurrentReviewAndBothTimeBounds"),
        ("io.syn443.android.AdminTrialConsentTest", "trialConsentKeyboardConfirmsOnceAtLargeTextWithoutPublishing"),
        ("io.syn443.android.AdminTrialConsentTest", "trialConsentExcludesPublicationAndRejectsLateOrRepeatedTaps"),
        ("io.syn443.android.AdminTrialConsentTest", "trialConsentRetiresOnPauseFocusBusyAndReviewChanges"),
        ("io.syn443.android.AdminTrialReviewSealTest", "trialSealNeedsTheWinningClaimAndAnotherLiveCapture"),
        ("io.syn443.android.AdminTrialReviewSealTest", "trialSealRejectsChangedReviewMarkersAndDeadline"),
        ("io.syn443.android.AdminTrialReviewSealTest", "trialSealCannotReviveLostForegroundSessionOrTime"),
        ("io.syn443.android.AdminTrialReviewSealTest", "trialSealSerializesIssuanceAndHonorsConcurrentRevocation"),
        ("io.syn443.android.LocalTrialRuntimePinTest", "runtimePinMatchesAppliedEpochWithoutStorageReads"),
        ("io.syn443.android.LocalTrialRuntimePinTest", "runtimePinRejectsReplacedOwnerEpochOrLeasePermanently"),
        ("io.syn443.android.LocalTrialRuntimePinTest", "runtimePinChecksBothSidesOfEveryLiveSnapshot"),
        ("io.syn443.android.LocalTrialRuntimePinTest", "runtimePinRetiresOnRollbackExpiryAndConcurrentClose"),
        ("io.syn443.android.LocalTrialHandoffSlotTest", "handoffSlotTransfersOnlyTheFirstInstance"),
        ("io.syn443.android.LocalTrialHandoffSlotTest", "handoffSlotRetiresLateDeliveriesAfterEmptyTakeOrClose"),
        ("io.syn443.android.LocalTrialHandoffSlotTest", "handoffSlotChoosesOneConsumerAgainstConcurrentClose"),
        ("io.syn443.android.LocalTrialHandoffSlotTest", "handoffSlotCancellationClosesTheDelayedWorkerDelivery"),
        ("io.syn443.android.LocalTrialHandoffSlotTest", "handoffSlotCleansOutsideTheLockAndRedactsFailures"),
        ("io.syn443.android.LocalTrialBytesTest", "trialBytesAcceptOnlyBoundedCopiesAndCanonicalDigests"),
        ("io.syn443.android.LocalTrialBytesTest", "trialBytesBorrowOnceFromAnIndependentRedactedCopy"),
        ("io.syn443.android.LocalTrialBytesTest", "trialBytesCloseBeforeUseAndReentrantCloseAreTerminal"),
        ("io.syn443.android.LocalTrialBytesTest", "trialBytesPropagateCallbackFailureAndEraseItsBuffer"),
        ("io.syn443.android.LocalTrialBytesTest", "trialBytesConcurrentCloseSuppressesResultWithoutTouchingActiveCopy"),
        ("io.syn443.android.LocalTrialHandoffWindowTest", "handoffUsesBothOriginalDeadlinesAfterLoginWorkerReturns"),
        ("io.syn443.android.LocalTrialHandoffWindowTest", "handoffChargesEveryIncreaseInTheConservativeClockBound"),
        ("io.syn443.android.LocalTrialHandoffWindowTest", "handoffRejectsExpiryRegressionRebootAndDifferentReserve"),
        ("io.syn443.android.LocalTrialHandoffWindowTest", "handoffDropsVerifiedBytesOnLateRetirementWithoutClaimingJournal"),
        ("io.syn443.android.BootstrapTrustStoreTest", "localTrialBootstrapMatchesWitnessAndBothTimeBounds"),
        ("io.syn443.android.BootstrapTrustStoreTest", "localTrialBootstrapRejectsMissingAndInterruptedStorageWithoutRepair"),
        ("io.syn443.android.BootstrapTrustStoreTest", "localTrialBootstrapFencesReplacedFloorDescriptorAndRoot"),
        ("io.syn443.android.BootstrapTrustStoreTest", "localTrialBootstrapRequiresExactDeviceAndSharedServiceOrigin"),
    ],
}
if mode in TRIAL_TRANSPORT_REQUIRED:
    trial_transport = TRIAL_TRANSPORT_REQUIRED[mode]
    assert len(trial_transport) == len(set(trial_transport)) == {"identity": 56, "emulator": 198}[mode], \
        "Invalid trial transport inventory"
    assert set(trial_transport) <= set(identities), "Missing trial transport outcomes"

NATIVE_HANDOVER_REQUIRED = {
    "emulator": [
        ("io.syn443.android.NetworkApplyBarrierTest", "onlyCurrentNativeOwnerReleasesChecksOnce"),
        ("io.syn443.android.NetworkApplyBarrierTest", "supersededOrStoppedPathCannotClaimOutstandingReceipt"),
        ("io.syn443.android.NetworkApplyBarrierTest", "missingReceiptTimesOutWithoutOpeningProbeAdmission"),
        ("io.syn443.android.NetworkApplyBarrierTest", "capabilityChangeKeepsOneResetAndTheOriginalDeadline"),
        ("io.syn443.android.VpnLifecycleTest", "nativeNetworkAcknowledgementRestoresTrafficWithoutDiagnosticConsent"),
        ("io.syn443.android.VpnLifecycleTest", "secondUidAccountsConcurrentTcpUdpAcrossBothSwitches"),
        ("io.syn443.android.VpnLifecycleTest", "packagedXhttpCarriesSecondUidIpv6ThroughTun"),
        ("io.syn443.android.VpnLifecycleTest", "packagedSshCarriesXhttpDnsFromSecondUidAndRejectsWrongPin"),
        ("io.syn443.android.VpnLifecycleTest", "runningOwnerReceivesRecoveredInterfaceWithoutAnotherCallback"),
        ("io.syn443.android.VpnLifecycleTest", "stopDiscardsPendingInterfaceUpdateBeforeNewNativeOwner"),
        ("io.syn443.android.TechnicalTelemetryDiskTest", "requiredProbeMeasurementStaysOnItsCommittedTransition"),
        ("io.syn443.android.TechnicalTelemetryDiskTest", "malformedProbeMeasurementsDoNotChangeOrdinaryEvents"),
        ("io.syn443.android.AdminActivationInventoryTest", "currentReportsDistinguishDegradationAndRollbackFromHistoricalEvidence"),
        ("io.syn443.android.AdminActivationInventoryTest", "registrationReceiptBindsOneExactDeviceAndSeparatesBrokerFromVpnState"),
        ("io.syn443.android.AdminActivationInventoryTest", "diagnosticWireRejectsMixedWindowsAndRetiresCountersIndependently"),
        ("io.syn443.android.AdminActivationInventoryTest", "malformedReceiptsCannotClaimSuccessfulActivation"),
        ("io.syn443.android.AdminActivationInventoryTest", "issueFilterKeepsPagingAndDropsHiddenSelectionAndOldSession"),
        ("io.syn443.android.EnrollmentPreviewTest", "expiredOrReplacedTicketsBlockBothStartActions"),
        ("io.syn443.android.EnrollmentPreviewTest", "oneConfirmationOwnsTheTicketAndStopsAfterRetirement"),
        ("io.syn443.android.EnrollmentPreviewTest", "rotationRetainsInMemoryReviewAndNewIntentRetiresTheOldOne"),
    ],
}
if mode in NATIVE_HANDOVER_REQUIRED:
    assert set(NATIVE_HANDOVER_REQUIRED[mode]) <= set(identities), "Missing handover or managed client evidence"

WIFI_WINNER_REQUIRED = {
    "recovery": [
        ("io.syn443.recovery.PhysicalNetworkSelectionTest", "wifiCapabilityChangeDefersTheDecisionButNeverCarriesTheVerdict"),
        ("io.syn443.recovery.PhysicalNetworkSelectionTest", "failedWifiProofReconsidersOnlyAnAlreadyValidatedWinner"),
        ("io.syn443.recovery.PhysicalNetworkSelectionTest", "validatedWifiFollowsSystemWinnerBeforeOldWifiIsLost"),
        ("io.syn443.recovery.PhysicalNetworkSelectionTest", "wifiHintNeedsObservedValidationAndCannotAuthorizeAPortal"),
        ("io.syn443.recovery.PhysicalNetworkSelectionTest", "bestCellularHintDoesNotChangeWifiPreferenceOrCellularStickiness"),
    ],
}
if mode in WIFI_WINNER_REQUIRED:
    assert set(WIFI_WINNER_REQUIRED[mode]) <= set(identities), "Missing concurrent Wi-Fi selection outcomes"

HANDOVER_CONFIRMATION_REQUIRED = {
    "emulator": [
        ("io.syn443.android.HealthChecksTest", "androidDnsHandoverRefreshReplacesStaleAnswerWithoutDisablingCacheWrites"),
        ("io.syn443.android.ProbeDnsHistoryTest", "handoverDnsRefreshesOncePerTransportChangeDespiteStableHandle"),
        ("io.syn443.android.ProbeDnsHistoryTest", "handoverDnsDecisionDoesNotConsumeConcurrentRefresh"),
        ("io.syn443.android.ProbeDnsHistoryTest", "handoverDnsRejectedBatchesLeaveLastAdmittedPathIntact"),
        ("io.syn443.android.ProbeDnsHistoryTest", "handoverDnsCancelledRefreshSurvivesLateCompletionOnSamePath"),
        ("io.syn443.android.ProbeDnsHistoryTest", "handoverDnsIgnoresUnsupervisedAndMissingPaths"),
        ("io.syn443.android.ProbeDnsHistoryTest", "handoverDnsTracksEachRevisionAndForgetsReplacedTun"),
        ("io.syn443.android.ProbeDnsHistoryTest", "handoverDnsTimeoutKeepsRefreshUntilAllRequiredLookupsHaveFinished"),
        ("io.syn443.android.HealthChecksTest", "handoverTimeoutEligibilityIsBoundToTransportValidationAndStage"),
        ("io.syn443.android.HealthChecksTest", "isolatedWifiConnectAndResponseTimeoutUseOnlyInitialPathAllowance"),
        ("io.syn443.android.HealthChecksTest", "isolatedServfailConfirmsOnlyOneRequiredRealHttpsTargetOnValidatedWifi"),
        ("io.syn443.android.HealthChecksTest", "validatedWifiHandoverRequiresProofFromEveryFailedMandatoryCheck"),
        ("io.syn443.android.HealthChecksTest", "cellularHandoverRequiresProofFromEveryFailureRegardlessOfOrder"),
    ],
}
if mode in HANDOVER_CONFIRMATION_REQUIRED:
    assert set(HANDOVER_CONFIRMATION_REQUIRED[mode]) <= set(identities), "Missing handover confirmation outcomes"

SHARED_REFRESH_REQUIRED = {
    "emulator": [
        ("io.syn443.android.LoginControllerTest", "chatLostRefreshReplaysOriginalRequestWhilePolicyIsStillCurrent"),
        ("io.syn443.android.LoginControllerTest", "chatLostRefreshExpiresWithoutReplayingOrChangingIdentity"),
        ("io.syn443.android.LoginControllerTest", "throttledChatRetryClearsEarlierTransportAdmission"),
        ("io.syn443.android.LoginControllerTest", "cancelledChatCannotScheduleALateRefreshFailure"),
        ("io.syn443.android.LoginControllerTest", "cancelledChatBeforeReplayWritePreservesEarlierLostRefresh"),
        ("io.syn443.android.LoginControllerTest", "finalRefreshRetryOnNewNetworkKeepsRequestAndDeviceIdentity"),
        ("io.syn443.android.LoginControllerTest", "failedFinalRefreshRetryCannotRepeatAcrossNetworksOrExpiry"),
        ("io.syn443.android.LoginControllerTest", "cancelledChatAfterReplayWriteCannotReuseEarlierTransportAdmission"),
    ],
}
if mode in SHARED_REFRESH_REQUIRED:
    assert set(SHARED_REFRESH_REQUIRED[mode]) <= set(identities), "Missing interrupted shared refresh outcomes"

REPORT_PREQUEUE_REQUIRED = {
    'emulator': [
        ('io.syn443.android.LoginControllerTest', 'cancelledPrequeueTelemetryCannotBorrowTheNextNetwork'),
        ('io.syn443.android.LoginControllerTest', 'cancelledPrequeueRuntimeObservationCannotBorrowTheNextNetwork'),
    ],
}
if mode in REPORT_PREQUEUE_REQUIRED:
    assert set(REPORT_PREQUEUE_REQUIRED[mode]) <= set(identities), "Missing report queue cancellation outcomes"

OFFLINE_REAUTH_REQUIRED = {
    'identity': [
        ('io.syn443.identity.AssignmentsTest', 'expiredSameKeyBrowserRestoresOnlyTheOriginalCommittedOfflineLease'),
        ('io.syn443.identity.AssignmentsTest', 'offlineReauthenticationRejectsEarlyForeignAndConsumedBrowserAttempts'),
        ('io.syn443.identity.AssignmentsTest', 'offlineReauthenticationRejectsNewFloorsForeignKeyAndChangedJournal'),
    ],
    'emulator': [
        ('io.syn443.android.LoginControllerTest', 'expiredBrowserRestoresOfflinePolicyAcrossBothJournalWriteBoundaries'),
        ('io.syn443.android.LoginControllerTest', 'corruptedOfflineBrowserRecordCannotRestorePolicyOnRestart'),
        ('io.syn443.android.LoginControllerTest', 'unwritableOfflineRecordLeavesNormalBrowserAndReauthenticationAvailable'),
        ('io.syn443.android.LoginControllerTest', 'restoredHistoricalOfflineRecordCannotAuthorizeANewerBrowserAttempt'),
        ('io.syn443.android.LoginControllerTest', 'consumedBrowserRefusalCannotRestoreOfflinePolicyAfterDeadline'),
        ('io.syn443.android.LoginControllerTest', 'foregroundBrowserExpiryWithoutOfflinePolicyPreservesRegisteredIdentity'),
        ('io.syn443.android.LoginControllerTest', 'foregroundBrowserExpiryAtOfflineDeadlineCannotRestorePermit'),
    ],
}
if mode in OFFLINE_REAUTH_REQUIRED:
    assert set(OFFLINE_REAUTH_REQUIRED[mode]) <= set(identities), "Missing exact offline reauthentication outcomes"

ADAPTIVE_REQUIRED = {'emulator': [('io.syn443.android.AdaptiveEngineConfigTest', 'managedCatalogueValidatesEveryProtocolAndRetainsNativeExtractionMetadata'), ('io.syn443.android.AdaptiveEngineConfigTest', 'managedMappingsChecksAndEnvelopeTypesFailClosed'), ('io.syn443.android.AdaptiveEngineConfigTest', 'unsafeNormalizedCredentialsTlsSshAndTransportsCannotEnterAdaptiveCatalogue'), ('io.syn443.android.AdaptiveEngineConfigTest', 'ordinaryDependenciesAndNetBirdKeepOwnedBoundedPaths'), ('io.syn443.android.AdaptiveEngineConfigTest', 'fiveHundredProfilesAndUtf8BoundsRemainExplicit'), ('io.syn443.android.AdaptiveEngineConfigTest', 'renderCopiesAndLegacyBehaviorRemainUnchanged'), ('io.syn443.android.ManagedAdaptiveRoutesTest', 'contextEpochAndNewEngineFenceRejectStaleReports'), ('io.syn443.android.ManagedAdaptiveRoutesTest', 'protectedWireBoundsPreserveOriginalSyntaxAndEscapedRootKeys'), ('io.syn443.android.ManagedAdaptiveRoutesTest', 'nativeBusyAndLostAcknowledgementsNeverReleaseAnUnknownOwner'), ('io.syn443.android.ManagedAdaptiveRoutesTest', 'freshBoundReceiptCommitsOnceAndRejectsWrongPaths'), ('io.syn443.android.ManagedAdaptiveRoutesTest', 'roundRobinAndMinuteBudgetRemainSharedAcrossGroups'), ('io.syn443.android.ManagedAdaptiveRoutesTest', 'hourBudgetSurvivesContextRebindAndForce'), ('io.syn443.android.ManagedAdaptiveRoutesTest', 'healthyMeteredModesConfirmCurrentWithoutExploration'), ('io.syn443.android.ManagedAdaptiveRoutesTest', 'latencySwitchRequiresThreeFreshSignificantComparableSamples'), ('io.syn443.android.ManagedAdaptiveRoutesTest', 'failedReserveCannotOverwriteHealthyRouteOrLeakEndpoints')], 'policy': [('io.syn443.policy.AdaptivePolicyTest', 'signedAdaptiveConfigurationRequiresExactKeyBoundCapabilityAndAlgorithm'), ('io.syn443.policy.AdaptivePolicyTest', 'adaptiveFieldPresenceNullAndLegacyFailoverCannotDowngradeAuthority'), ('io.syn443.policy.AdaptivePolicyTest', 'countryPredicatesKeepIndependentCapabilitiesOnAdaptivePolicies')], 'jvm': [('io.syn443.decision.AdaptiveRuntimeTest', 'closedWireOwnsCanonicalProfilesMappingsAndHash'), ('io.syn443.decision.AdaptiveRuntimeTest', 'strictShapeAndCanonicalBase64CannotBeCoerced'), ('io.syn443.decision.AdaptiveRuntimeTest', 'catalogueAndGroupGuardsRejectUnsafeOrUnboundInputs'), ('io.syn443.decision.AdaptiveRuntimeTest', 'goCanonicalStringsAndNumberLexemesArePreserved'), ('io.syn443.decision.AdaptiveRuntimeTest', 'fiveHundredProfilesFitWithoutTruncation'), ('io.syn443.decision.AdaptiveRuntimeTest', 'wholeWireAndPerProfileByteBoundariesRemainExact'), ('io.syn443.decision.AdaptiveRuntimeTest', 'dedicatedParserBoundsDepthArraysObjectsAndSharedTokens'), ('io.syn443.decision.AdaptiveRuntimeTest', 'publicGraphKeepsSeparateGroupMappingsAndNoObservedExitAuthority')]}
if mode in ADAPTIVE_REQUIRED:
    if mode == 'policy':
        ADAPTIVE_REQUIRED[mode].extend([
            ('io.syn443.policy.AdaptivePolicyTest', 'signedAdaptiveXmuxCapabilityMatchesBothTransportLocations'),
            ('io.syn443.policy.AdaptivePolicyTest', 'malformedAdaptiveCatalogueCannotHideXmuxBehindAnOuterMarker'),
        ])
    if mode == 'jvm':
        ADAPTIVE_REQUIRED[mode].append(('io.syn443.decision.AdaptiveRuntimeTest', 'xmuxPresenceScanCoversEveryProfileWithinCommonBounds'))
        ADAPTIVE_REQUIRED[mode].append(('io.syn443.decision.AdaptiveRuntimeTest', 'sshPinsMustFitOneAuthorizedKeyPerEntry'))
        ADAPTIVE_REQUIRED[mode].append(('io.syn443.decision.AdaptiveRuntimeTest', 'independentSetupEstimateRequiresHomogeneousKnownTransports'))
    if mode == 'emulator':
        ADAPTIVE_REQUIRED[mode].extend([
            ('io.syn443.android.AdaptiveEngineConfigTest', 'adaptiveXhttpXmuxPreservesCanonicalNativeOptions'),
            ('io.syn443.android.AdaptiveEngineConfigTest', 'adaptiveXhttpXmuxRejectsNoncanonicalAndConflictingOptions'),
        ])
        ADAPTIVE_REQUIRED[mode].append(('io.syn443.android.ManagedAdaptiveRoutesTest', 'currentCheckFailureRequiresFreshBoundReplacementAndMonotonicTime'))
        ADAPTIVE_REQUIRED[mode].append(('io.syn443.android.ManagedAdaptiveRoutesTest', 'staleBaselineAndInterruptedCandidateKeepTheIncumbent'))
        ADAPTIVE_REQUIRED[mode].append(('io.syn443.android.ManagedAdaptiveRoutesTest', 'otherPhysicalTransportStartsIndependentAdaptiveSearchAndRetiresWifiProof'))
        ADAPTIVE_REQUIRED[mode].extend([
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'delayedSelectionKeepsTheProbeTimeForStatusAndMaintenance'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'sharedHttpsFailureKeepsVerifiedRecoveryWithoutPathPenalty'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'sharedHttpsFailureRequiresOneMatchingTargetAndCause'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'sharedExitServiceFailureKeepsVerifiedRecoveryWithoutPathPenalty'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'sharedExitServiceFailureRequiresMatchingEvidenceAndPreservesExitMismatch'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'sharedHttpsFailureDoesNotMaskANewIncumbentFailure'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'malformedCompletionCannotSelectAndOlderReceiptsAgeFromStart'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'manualGroupRecheckKeepsOtherHealthyGroupsOnTheirOriginalCadence'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'queuedManualCancellationFencesOldStampsAndDoesNotBorrowBackgroundWork'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'cancelledManualProbeKeepsTheSelectedPathAndRejectsItsLateFrames'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'rootRefusalDefersSharedIngressWithoutPenalizingItsExitsOrCurrentFlows'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'sharedDnsFailureAcrossActiveGroupsDoesNotPoisonIndependentPathsAfterResolverRecovers'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'fasterIndependentChainDoesNotDisplaceASteadySingleProxy'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'cheaperIndependentExitNeedsThreeFreshConfirmedChecks'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'mixedTransportsUseLatencyInsteadOfInventingSetupCosts'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'degradedSingleProxyCanYieldToASlowerIndependentChain'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'genericAndMalformedIngressMetadataPreserveGenericFailureSemantics'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'duplicateRootReportCannotExtendCooldownOrCreateAHalfOpenBatch'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'oldRequestAndChangedPhysicalContextCannotInstallAnIngressFence'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'staleCompletionAndForeignWitnessBindingPreserveGenericFailure'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'cancelledAndLocallyRejectedRequestsCannotInstallAnIngressFence'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'sharedRootFailureRecoversAnotherSelectedGroupDespiteForcedCurrentPreference'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'expiredIngressFenceCannotAuthorizeFirstReplacementCommit'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'expiredIngressFenceStopsCommitRetriesButAcceptsPriorSelectedAck'),
            ('io.syn443.android.ManagedAdaptiveRoutesTest', 'exactIngressExpiryBoundaryKeepsOtherHealthyGroupsOnGenericCadence'),
            ('io.syn443.android.ManagedAdaptiveRoutesFairnessTest', 'halfOpenAcknowledgementsRespectTheOriginalTrialDeadline'),
        ])
    assert set(ADAPTIVE_REQUIRED[mode]) <= {(c.get("classname"),c.get("name")) for c in cases}, "Missing actual managed adaptive outcome"


# Pure lease continuity and RAM traversal hints never substitute for native evidence.
CONTINUITY_REQUIRED = {'jvm': [('io.syn443.decision.RouteFrontierResumeTest', 'fiveHundredCandidatesResumeAcrossExpiryWithoutPrefixReplay'), ('io.syn443.decision.RouteFrontierResumeTest', 'positionBindsGraphInstanceGroupModeEveryContextFieldAndHints'), ('io.syn443.decision.RouteFrontierResumeTest', 'unsafeContextAndClockInvalidationCannotBecomeRenewableExpiry'), ('io.syn443.decision.RouteFrontierResumeTest', 'warmHintsAndSixtyFourOverlappingTemplatesStayDeduplicatedAfterRenewal'), ('io.syn443.decision.RouteFrontierResumeTest', 'fourSlotsAnd4096RawPositionsResumePastIneligibleAndDuplicateQuanta'), ('io.syn443.decision.RouteFrontierResumeTest', 'positionAndGraphOwnershipSurviveCallerBufferAndHintMutation')], 'policy': [('io.syn443.policy.PolicyLeaseSemanticsTest', 'exactlyFiveSignedLeaseFieldsMayChangeWithoutChangingContentOrAuthority'), ('io.syn443.policy.PolicyLeaseSemanticsTest', 'parentContentPredicateRetainsEveryOtherFieldAndExactEngine'), ('io.syn443.policy.PolicyLeaseSemanticsTest', 'authorityChangesForSignedCriticalPayloadChanges'), ('io.syn443.policy.PolicyLeaseSemanticsTest', 'realSignerRotationRootSetBootstrapAndInstallationAnchorAreIndependentFences'), ('io.syn443.policy.PolicyLeaseSemanticsTest', 'authorityRejectsUnknownMalformedSignerAndMismatchedVerifiedCopies')], 'emulator': [('io.syn443.android.ManagedAdaptiveRoutesFairnessTest', 'fiveHundredLastWorkingPathSurvivesTTLAndHourlyPauseWithoutBudgetReset'), ('io.syn443.android.ManagedAdaptiveRoutesFairnessTest', 'emptyCPUQuantumYieldsToAnotherDueGroupWithoutAnotherProbe'), ('io.syn443.android.ManagedAdaptiveRoutesFairnessTest', 'cooldownCPUQuantumYieldsWithoutBypassingHalfOpenOrHealthyGroup'), ('io.syn443.android.ManagedAdaptiveRoutesFairnessTest', 'realContextNativeEpochAndClockChangesDoNotBorrowPositionsOrResetBudgets'), ('io.syn443.android.AssignedPolicyRuntimeContinuityTest', 'signedPureLeaseUsesWorkerAuthorityAndCurrentReceiptWithoutHandlerHashing'), ('io.syn443.android.AssignedPolicyRuntimeContinuityTest', 'missingCorruptAndMalformedAnchorKeepStrictEnvelopeIdentityAndParentPermission'), ('io.syn443.android.AssignedPolicyRuntimeContinuityTest', 'preparedBindingsFenceBootDeadlineClockRawLoginAndCurrentTicket'), ('io.syn443.android.AssignedPolicyRuntimeContinuityTest', 'stagedCandidateCannotRunAndApplyingBindingUsesParentActivationDeadline'), ('io.syn443.android.AssignedPolicyRuntimeContinuityTest', 'sameTicketPreparedReplacementCannotLeakStaleAnchorBinding'), ('io.syn443.android.AssignedPolicyRuntimeContinuityTest', 'selectedAAndPendingBReceiptSurvivePureRenewalWithSingleNativeAcknowledgement'), ('io.syn443.android.AssignedPolicyRuntimeContinuityTest', 'signerAnchorAndNonLeaseFieldsResetScopeAndDiscardOldPendingProof'), ('io.syn443.android.AssignedPolicyRuntimeContinuityTest', 'downgradeScopeModeAndBootCannotBorrowStableExecutionOrReviveOwner'), ('io.syn443.android.AssignedPolicyRuntimeContinuityTest', 'persistedAnchorFingerprintExcludesFloorsButRotatesAndCorruptionFailsClosed')]}
if mode in CONTINUITY_REQUIRED:
    assert set(CONTINUITY_REQUIRED[mode]) <= set(identities), "Missing actual policy/search continuity outcomes"
if mode == "emulator":
    assert {
        ("io.syn443.android.FailoverMeasurementContinuityTest", "signedThresholdActivationKeepsOnlyMeasuredDurationsAfterAFreshMatchingProbe"),
        ("io.syn443.android.FailoverMeasurementContinuityTest", "signedThresholdHistoryFencesPolicyPauseSignerPlanPhysicalPathAndIntent"),
        ("io.syn443.android.LoginControllerTest", "failedPolicyFetchPreservesCommittedBytesAndMakesNoAdditionalRequest"),
    } <= set(identities), "Missing actual signed failover diagnostic continuity outcomes"
if mode == "identity":
    assert ("io.syn443.identity.AuthProtocolTest", "policyAcceptsOnlyOptedInMeasurementScopeSignedForTheExactEnvelope") in identities, \
        "Missing actual signed measurement-scope delivery outcome"
if mode == "policy":
    assert ("io.syn443.policy.MeasurementScopeGoInteropTest", "acceptsExactGoPublishedMeasurementScope") in identities, \
        "Missing actual Go-to-Kotlin published measurement-scope outcome"

if mode == "emulator":
    assert ("io.syn443.android.AssignedPolicyRuntimeContinuityTest",
            "rejectedPoliciesKeepCurrentAssignmentAndRuntimeAuthority") in identities, \
        "Missing assignment rejection and retained runtime authority outcome"


# Passive symptoms request a budgeted fresh check and never establish failure.
RECOVERY_RESERVE_REQUIRED = {'jvm': [('io.syn443.decision.AdaptiveProbeBudgetTest', 'routineSixLeavesTwoRecoveryStartsAndMinuteBoundaryRemainsStrict'), ('io.syn443.decision.AdaptiveProbeBudgetTest', 'repeatedReadinessAndCpuQuantaDoNotChargeOrRelaxFiveSecondSpacing'), ('io.syn443.decision.AdaptiveProbeBudgetTest', 'routineNinetySixReservesHourCapacityButTotalOneTwentyEightStillCapsAllWork'), ('io.syn443.decision.AdaptiveProbeBudgetTest', 'sixteenGroupsCanMaintainContinuouslyAndRecoverAtOldFifteenMinuteThirtySixSecondExhaustion'), ('io.syn443.decision.AdaptiveProbeBudgetTest', 'invalidOrBackwardBootTimePermanentlySealsWithoutRefillingHistory'), ('io.syn443.decision.AdaptiveProbeBudgetTest', 'cadenceIsBoundedAndDiagnosticsNeverExposeAdmissionHistory')], 'emulator': [('io.syn443.android.AdaptiveRecoveryAdmissionTest', 'sixteenHealthyGroupsReserveRecoveryAfterNinetySixForcedRoutineStarts'), ('io.syn443.android.AdaptiveRecoveryAdmissionTest', 'malformedStaleForeignAndOldABASelectionHintsCannotChangeRoutesOrStartWork'), ('io.syn443.android.AdaptiveRecoveryAdmissionTest', 'duplicateHeartbeatsDoNotRequeueACompletedHintOrGrantMissingACKToken'), ('io.syn443.android.AdaptiveRecoveryAdmissionTest', 'busyAndPendingNativeOwnersKeepOneAdmissionAndHungOwnerRequiresRetirement'), ('io.syn443.android.AdaptiveRecoveryAdmissionTest', 'wrongSelectedReceiptCannotMintTokenOrReadinessAndValidACKIsConsumedOnce'), ('io.syn443.android.AdaptiveRecoveryAdmissionTest', 'sixteenGroupsSustainTwoHoursOfPacedMaintenanceWithRecoveryCapacity'), ('io.syn443.android.AdaptiveRecoveryAdmissionTest', 'forceAndRealContextChangesPreserveMinuteAdmissionDebt')]}
if mode in RECOVERY_RESERVE_REQUIRED:
    assert set(RECOVERY_RESERVE_REQUIRED[mode]) <= set(identities), "Missing actual recovery reserve and passive-hint outcomes"


ADMIN_BROWSER_REQUIRED = [('io.syn443.android.AdminPanelBrowserTest', 'currentDeviceTargetBuildsDarkTitledCustomTabWithoutCredentialExtras'), ('io.syn443.android.AdminPanelBrowserTest', 'malformedOriginAndNoncanonicalDeviceCannotBecomeNavigationTarget'), ('io.syn443.android.AdminPanelBrowserTest', 'completeTargetRejectsInjectedPathQueryAuthorityAndFragment'), ('io.syn443.android.AdminPanelBrowserTest', 'unavailableBrowserFailsOneExactCustomTabLaunchWithoutAuthorityFallback'), ('io.syn443.android.LoginControllerTest', 'administrationEntryUsesTrustedMetadataAndCannotOutliveItsLoginGeneration'), ('io.syn443.android.LoginControllerTest', 'cancelledPrequeuePanelDiscoveryCannotExposeOldGenerationTarget')]
ADMIN_BROWSER_REQUIRED += [
    ('io.syn443.android.AdminPanelEntryTest', 'compactPanelChoiceRequiresOneExplicitDestinationAndSupportsCancel'),
    ('io.syn443.android.AdminPanelEntryTest', 'panelChoiceCannotOutliveAccessSessionVisitOrComposition'),
    ('io.syn443.android.AdminPanelEntryTest', 'authorizedHomeActionOpensExactCustomTabAndSeparateLoginKeepsNativeRoute'),
    ('io.syn443.android.AdminPanelEntryTest', 'ordinaryAccountAndLostGrantGenerationForegroundOrCompositionNeverLaunchLatePanel'),
    ('io.syn443.android.AdminPanelEntryTest', 'busyDuplicateDeniedAndUnavailableBrowserNeverRetryOrFallback'),
    ('io.syn443.android.LoginControllerTest', 'expiredAdministrativeGrantCannotLaunchOfflineOrSurviveExplicitDenial'),
]
if mode=="emulator":
    assert set(ADMIN_BROWSER_REQUIRED) <= set(identities), "Missing trusted current-device admin navigation outcomes"

# Signed administrative discovery is separate from device/bootstrap/session authority.
ADMIN_BOOTSTRAP_REQUIRED = {
    "identity": [("io.syn443.identity.BootstrapTrustTest", name) for name in {
        "signedAdminMetadataPreservesLegacyBytesAndDeviceBootstrapAuthority",
        "signedAdminMetadataIsBoundToSignatureRevisionAndDescriptorExpiry",
        "sharedAdminBootstrapVectorsRequireClosedSignedMetadataAndExactLegacyBytes",
    }],
    "emulator": [("io.syn443.android.BootstrapTrustStoreTest", name) for name in {
        "adminDescriptorCacheIsEncryptedProjectionBoundAndIndependentOfDeviceAuthority",
        "removedAdminMetadataAndCacheReplayCannotBypassCommittedRevisionOrRetiredRoot",
        "adminCacheExpiryAbsenceAndOversizeFailClosedWithoutChangingDeviceJournal",
    }],
}
if mode in ADMIN_BOOTSTRAP_REQUIRED:
    assert set(ADMIN_BOOTSTRAP_REQUIRED[mode]) <= set(identities), "Missing signed administrative metadata trust outcomes"

# The native administrative core has its own identity/key/session and no app UI exposure.
ADMIN_AUTH_REQUIRED = {
    ("io.syn443.identity.AdminIdentityTest", name) for name in {
        "administrativeAuthorityBindsMetadataAndServiceWithoutConstructingDeviceBootstrap",
        "browserAuthorizationUsesFixedAdministrativeCallbackScopePkceAndDpopKey",
        "callbackShapeRejectsDeviceForeignDuplicateInjectedAndMalformedResponses",
        "pendingAuthorityKeyGenerationBootClockAndFiveMinuteBoundaryAreIndependentFences",
        "validatedOauthDenialIsConsumedRedactedAndNeverBecomesCredentials",
    }
} | {
    ("io.syn443.identity.AdminProtocolTest", name) for name in {
        "administrativeDiscoveryPinsKeycloakEndpointsAlgorithmsAndHttpsDateBeforeTokenDispatch",
        "codeExchangeAndRefreshUseSeparatePkceDpopAndNeverExtendOriginalEightHourLease",
        "refreshAllowsMissingIdTokenButRejectsChangedSubjectNonceAudienceOrKey",
        "optionalIdTokenAccessHashMustMatchBothInitialAndRotatedAccessTokens",
        "refreshMustRotateItsPairAndCanOnlyShortenTheRemainingSessionLease",
        "signedTokenSubstitutionsCannotTurnDeviceAudienceOrForeignClaimsIntoAdminAuthority",
        "mobileConfirmationAcceptsOnlyAnExactDpopTypeAndBoundKeyAcrossRotation",
        "tokenReplyTypesBoundsDuplicateJsonSignatureAndExpiryConsistencyAreRequired",
        "issuerNonceChallengeIsOneRetryWithFreshProofAndIdenticalCodeRequest",
        "refreshNonceChallengeKeepsOneDispatchOwnerAndMissingOrStaleChallengeCannotRetry",
        "uncertainRefreshTransportPermanentlyRetiresPairInsteadOfReplayingIt",
        "cancellationBeforeDispatchRetainsPairButLateCancellationRequiresNewAuthentication",
        "callbackReplayGenerationBootAndDeadlineCannotDispatchAuthorizationCode",
        "bootClockOrPendingExpiryDuringProofCannotDispatchExpiredCodeOrRefresh",
        "issuerAndSessionCannotCrossAdministrativeAuthorityOrSeparateDpopKey",
        "expiredSessionBootRollbackAndStaleHttpsDateCannotResurrectCredentials",
        "concurrentRefreshHasOneOwnerAndLocalLogoutDoesNotCallServerOrDeviceIdentity",
        "localLogoutClosesTheFamilyDuringInflightRefreshAndAcrossCompletedRotations",
        "cancelledOrRebootedDiscoveryAndMalformedKeysNeverReturnAdministrativeState",
    }
}
if mode == "identity":
    assert len(ADMIN_AUTH_REQUIRED) == 24 and ADMIN_AUTH_REQUIRED <= set(identities), "Missing separate administrative OAuth identity outcomes"
    verify_classes(root/"core/identity/build/reports/jacoco/test/jacocoTestReport.xml", {
        "io.syn443.identity.AdminIdentity", "io.syn443.identity.AdminIdentity.Companion", "io.syn443.identity.AdminPending",
        "io.syn443.identity.AdminProtocol", "io.syn443.identity.AdminIssuerState", "io.syn443.identity.AdminSession",
        "io.syn443.identity.AdminSessionFamily", "io.syn443.identity.AdminLogout",
    })

# Current signed administrative admission and controller-owned RAM budget.
ADMIN_DISCOVERY_REQUIRED = {'identity': [('io.syn443.identity.AdminDiscoveryTest', 'signedDiscoveryRequiresTheExactCommittedFloorAndFullDeviceProjection'), ('io.syn443.identity.AdminDiscoveryTest', 'metadataRevisionAndTrustRootBindDiscoveryWithoutChangingDeviceBootstrapAuthority'), ('io.syn443.identity.AdminDiscoveryTest', 'absentExpiredTamperedAndUncommittedDescriptorsCannotProduceDiscoveryTickets'), ('io.syn443.identity.AdminDiscoveryTest', 'publicFactoryRequiresSuccessfulFreshDiscoveryBeforeBrowserAuthorization'), ('io.syn443.identity.AdminDiscoveryTest', 'missingChangedOrThrowingDiscoverySourcesFailClosedButLogoutStaysLocal'), ('io.syn443.identity.AdminDiscoveryTest', 'metadataChangeDuringActualDpopSigningCannotDispatchAuthorizationCode'), ('io.syn443.identity.AdminDiscoveryTest', 'changedInflightHttpOrPostJwtTrustCannotPublishSessionOrReplayRefresh'), ('io.syn443.identity.AdminDiscoveryTest', 'entireTrustedWindowRejectsExpiryEvenWhileStoreWallSecondsStillAcceptTheTicket'), ('io.syn443.identity.AdminDiscoveryTest', 'rediscoveryKeepsExplicitAndLastGoodSameBootFloorsAndNeverRevivesOldOwners'), ('io.syn443.identity.AdminDiscoveryTest', 'ownedTicketAndGuardDiagnosticsNeverRevealMetadataOrBinding'), ('io.syn443.identity.AdminDiscoveryTest', 'completedDiscoveryClockPublicationCannotOverwriteANewerSameBootFloor')], 'emulator': [('io.syn443.android.BootstrapTrustStoreTest', 'adminDiscoveryTicketMatchesOneVerifiedSnapshotAndLeavesDeviceJournalUnchanged'), ('io.syn443.android.BootstrapTrustStoreTest', 'signedAdminRevisionChangesDiscoveryBindingWithoutChangingDeviceIdentity'), ('io.syn443.android.BootstrapTrustStoreTest', 'adminDiscoveryRejectsAbsentRemovedExpiredForeignCorruptAndRetiredRootSnapshots'), ('io.syn443.android.ManagedAdaptiveRoutesFairnessTest', 'sharedControllerBudgetSurvivesCoordinatorRecreationWithMinuteDebtAndPendingScopeFences'), ('io.syn443.android.ManagedAdaptiveRoutesFairnessTest', 'sharedControllerBudgetRetainsRoutineReserveAndRollingHourAcrossNativeRecreation'), ('io.syn443.android.ManagedAdaptiveRoutesFairnessTest', 'sharedControllerBudgetKeepsSpacingAndClockSealWhileIndependentFixturesRemainIsolated')]}
if mode in ADMIN_DISCOVERY_REQUIRED:
    assert set(ADMIN_DISCOVERY_REQUIRED[mode]) <= set(identities), "Missing current admin discovery or controller-owned budget outcomes"

# Native administrative owner, private Control API and UI are separate from the VPN identity.
if mode == "identity":
    assert {("io.syn443.identity.ReleaseAdmissionTest", name) for name in (
        "authenticatesDeviceSignerChannelAndEntireTrustedTimeWindow",
        "signedReleaseCannotSilentlySubstituteANewerTunnelApi",
        "migrationAbiAndActivePolicyMustAllBeCompatible",
        "acceptedFloorSurvivesRetriesAndRejectsConflictsOrBackwardsSteps",
        "streamedPackageMustMatchSizeAndDigestBeforeItCanBeHandedOff",
    )} <= set(identities), "Missing addressed release verification outcomes"
NATIVE_ADMIN_REQUIRED = {'identity': [('io.syn443.identity.AdminControlTest', 'threeReadActionsBindExactSignedOriginBodyAccessTokenAndFreshDpopProofs'), ('io.syn443.identity.AdminControlTest', 'paginationRequiresAtMostThirtyTwoUniqueOrderedDevicesAndExactContinuation'), ('io.syn443.identity.AdminControlTest', 'configurationPreservesTheEntireUtf8ReplyAndRejectsMismatchedOuterMetadata'), ('io.syn443.identity.AdminControlTest', 'runtimeReadsValidateRequestedIdentityReportClockAndRecentStaleNoneSemantics'), ('io.syn443.identity.AdminControlTest', 'expiredAccessCannotUseAnOtherwiseLiveRefreshFamilyOrStartAHiddenRefresh'), ('io.syn443.identity.AdminControlTest', 'foreignKeyBootClockLogoutConsumedAndUnguardedOwnersCannotSendControlRequests'), ('io.syn443.identity.AdminControlTest', 'revokedTrustDuringSigningOrResponseCannotDispatchOrPublishARead'), ('io.syn443.identity.AdminControlTest', 'cancellationAndLogoutDuringReadNeverPublishDataOrConsumeRefreshOwnership'), ('io.syn443.identity.AdminControlTest', 'finiteServerErrorsAndDpopNonceChallengesNeverRetryOrRotateTokens'), ('io.syn443.identity.AdminControlTest', 'replyBoundsDuplicateJsonWrongContentAndStaleDatesCannotReachThePrivateMailbox'), ('io.syn443.identity.AdminControlTest', 'newApiClockCanRejectAccessButCannotExtendLeaseOrRollBackItsAcceptedFloor'), ('io.syn443.identity.AdminControlTest', 'configurationInventoryAcceptsWideLayersAnd4096EffectiveOriginsWithoutTruncation'), ('io.syn443.identity.AdminControlTest', 'configurationJsonKeepsExactBoundsGrammarAndUnrelatedParserLimits')], 'emulator': [('io.syn443.android.AdminControllerTest', 'signedAdminLoginAndThreePrivateReadsKeepDeviceVpnAndPublicStatusUnchanged'), ('io.syn443.android.AdminControllerTest', 'foreignCallbackPreservesUnusedAttemptWhileDenialAndCodeReplayNeverReuseCredentials'), ('io.syn443.android.AdminControllerTest', 'revokedContextAfterRealSignedCodeDispatchCannotPublishLateSessionOrAdmitAnotherOwner'), ('io.syn443.android.AdminControllerTest', 'logoutDuringBlockedRotatingRefreshRetainsBusyUntilActualExitAndRejectsItsLatePair'), ('io.syn443.android.AdminControllerTest', 'exactReadCancellationAndMailboxExpiryNeverReleaseABlockedOwnerOrRetireAValidSession'), ('io.syn443.android.AdminControllerTest', 'recreatedReservedBrowserAuthenticatedAndRetiringRecordsRequireFreshOwnedKeyRetirement'), ('io.syn443.android.AdminControllerTest', 'corruptOrMissingAdminAesKeyNeverResetsTheJournalOrCreatesANewOwner'), ('io.syn443.android.AdminControllerTest', 'dueRefreshRotatesOnceWhileUncertainDeliveryCannotReplayTheOldPair'), ('io.syn443.android.AdminControllerTest', 'readDenialAndTransportFailurePreserveValidSessionButUnauthorizedReadRetiresIt'), ('io.syn443.android.AdminControllerTest', 'browserHandoffsExpireConsumeOnceAndCancelOnlyTheirBlockedFreshAuthorization'), ('io.syn443.android.AdminControllerTest', 'bootClockRollbackAndNewDeviceContextCannotBorrowAnAuthenticatedOwner'), ('io.syn443.android.AdminControllerTest', 'cancelledPublicationOfAnAlreadyReturnedRefreshRetiresItsConsumedFamilyImmediately'), ('io.syn443.android.AdminKeyJournalTest', 'adminOwnershipRetirementDeletesOnlyItsPersistedKeyAndPreservesDeviceSentinel'), ('io.syn443.android.AdminKeyJournalTest', 'recreatedAdminPhaseRecordsContainNoCredentialsAndRequireExplicitOwnedRetirement'), ('io.syn443.android.AdminKeyJournalTest', 'adminJournalCasRejectsStaleWritersInvalidCountersAliasesAndPhaseShortcuts'), ('io.syn443.android.AdminKeyJournalTest', 'adminJournalCiphertextRejectsTamperingTruncationOversizeAndForeignNamespace'), ('io.syn443.android.AdminKeyJournalTest', 'missingAdminAesKeyAndOrphanedAtomicWritesNeverResetOwnership'), ('io.syn443.android.AdminKeyJournalTest', 'adminKeystoreAndJournalRejectMainBinderWorkAndForeignAliases'), ('io.syn443.android.AdminKeyJournalTest', 'cancelledAdminKeyCreationCannotOutrunPersistedRetirementOrRecreateItsAlias'), ('io.syn443.android.AdminNativeUiTest', 'signedOutOffersSeparateAdminLoginAndFullPanelWithoutVpnActions'), ('io.syn443.android.AdminNativeUiTest', 'authorizedPageUsesExplicitNextCursorAndReadOnlyDeviceSelection'), ('io.syn443.android.AdminNativeUiTest', 'configurationAndStaleRuntimeStayReadOnlyCollapsedAndExplicitlyLastReported'), ('io.syn443.android.AdminNativeUiTest', 'busyReadBlocksAnotherReadButLeavesAdministrativeLogoutAvailable'), ('io.syn443.android.AdminNativeUiTest', 'unknownErrorsRenderFiniteRussianTextWithoutRawControllerReason'), ('io.syn443.android.AdminNativeUiTest', 'documentDecoderBoundsUtf8AndSplitsFullTextOffMainWithoutBreakingSurrogates'), ('io.syn443.android.AdminNativeUiTest', 'runtimeEvidenceDatesBothClocksAndExpiresWithoutClaimingLiveConnectivity'), ('io.syn443.android.AdminNativeUiTest', 'devicePageDecoderKeepsThirtyTwoRowBoundOrderingAndCursor'), ('io.syn443.android.AdminLoginBrowserTest', 'trustedControllerAdminLoginUsesDarkTitledCustomTabWithoutAppHeaders'), ('io.syn443.android.AdminLoginBrowserTest', 'unsafeOriginsInjectedFieldsDeviceCallbacksAndWeakProofsNeverBecomeBrowserIntents'), ('io.syn443.android.AdminLoginBrowserTest', 'explicitSeparateIssuerIsPreservedWithoutDeviceOrWebPanelFallback'), ('io.syn443.android.AdminLoginBrowserTest', 'unavailableBrowserAttemptsOneExactCustomTabAndDoesNotFallback'), ('io.syn443.android.AdminEntryControlsTest', 'separateAdminAccountDoesNotRequireWebGrantAndStaysCollapsedByDefault'), ('io.syn443.android.AdminEntryControlsTest', 'currentWebGrantShowsHomeShortcutAndUnprovisionedAccountCannotOfferSeparateLogin'), ('io.syn443.android.LoginControllerTest', 'signedAdminDiscoveryContextPreservesDeviceIdentityAndFencesTrustAndReauthentication'), ('io.syn443.android.LoginControllerTest', 'adminDiscoveryContextRejectsMainAndBinderNamedThreadsWithoutChangingDeviceState')]}
if mode in NATIVE_ADMIN_REQUIRED:
    assert set(NATIVE_ADMIN_REQUIRED[mode]) <= set(identities), "Missing native administrative ownership, API, storage or UI outcomes"

# Require both the controller and the phone UI. A host test cannot stand in for either.
ADMIN_INVITATION_REQUIRED = {
    'identity': [
        ('io.syn443.identity.AdminInvitationWireTest', 'recipientReadSendsOnlyTheCanonicalOwner'),
        ('io.syn443.identity.AdminInvitationWireTest', 'recipientBindsOwnerAndAcceptsOnlyTheBoundedServiceWindow'),
        ('io.syn443.identity.AdminInvitationWireTest', 'recipientRejectsMalformedForeignAndExtendedReplies'),
        ('io.syn443.identity.AdminInvitationWireTest', 'requestsUseClosedVersionOneEnvelopesAndPreservePairingDigits'),
        ('io.syn443.identity.AdminInvitationWireTest', 'issueReplyAuthenticatesOnlyTheBoundClosedLink'),
        ('io.syn443.identity.AdminInvitationWireTest', 'viewsRetainDeviceHistoryAndExposeOnlyKnownProvisioningProblems'),
        ('io.syn443.identity.AdminInvitationWireTest', 'statusRejectsForeignMalformedOrContradictoryFields'),
        ('io.syn443.identity.AdminInvitationProtocolTest', 'lookupPinsServiceAndCapsTheDraftBeforeSeparateIssue'),
        ('io.syn443.identity.AdminInvitationProtocolTest', 'lookupRejectsMismatchedServiceClockAndExpiredAuthority'),
        ('io.syn443.identity.AdminInvitationProtocolTest', 'expiredRecipientReadCannotDispatchOrExtendAnIssue'),
        ('io.syn443.identity.AdminInvitationProtocolTest', 'signedServicePreviewAndExactIssueRecoveryUseFreshProofs'),
        ('io.syn443.identity.AdminInvitationProtocolTest', 'confirmationAndWithdrawalAreBoundToOneLiveResponse'),
        ('io.syn443.identity.AdminInvitationProtocolTest', 'mismatchedGrantKeyOrReceiptNeverPublishesAnInvitation'),
        ('io.syn443.identity.AdminInvitationProtocolTest', 'invitationAuthorityExpiresAtWriteAndIsNeverExtendedByAClockRollback'),
        ('io.syn443.identity.AdminInvitationProtocolTest', 'invitationScopeChangeAndMfaDenialCannotReuseAnExistingReview'),
    ],
    'emulator': [
        ('io.syn443.android.AdminControllerTest', 'invitationBridgeTransfersOneReviewToTheIsolatedIssuer'),
        ('io.syn443.android.AdminControllerTest', 'invitationBinderRefusesAnUnavailableSession'),
        ('io.syn443.android.AdminControllerTest', 'invitationRecipientReviewBindsTheLatestOwnerGrantAndServerDeadline'),
        ('io.syn443.android.AdminControllerTest', 'invitationIssueRecoversOnlyOnExplicitRetryOfTheExactSignedRequest'),
        ('io.syn443.android.AdminControllerTest', 'invitationApprovalAndRevocationRequireSeparateCurrentServerReads'),
        ('io.syn443.android.AdminControllerTest', 'invitationMailboxBindsExactScreenReceiptGenerationAndReviewDeadline'),
        ('io.syn443.android.AdminControllerTest', 'invitationDiscardCancelAndLeaseDropLateResultsWithoutReleasingBusyOwner'),
        ('io.syn443.android.AdminControllerTest', 'invitationDenialConsumesReviewAndFreshLoginCannotInheritOldAuthority'),
        ('io.syn443.android.AdminInvitationIpcTest', 'recipientLookupCarriesGrantHashOnlyInReview'),
        ('io.syn443.android.AdminInvitationIpcTest', 'commandsRoundTripOnlyTheirOwnTypedFields'),
        ('io.syn443.android.AdminInvitationIpcTest', 'commandsRejectInvalidValuesAndCrossActionFields'),
        ('io.syn443.android.AdminInvitationIpcTest', 'invitationViewsSeparateReviewDeliveryAndReadOnlyHistory'),
        ('io.syn443.android.AdminInvitationIpcTest', 'invitationViewsRejectMalformedOrContradictoryData'),
        ('io.syn443.android.AdminInvitationLinkTest', 'qrRoundTripsWithQuietZoneAndMarksOnlyTheExplicitClipSensitive'),
        ('io.syn443.android.AdminInvitationLinkTest', 'narrowLinkRequiresAnExplicitTapAndRejectsLateOrRepeatedCopies'),
        ('io.syn443.android.AdminInvitationLinkTest', 'qrWidthBoundarySurvivesRepeatedResizesAndRemovalWithoutCopying'),
        ('io.syn443.android.AdminInvitationLinkTest', 'oversizedQrKeepsManualCopyAndConcealRetiresTheLink'),
        ('io.syn443.android.AdminInvitationLinkTest', 'replacingLiveLinksInOneDialogRetiresCallbacksAndDisposesOnce'),
        ('io.syn443.android.AdminInvitationUiTest', 'checkedRecipientShowsTheActualDeadlineAndIssuesOnlyAfterReview'),
        ('io.syn443.android.AdminInvitationUiTest', 'verifiedAndManualRecipientsNeverShareGrantOrHandle'),
        ('io.syn443.android.AdminInvitationUiTest', 'staleOrReplacedRecipientReviewCannotIssueAnInvitation'),
        ('io.syn443.android.AdminInvitationUiTest', 'inventoryOpensANewPrivateVisitAndRetiresItWhenTheLoginChanges'),
        ('io.syn443.android.AdminInvitationUiTest', 'firstIssueRequiresReviewAndManualRetryKeepsTheOriginalRequest'),
        ('io.syn443.android.AdminInvitationUiTest', 'phoneApprovalAndWithdrawalRequireSeparateFreshLookups'),
        ('io.syn443.android.AdminInvitationUiTest', 'expiredConfirmationAndChangedOwnerCannotReuseAReview'),
        ('io.syn443.android.AdminInvitationUiTest', 'sessionChangeOrClosingDiscardsLateInvitationResults'),
        ('io.syn443.android.AdminInvitationReturnTest', 'completedInvitationOpensOnlyFreshOwnerScopedCard'),
        ('io.syn443.android.AdminInvitationReturnTest', 'completedInvitationRejectsNeighboursAndChangedMembership'),
        ('io.syn443.android.AdminInvitationReturnTest', 'completedInvitationDropsLateRepliesOnPauseAndLoginChange'),
        ('io.syn443.android.AdminInvitationUiTest', 'completedInvitationCannotBypassSelectedRecipient'),
        ('io.syn443.android.AdminInvitationReturnTest', 'recentInvitationRequiresExplicitStatusReadAfterReturn'),
        ('io.syn443.android.AdminInvitationReturnTest', 'recentInvitationCannotCrossGenerationOrExpiry'),
        ('io.syn443.android.InvitationPrivacyTest', 'pairingDetailsRequireAnExplicitTapOnEachForegroundVisit'),
        ('io.syn443.android.InvitationPrivacyTest', 'changedOrExpiredApprovalHidesBothDetailsAndRejectsLateTaps'),
    ],
}
if mode in ADMIN_INVITATION_REQUIRED:
    assert set(ADMIN_INVITATION_REQUIRED[mode]) <= set(identities), "Missing mobile invitation outcomes"

# Separate service login cannot borrow an enrolled device or an unsigned web hint.
ADMIN_SELECTED_SERVICE_REQUIRED = [
    ('io.syn443.android.BootstrapTrustStoreTest', 'selectedAdminDiscoveryRequiresExactStoredServiceAndNeverRepairsFiles'),
    ('io.syn443.android.BootstrapTrustStoreTest', 'selectedAdminDiscoveryRejectsUnselectedProfilesAndStaleTrust'),
    ('io.syn443.android.InvitationControllerTest', 'selectedAdminServiceNeverConsumesADeviceLoginOrPublicStatus'),
    ('io.syn443.android.InvitationControllerTest', 'selectedAdminServiceCannotCrossARepeatedSelectionRecoveryOrOrdinaryStart'),
    ('io.syn443.android.AdminControllerTest', 'selectedServiceOwnsLoginRefreshAndLogoutUntilExplicitDeviceLogin'),
    ('io.syn443.android.AdminControllerTest', 'missingOrChangedServiceCannotBorrowDeviceDiscoveryOrPublishLateResults'),
    ('io.syn443.android.ServiceAdminEntryTest', 'selectedServiceOpensOnlyItsNativeAdminWithoutStoppingVpn'),
    ('io.syn443.android.ServiceAdminEntryTest', 'changedSelectionOrVisitRejectsLateNativeAdminActions'),
    ('io.syn443.android.AdminServiceBridgeTest', 'selectedServiceExtrasBelongOnlyToExplicitAdminLogin'),
    ('io.syn443.android.AdminServiceBridgeTest', 'selectedServicePortalRequiresTheSameSelectionBeforeAndAfterResolution'),
    ('io.syn443.android.AdminServiceBridgeTest', 'recreatedAdminScreenUsesOnlyTheControllerSelectedReturnRoute'),
    ('io.syn443.android.AdminServiceBridgeTest', 'malformedServiceExtrasAndIntentsCannotDowngradeToOrdinaryLogin'),
    ('io.syn443.android.AdminOperationRouteTest', 'browserAndServicePanelDropLateRepliesAcrossPauseAndResume'),
]
if mode == "emulator":
    assert set(ADMIN_SELECTED_SERVICE_REQUIRED) <= set(identities), "Missing independent administrator entry outcomes"

# Keep the signed foreground result and full inventory parsing separately verifiable.
ADMIN_TRANSFER_REQUIRED = {
    'identity': [
        ('io.syn443.identity.AdminControlTest', 'configurationCardAdmitsOnlyVerifiedLayerNumbersAndKeepsIntegerMetadata'),
        ('io.syn443.identity.AdminHandoffTest', 'handoffUsesOnlyItsOwnAcceptedClockAndRejectsExpiryOrBootChange'),
        ('io.syn443.identity.AdminHandoffTest', 'verifiedControlTimeCanOnlyShortenHandoffAndDriftBoundsTheLastMillisecond'),
    ],
    'emulator': [
        ('io.syn443.android.AdminControllerTest', 'selectedServiceExpiryBoundsPreparedBrowserAndCompletedRead'),
        ('io.syn443.android.AdminServiceBridgeTest', 'goneBrowserHandoffRechecksTheSessionWithoutAnotherLaunch'),
    ],
}
if mode in ADMIN_TRANSFER_REQUIRED:
    assert set(ADMIN_TRANSFER_REQUIRED[mode]) <= set(identities), "Missing exact administrator delivery or inventory cases"

# Resume without a fresh browser launch, retire stale inventory and fence
# DNS exchanges when an optional home TLS proof elapses in deep sleep.
ROUTE_RESUME_REQUIRED = {
    'emulator': [
        ('io.syn443.android.HomeWiFiProofTest', 'localTlsExpiryRetiresLateSuccessBeforeTimerAndAllowsFreshFallback'),
        ('io.syn443.android.HomeWiFiProofTest', 'localDnsUsesOriginalDeadlineAcrossRenewalAndIgnoresUnscopedModes'),
        ('io.syn443.android.AdminServiceBridgeTest', 'restoredServiceCannotAdoptAnotherSelectionEvenWithTheSameGeneration'),
        ('io.syn443.android.AdminOperationRouteTest', 'browserResumeWithoutStopRefreshesOnlyPendingLogin'),
        ('io.syn443.android.AdminOperationRouteTest', 'retiredServiceRequiresAnExplicitReturnInsteadOfRetryingLogin'),
        ('io.syn443.android.AdminOperationRouteTest', 'inventoryWithdrawalDiscardsDetailsAndShortcutsWithoutSigningOut'),
    ],
}
if mode in ROUTE_RESUME_REQUIRED:
    assert set(ROUTE_RESUME_REQUIRED[mode]) <= set(identities), "Missing exact route resume and scope withdrawal outcomes"

# Explicit anonymous service refresh is not a token, role or device-authority update.
ADMIN_SERVICE_REFRESH_REQUIRED = {
    'identity': [
        ('io.syn443.identity.AdminServiceDiscoveryTest', 'fixedOwnedBootstrapFetchesOneAnonymousJoseEnvelopeWithOneScopedChild'),
        ('io.syn443.identity.AdminServiceDiscoveryTest', 'completeSixKiBCompactEnvelopeFitsExactlyButEmptyAndOversizedBodiesFail'),
        ('io.syn443.identity.AdminServiceDiscoveryTest', 'invalidBootstrapOriginPathIdentifierRootsOrOperatorCaNeverDispatches'),
        ('io.syn443.identity.AdminServiceDiscoveryTest', 'malformedCompactJwsUtf8OrJoseHeadersCannotBecomeManifestValues'),
        ('io.syn443.identity.AdminServiceDiscoveryTest', 'unavailableStatusesTransportFailuresAndNonceChallengesNeverRetryOrAuthenticate'),
        ('io.syn443.identity.AdminServiceDiscoveryTest', 'cancellationBeforeOrDuringResponsePreventsAValueAndKeepsTransportOwnershipBounded'),
        ('io.syn443.identity.AdminServiceDiscoveryTest', 'bootstrapAndReplyMutationCannotAlterOwnedTargetValueOrRedactedDiagnostics'),
        ('io.syn443.identity.AdminServiceDiscoveryTest', 'fetchedEnvelopeNeverReplacesTheExistingRootOrCommitsAdministrativeAuthority'),
    ],
    'emulator': [
        ('io.syn443.android.BootstrapTrustStoreTest', 'signedAdminDescriptorRefreshAddsRemovesAndRepairsMetadataWithoutChangingDeviceAuthority'),
        ('io.syn443.android.BootstrapTrustStoreTest', 'adminDescriptorRefreshRejectsEveryProjectionChangeBeforeAnyFloorOrCacheWrite'),
        ('io.syn443.android.LoginControllerTest', 'adminDescriptorRefreshUsesOrdinaryContextWithoutMetadataAndRejectsCapturedReauthenticationBinding'),
        ('io.syn443.android.AdminControllerTest', 'missingMetadataWaitsForFreshVerifiedSourceBeforeReservingAnAdminKey'),
        ('io.syn443.android.AdminControllerTest', 'failedInvalidOrAbsentMetadataCannotCreateKeysSessionsOrAutomaticRetries'),
        ('io.syn443.android.AdminControllerTest', 'logoutOrChangedContextDuringMetadataLoadCannotPublishALateAdminOwner'),
    ],
}
if mode in ADMIN_SERVICE_REFRESH_REQUIRED:
    assert set(ADMIN_SERVICE_REFRESH_REQUIRED[mode]) <= set(identities), "Missing anonymous transport, signed store refresh or pre-key admission outcomes"

# Publication provenance is a separately requested exact historical read, never an activation signal.
ADMIN_PUBLICATION_REQUIRED = {
    'identity': [
        ('io.syn443.identity.AdminPublicationDeltaTest', 'comparesAdjacentPublicationsWithoutExposingValues'),
        ('io.syn443.identity.AdminPublicationDeltaTest', 'separatesModeAndLifetimeFromSemanticChanges'),
        ('io.syn443.identity.AdminPublicationDeltaTest', 'rejectsStaleOrUnlinkedHistoryAndFalseProjections'),
        ('io.syn443.identity.AdminPublicationDeltaTest', 'truncatesOnlyAfterCountingFieldsAndRestrictions'),
        ('io.syn443.identity.AdminPublicationDeltaTest', 'rejectsAmbiguousOrUnboundWireRows'),
        ('io.syn443.identity.AdminPublicationTest', 'publicationReadOptsInWithoutChangingLegacyHistoryOrCreatingAuthority'),
        ('io.syn443.identity.AdminPublicationTest', 'publicationFactsBindExactSelectedRevisionDeviceHashAndTrustedTime'),
        ('io.syn443.identity.AdminPublicationTest', 'publicationMetadataRejectsMalformedUnsolicitedFutureAndCrossScopeReplies'),
        ('io.syn443.identity.AdminPublicationTest', 'legacyAndMissingPublicationNeverInferAuthorFromOwnerOrPreviousFacts'),
        ('io.syn443.identity.AdminPublicationTest', 'publicationProtocolUsesExistingSignedOriginExactBodyDpopAndFreshMfa'),
        ('io.syn443.identity.AdminPublicationTest', 'publicationProtocolRejectsGoneScopeAndKeepsMalformedFailureClosed'),
    ],
    'emulator': [
        ('io.syn443.android.AdminControllerTest', 'publicationComparisonReadsOnlyTheBoundHistoryPairAndReturnsClosedFacts'),
        ('io.syn443.android.AdminControllerTest', 'publicationComparisonDropsCancelledExpiredOrRetiredReads'),
        ('io.syn443.android.AdminPublicationUiTest', 'historyComparisonRequiresOneExplicitReadAndShowsOriginsAndMetadata'),
        ('io.syn443.android.AdminPublicationUiTest', 'firstPublicationExplainsWhyThereIsNoComparison'),
        ('io.syn443.android.AdminPublicationUiTest', 'historyComparisonRejectsStaleAndForeignCardBindings'),
        ('io.syn443.android.AdminPublicationUiTest', 'historyComparisonDiscardsALateReplyAfterSessionReplacement'),
        ('io.syn443.android.AdminPublicationUiTest', 'historyComparisonClearsOnCardRefreshAndLogoutWithoutAutomaticRetry'),
        ('io.syn443.android.AdminControllerTest', 'publicationReadRequiresExplicitExactRefAndReturnsOnlyClosedFacts'),
        ('io.syn443.android.AdminControllerTest', 'publicationReadDropsCancelledLoggedOutLateOrMissingMetadata'),
        ('io.syn443.android.AdminPublicationUiTest', 'publicationFactsRequireOneExplicitActionAndKeepDesiredAndActiveLabelsSeparate'),
        ('io.syn443.android.AdminPublicationUiTest', 'foreignPublicationReplyDoesNotReplaceTheSelectedDeviceFacts'),
        ('io.syn443.android.AdminPublicationUiTest', 'changedAdministrativeSessionDiscardsTheReplyWithoutAutomaticRetry'),
        ('io.syn443.android.AdminPublicationUiTest', 'stoppedHostCannotRestoreALateReplyAndDoesNotRefetchPublicationOnReturn'),
        ('io.syn443.android.AdminPublicationUiTest', 'absentOrForeignDocumentReferenceAndMalformedProjectionCannotDisplayCachedFacts'),
    ],
}
if mode in ADMIN_PUBLICATION_REQUIRED:
    assert set(ADMIN_PUBLICATION_REQUIRED[mode]) <= set(identities), "Missing exact publication provenance or comparison protocol, controller or foreground outcomes"

# Layer edits require exact encrypted ownership, current admin proof and explicit review.
ADMIN_LAYER_EDITOR_REQUIRED = {
    'identity': [
        ('io.syn443.identity.AdminDiscoveryTest', 'typedOperationCancellationPreservesClockButNeverGrantsOrSkipsFreshDiscoveryAdmission'),
        ('io.syn443.identity.AdminLayerControlTest', 'existingActionsBuildOwnedStableBytesWithoutCredentialsAndKeepLostAckIdentity'),
        ('io.syn443.identity.AdminLayerControlTest', 'promotionIsBoundToOneExplicitDnsEditAndTheCompleteOrderedProjection'),
        ('io.syn443.identity.AdminLayerControlTest', 'promotionRejectsWrongSourceScopeChangedCohortAndUnboundDestinationPayload'),
        ('io.syn443.identity.AdminLayerControlTest', 'guardedPromotionDraftOwnsExactReviewedBodyAndReconcilesAcrossProtocolVersions'),
        ('io.syn443.identity.AdminLayerControlTest', 'inventoryHistoryAndDraftsRetainGoShapedProvenanceAndExactRawParents'),
        ('io.syn443.identity.AdminLayerControlTest', 'oneDeviceOverrideKeepsRawEscapesFractionExponentsParentsAndPermissionsUntouched'),
        ('io.syn443.identity.AdminLayerControlTest', 'deviceHelpersDistinguishDeletionInheritanceAndExplicitBoundNewLocalLayer'),
        ('io.syn443.identity.AdminLayerControlTest', 'previewPublicationAndPollingBindActorRecipientBaseAndDesiredRevisionExactly'),
        ('io.syn443.identity.AdminLayerControlTest', 'expiredRejectedUnknownAndLegacyJobsNeverMintPublicationOrActivation'),
        ('io.syn443.identity.AdminLayerControlTest', 'substitutedPreviewScopeRecipientTimeAndPurposeCannotEnablePublication'),
        ('io.syn443.identity.AdminLayerControlTest', 'savedCopiesOrderingDiscardReceiptsAndRevisionCasRemainOwned'),
        ('io.syn443.identity.AdminLayerControlTest', 'portableShapesEnforceActualLayerPermissionChangesAndScopeBounds'),
        ('io.syn443.identity.AdminLayerControlTest', 'validFractionalInheritedValuesRetainLexemesAndIntegerMetadataStaysStrict'),
        ('io.syn443.identity.AdminLayerControlTest', 'repliesRejectUnknownNullDuplicateCrossScopeAndInvalidOriginBindings'),
        ('io.syn443.identity.AdminLayerControlTest', 'bodyAndReplyUtf8BoundsDoNotTruncateOrResetStableOperationIdentity'),
        ('io.syn443.identity.AdminLayerControlTest', 'everyFixedOperationRestoresExactAuthenticatedBodyAndOwnedContextWithoutNewAuthority'),
        ('io.syn443.identity.AdminLayerControlTest', 'replayedPreviewAndPublishCanOnlyReconcileOriginalOperationEvenAfterTicketExpiry'),
        ('io.syn443.identity.AdminLayerControlTest', 'replayRejectsBodyContextProposalActorOriginTicketAndUtf8Substitution'),
        ('io.syn443.identity.AdminLayerControlTest', 'actualGoTicketHeaderOrderWorksButMalformedPurposeShapeOrPayloadNeverMintsPreview'),
        ('io.syn443.identity.AdminLayerControlTest', 'wireBoundsAcceptSixtyFourRecipientsTwentyLayersAndExactAggregateChangePermissionLimits'),
        ('io.syn443.identity.AdminLayerControlTest', 'newAssignedDraftCopiesRawAuthoritativeLayersWithoutChangingAnyLayerRevision'),
        ('io.syn443.identity.AdminLayerControlTest', 'preparePrivateDraftBatchesOwnEditsIntoOneLayerRevisionAndSeparateSavedDraftCas'),
        ('io.syn443.identity.AdminLayerControlTest', 'protectedParentPrettyPrintingUsesExactDecimalSemanticsAndRestoresServerRawBytes'),
        ('io.syn443.identity.AdminLayerControlTest', 'preparationRejectsProtectedParentsPermissionsRecipientsAndBaseButAddsEmptyPermissionOwnLayer'),
        ('io.syn443.identity.AdminLayerControlTest', 'acceptedGoLayerWireHashesScenariosAndPortableEditorRequestsConformWithoutParentReencoding'),
        ('io.syn443.identity.AdminLayerControlTest', 'ownedFreshAndRestoredJobOperationsPollWithoutResendingOrReplacingPendingIdentity'),
        ('io.syn443.identity.AdminLayerJsonTest', 'rawSpansKeepWholeObjectsValuesChoiceEscapesAndNumericLexemesExactly'),
        ('io.syn443.identity.AdminLayerJsonTest', 'recursiveBoundsDuplicatesUnicodeAndMalformedNumbersFailBeforeUnboundedTrees'),
        ('io.syn443.identity.AdminLayerJsonTest', 'onlyExplicitInventoryRootOriginMapCanExceedGenericObjectLimits'),
        ('io.syn443.identity.AdminLayerJsonTest', 'exactByteAndMathematicalNodeBoundsCoverTheWholeBoundedJsonTree'),
        ('io.syn443.identity.AdminLayerProtocolTest', 'mutationUsesOnlyCurrentSignedOriginAndExactImmutableBodyWithFreshVerifiedDpop'),
        ('io.syn443.identity.AdminLayerProtocolTest', 'promotionPrepareUsesCurrentAdminProofAndOnlyTheReadAction'),
        ('io.syn443.identity.AdminLayerProtocolTest', 'lostMutationAcknowledgementRequiresExplicitSameBodyRetryAndNewProofWithoutTokenRotation'),
        ('io.syn443.identity.AdminLayerProtocolTest', 'full256KiBPrivateDraftUsesItsScopedProofBoundWithoutRelaxingOtherIdentityRequests'),
        ('io.syn443.identity.AdminLayerProtocolTest', 'layerErrorCodesKeepConflictValidationQuotaAndFreshAuthenticationDistinctWithoutNonceRetry'),
        ('io.syn443.identity.AdminLayerProtocolTest', 'foreignActorOriginConsumedOrExpiredAccessCannotSignOrDispatchALayerOperation'),
        ('io.syn443.identity.AdminLayerProtocolTest', 'revokedTrustOrCancellationDuringSigningAndResponseCannotReturnAReadOrMutationResult'),
        ('io.syn443.identity.AdminLayerProtocolTest', 'malformedOversizedOrStaleLayerRepliesCannotReachCallerOrExtendTheAccessLease'),
        ('io.syn443.identity.AdminLayerOwnershipTest', 'offlineOwnershipOutlivesAccessWithoutIoSigningOrExtendingOriginalSessionLease'),
        ('io.syn443.identity.AdminLayerOwnershipTest', 'ownershipRejectsRemovedExpiredForeignBootClockAndConsumedFamiliesWithoutIo'),
        ('io.syn443.identity.AdminLayerOwnershipTest', 'localSessionContinuityRequiresSameOpenFamilyAndExactScope'),
        ('io.syn443.identity.AdminLayerOwnershipTest', 'ownershipUsesAcceptedTimeFloorAndRefreshPreservesOriginalLeaseAndLogoutFamilyFence'),
        ('io.syn443.identity.AdminLayerOwnershipTest', 'parsedPreviewReviewDeadlineNeverRenewsAndRejectsForeignActorOriginAndReplay'),
        ('io.syn443.identity.AdminIdentityTest', 'initialAuthenticationTimeHonorsBothTrustedWindowEdgesAtExactSecondBoundaries'),
        ('io.syn443.identity.AdminProtocolTest', 'initialIdTokenRejectsMissingMalformedUnsafeAndStaleAuthenticationTimeDespiteFreshIssueTime'),
        ('io.syn443.identity.AdminProtocolTest', 'refreshKeepsOldAuthenticationTimeOptionalWithoutRenewingMfaOrTheOriginalSessionLease'),
        ('io.syn443.identity.AdminProtocolTest', 'catalogReauthenticationRequiresExactBoundedJsonAndNeverRetriesANonceOrWrongCode'),
    ],
    'emulator': [
        ('io.syn443.android.AdminEditorStoreTest', 'explicitEditorCreationOwnsUtf8AndCiphertextWithoutCredentialOrKeyMutation'),
        ('io.syn443.android.AdminEditorStoreTest', 'pendingEnvelopeSurvivesLostAckAndBlocksEditCloseOrReplacementUntilExactResolution'),
        ('io.syn443.android.AdminEditorStoreTest', 'actualConcurrentCasAndForeignOwnersCannotReplaceTheSingleEditor'),
        ('io.syn443.android.AdminEditorStoreTest', 'ownedRecoveryDiscoversFullDurableDraftAndPendingWithoutIdsOrMutation'),
        ('io.syn443.android.AdminEditorStoreTest', 'ownedRecoveryRejectsForeignOrNoncanonicalAccountsBeforeExposingTombstoneState'),
        ('io.syn443.android.AdminEditorStoreTest', 'ownedRecoveryPreservesCorruptFramesAndMissingKeysWithoutResetOrOwnerDisclosure'),
        ('io.syn443.android.AdminEditorStoreTest', 'ownedRecoveryRejectsMainAndBinderBeforeReadingEvenAnInvalidAccount'),
        ('io.syn443.android.AdminEditorStoreTest', 'closedTombstoneAllowsNextOwnerOnlyWithoutPendingAndPreservesRevisionAndAesKey'),
        ('io.syn443.android.AdminEditorStoreTest', 'textEnvelopeAndEncryptedFrameBoundsRejectBeforeAnyPersistentReplacement'),
        ('io.syn443.android.AdminEditorStoreTest', 'authenticatedBinaryGrammarIsClosedBoundedAndNeverParsesProposalAsJson'),
        ('io.syn443.android.AdminEditorStoreTest', 'missingAesOrNamespaceOrOrphanNeverCreatesAFreshEditorAndKnownBackupOnlyRecoversCommit'),
        ('io.syn443.android.AdminEditorStoreTest', 'namespaceBindingThreadGuardsAndTestFactoryCannotExposeOrResetAnotherEditor'),
        ('io.syn443.android.AdminEditorWireTest', 'closedModelRoundTripRetainsEveryFieldLocalRevisionEscapesAndOwnedCollections'),
        ('io.syn443.android.AdminEditorWireTest', 'exactUtf8TransportLimitAndAllCollectionBoundariesRoundTripWithoutTruncation'),
        ('io.syn443.android.AdminEditorWireTest', 'duplicateUnknownNullCoercedAndNestedFieldsNeverProduceAStateSnapshot'),
        ('io.syn443.android.AdminEditorWireTest', 'malformedUtf8SurrogatesEscapesAndWideOrRepeatedCollectionsFailFinitely'),
        ('io.syn443.android.AdminEditorWireTest', 'mainAndBinderCannotSerializeOrParseEvenMalformedOrOversizedInput'),
        ('io.syn443.android.AdminEditorUiTest', 'smallEditorSeparatesLocalSaveServerDraftAndPreviewAndShowsParentProvenance'),
        ('io.syn443.android.AdminEditorUiTest', 'dnsPromotionRequiresAnExplicitParentAndShowsOnlyReadOnlyRecipientProjection'),
        ('io.syn443.android.AdminEditorUiTest', 'expiredOrUnsupportedPromotionShowsNoRecipientProjectionOrDestinationAction'),
        ('io.syn443.android.AdminEditorUiTest', 'reviewedPromotionShowsExplicitDestinationSaveAndReportsItsIndependentOutcome'),
        ('io.syn443.android.AdminEditorUiTest', 'offlineDraftNeedsExplicitSavedRecheckAndOffersNoServerMutation'),
        ('io.syn443.android.AdminEditorUiTest', 'sixtyFourPagesExposeFullRangeWithoutTruncatingOrJoiningProposalOnMain'),
        ('io.syn443.android.AdminEditorUiTest', 'splittingFullPagePreservesUnicodeAndReviewUntilContentChanges'),
        ('io.syn443.android.AdminEditorUiTest', 'fullPageOffersNoLayoutMutationAtCapacityOrWithReadOnlyAccess'),
        ('io.syn443.android.AdminEditorUiTest', 'localEditPermanentlyInvalidatesSameReviewAcrossAcknowledgementAndBusyPhaseUpdates'),
        ('io.syn443.android.AdminEditorUiTest', 'publicationNeedsExplicitRecipientConfirmationAndSendsOriginalBindingOnlyOnce'),
        ('io.syn443.android.AdminEditorUiTest', 'lateConfirmationExpiryAndSameBindingDeadlineExtensionNeverPublish'),
        ('io.syn443.android.AdminEditorUiTest', 'busyAndReadOnlyStatesBlockMutationWhilePhaseAndClockCannotBypassReview'),
        ('io.syn443.android.AdminEditorUiTest', 'reauthenticationRetainsUnacknowledgedDraftAndUnknownErrorsStayFinite'),
        ('io.syn443.android.AdminEditorUiTest', 'uncertainAndConflictRequireExplicitReconciliationAndNeverAutomaticallySend'),
        ('io.syn443.android.AdminEditorUiTest', 'unassignedAndLimitedModesOfferFullPanelWithoutFirstConfigurationOrVpnClaims'),
        ('io.syn443.android.AdminEditorUiTest', 'presentationModelOwnsBoundedPagesAndRejectsInvalidUtf16BeforeRendering'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'deviceRestoreUsesBoundHistoryAndOnlyAnExplicitNewPublication'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'deviceRestoreRefusesHeadDriftAndNeverOverwritesAnExistingOperation'),
        ('io.syn443.android.AdminEditorRouteTest', 'explicitDeviceRestoreRequiresConfirmationAgainstTheDisplayedCard'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'encryptedFirstAssignmentPublishesOneReviewedRecipientFromTheExactSavedDraft'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'initialChoiceRejectsUnlistedChangedEmptyOrUnsupportedServerDrafts'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'initialConfirmationRechecksBodyOwnerTimeRecipientAndNeverRequestsZeroHistory'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'initialPendingAndRecoveredPreviewStayBoundToTheOriginalDeviceAndOperation'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'actualEncryptedEditorCompletesExplicitSavePreviewPublishWithFourRevisionDomainsSeparate'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'promotionReadChecksSavedSourceAndCurrentOwnerWithoutChangingSourceOrPublishing'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'promotionDraftLostAckReplaysOnlyExactPendingWithoutTouchingSourceOrPublishing'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'promotionDraftColdRecoveryAfterSourceEditChecksRecordedGuardWithoutReplaying'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'promotionDraftLookupCannotConfirmAnOlderSavedDestination'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'promotionDraftVersionOneUnknownCannotSeal'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'promotionDraftVersionTwoSealRequiresFreshBoundLookupAndVerifiedNoEffect'),
        ('io.syn443.android.AdminEditorUiTest', 'unknownDestinationDraftRequiresExplicitSealConfirmation'),
        ('io.syn443.android.AdminEditorUiTest', 'destinationDraftSealRejectsUnavailableOrStaleConfirmation'),
        ('io.syn443.android.AdminEditorWireTest', 'promotionSealBindingIsOnlyAcceptedOnAnExactUnknownStatus'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'freshQueuedJobsNeedExplicitPollAndOriginalReviewBindingBeforePublication'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'processRecreationRecoversPendingWithoutSendingAndRestoredReadyRequiresNewPreview'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'uncertainDraftSaveReplaysExactBodyIdAndNeverInventsAJobOrSavedCas'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'invalidLocalTextAndStaleUiCasStayEncryptedWithoutMutationAndSurrogatePagesStayWhole'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'accessRevokedAfterDispatchKeepsDurablePendingAndDoesNotFollowAnotherAuthority'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'compareAndChangedHeadRebaseFailClosedWithoutFlatteningOrDroppingPrivateEdits'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'recoveredPrivateDraftCasRequiresCompleteListAndCheckedGetRatherThanLocalRevisionGuess'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'existingDraftAllowsOnlyLocalSaveOfflineAndReconnectChecksChangedHead'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'offlineOpenNeverCreatesDraftOrReplacesUncertainMutationOrExpiredOwner'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'knownDeniedDraftCannotResumeOfflineUntilServerRevalidatesIt'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'verifiedServerTerminalErrorsResolveExactPendingAndExposeOnlyFiniteUppercaseCodes'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'rollbackAndCorruptEncryptedRecoveryCannotWriteSendOrReplaceTheUnknownOwner'),
        ('io.syn443.android.AdminEditorRouteTest', 'explicitFirstAssignmentOpensOnlyTheSelectedServerDraftWithoutPublishing'),
        ('io.syn443.android.AdminEditorRouteTest', 'routeReadsDeviceAndExplicitlySavesPreviewsAndConfirmsOneBoundPublication'),
        ('io.syn443.android.AdminEditorRouteTest', 'stopRemovalAndHostRecreationClearUnsavedRamWithoutAutomaticEditorCommands'),
        ('io.syn443.android.AdminEditorRouteTest', 'busyPreviewBlocksDuplicatesAndStopCancelsItBeforeLateResultCanReopenEditor'),
        ('io.syn443.android.AdminEditorRouteTest', 'finiteEditorErrorPreservesDisplayAndReauthenticationClearsPrivilegedRamWithoutAutoLogin'),
        ('io.syn443.android.AdminControllerTest', 'catalogFreshAuthenticationChallengeRetiresAdminOwnerWithoutRetryOrDeviceVpnChanges'),
        ('io.syn443.android.AdminControllerTest', 'mailboxLeaseExpiryBeforeDispatchRejectsLateHttpWithoutLazyPollingOrReleasingBlockedOwner'),
        ('io.syn443.android.AdminLoginBrowserTest', 'fixedMaximumAuthenticationAgeRejectsMissingChangedAndDuplicateBrowserParameters'),
    ],
}
if mode in ADMIN_LAYER_EDITOR_REQUIRED:
    assert set(ADMIN_LAYER_EDITOR_REQUIRED[mode]) <= set(identities), "Missing layered editor, durable pending ownership or fresh-authentication outcomes"

# Local comparison is a value projection, never typed settings or publication authority.
ADMIN_LAYER_COMPARISON_REQUIRED = {
    'identity': [
        ('io.syn443.identity.AdminLayerComparisonTest', 'disjointThreeWayMergePreservesCurrentParentsPermissionsAndIndependentRevisionDomains'),
        ('io.syn443.identity.AdminLayerComparisonTest', 'boundExplicitChoicesResolveSamePathConflictsWithoutExposingAnUnresolvedProposal'),
        ('io.syn443.identity.AdminLayerComparisonTest', 'sameResultAndUnchangedLocalChooseCurrentRawWhileModeAndApprovalAreThreeWay'),
        ('io.syn443.identity.AdminLayerComparisonTest', 'projectionAppliesDeletionContainersArraysAndGoLexicalChoiceAndRangeRules'),
        ('io.syn443.identity.AdminLayerComparisonTest', 'projectionEnforcesLockedInheritedLocalPermissionsAndEqualPriorityGroupClaims'),
        ('io.syn443.identity.AdminLayerComparisonTest', 'inconsistentActualEffectiveAndForeignScopeOrParentsAreRejectedBeforeComparison'),
        ('io.syn443.identity.AdminLayerComparisonTest', 'goStringEscapingRawCompactAndInputOutputBoundsRemainClosed'),
        ('io.syn443.identity.AdminLayerComparisonTest', 'inheritanceDeletionAndPrefixConflictsKeepDistinctIntentAndRequireBoundRegionChoice'),
        ('io.syn443.identity.AdminLayerComparisonTest', 'concurrentCrossKindShadowingConflictsWhileIdenticalIntentCanCoexist'),
        ('io.syn443.identity.AdminLayerComparisonTest', 'newCurrentPermissionsCanBlockMergedIntentWithoutBecomingAClientGrant'),
        ('io.syn443.identity.AdminLayerComparisonTest', 'projectionDocumentsMatchAcceptedGo55ScenariosWithoutChangingTheGoldenResource'),
        ('io.syn443.identity.AdminLayerComparisonTest', 'preparedReviewDiffAndConfigurationFactBindingRemainValuesWithoutCasOrLeaseAuthority'),
        ('io.syn443.identity.AdminLayerComparisonTest', 'allAcceptedGoProjectionOutcomesChosenRebaseProjectionsAndGridHashesConform'),
        ('io.syn443.identity.AdminLayerComparisonTest', 'computedSixteenKeyLeafPathsAllow1040WhileMutationPathsRemain512'),
    ],
    'emulator': [
        ('io.syn443.android.AdminEditorCoordinatorTest', 'comparisonMetadataDetailsAndResolutionBindingsPrecedeExplicitLocalOnlyApply'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'comparisonApplyRechecksFreshHeadSavedDraftCasAndActualEncryptedRecord'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'normalPreviewRetainsReadOnlySameProposalDiffWithoutRenewingOriginalDeadline'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'comparisonBoundsAndBootOrAccountLossNeverExposeStaleDetailsOrChangeEncryptedDraft'),
        ('io.syn443.android.AdminEditorCoordinatorTest', 'comparisonDetailsAreExplicitBoundedPagesAndNeverReturnAnotherRowOrSection'),
        ('io.syn443.android.AdminComparisonUiTest', 'pagedConflictsAndDiffEmitOnlyExplicitBoundPageAndSideRequests'),
        ('io.syn443.android.AdminComparisonUiTest', 'resolvableChoicesUseLatestRowAndNeverApplyOrSelectAutomatically'),
        ('io.syn443.android.AdminComparisonUiTest', 'detailViewerExposesOnlyOneExplicitValueOrOriginChunkWithBoundedPaging'),
        ('io.syn443.android.AdminComparisonUiTest', 'localApplyRequiresReadyAndOneExplicitConfirmationWithoutPublicationOrAutomaticReplay'),
        ('io.syn443.android.AdminComparisonUiTest', 'changedResolutionBindingRevisionDeviceAndBusyCannotConfirmAnOldSnapshot'),
        ('io.syn443.android.AdminComparisonUiTest', 'readOnlyDiffKeepsExplicitPagingAndLineageButHidesEveryChoiceAndApply'),
        ('io.syn443.android.AdminComparisonUiTest', 'modelBoundsCopySummariesAndRejectInvalidIdsUnicodeScopesAndHiddenRawLabels'),
        ('io.syn443.android.AdminComparisonWireTest', 'closedComparisonFrameRoundTripsOwnedRowsHeadersAndOneDetail'),
        ('io.syn443.android.AdminComparisonWireTest', 'exact64KiBWhitespaceAndNullDetailKeepHardFrameBounds'),
        ('io.syn443.android.AdminComparisonWireTest', 'closedFrameRejectsDuplicateEscapedKeysTypesAndIntegersBeforeNarrowing'),
        ('io.syn443.android.AdminComparisonWireTest', 'detailCanonicalEncodingUnicodeAndRowRelationsFailClosed'),
        ('io.syn443.android.AdminComparisonWireTest', 'mainAndBinderRejectBeforeAnyComparisonSerializationOrParsing'),
        ('io.syn443.android.AdminComparisonRouteTest', 'conflictLoadResolveDetailAndConfirmedApplyOnlySendBoundLocalRebase'),
        ('io.syn443.android.AdminComparisonRouteTest', 'readOnlyPreviewComparisonRetainsOriginalReviewAndDirtyEditorCannotOpenOldDiff'),
        ('io.syn443.android.AdminComparisonRouteTest', 'busyComparisonStopRapidResumeAndRemovalCannotRestoreLateValues'),
        ('io.syn443.android.AdminComparisonRouteTest', 'staleAndFiniteComparisonErrorsRetainDraftButReauthenticationClearsPrivilegedRam'),
    ],
}
if mode in ADMIN_LAYER_COMPARISON_REQUIRED:
    assert set(ADMIN_LAYER_COMPARISON_REQUIRED[mode]) <= set(identities), "Missing layered comparison, explicit local rebase or original preview lifetime outcomes"

# Operation receipts are body-bound historical observations, never renewed authority.
ADMIN_OPERATION_RECONCILE_REQUIRED = {
    'identity': [
        ("io.syn443.identity.AdminOperationVersionTest", "localTrialPreflightReadsOnlyExactVersionTwoWithoutMutation"),
        ("io.syn443.identity.AdminOperationVersionTest", "localTrialPreflightRejectsMalformedDescriptorsAndNeverReplays"),
        ("io.syn443.identity.AdminOperationVersionTest", "localTrialPreflightFencesSessionClockCancellationAndMfa"),
        ('io.syn443.identity.AdminOperationReconcileTest', 'explicitMutationVersionTwoKeepsEveryDefaultVersionOneByteAndReadBuilderUnchanged'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'versionTwoRestoreAndWrapperPreserveExactBodyContextIdAndReplayOnlyOwnership'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'reconciliationOnlyAcceptsClosedGoStyleOrderingWithoutRelaxingDurableRestoreOrRawHashes'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'versionTwoNeverPromotesReadActionsPollsOrChangedPersistedVersionOneBodies'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'requestCopiesBothBodiesKeepsOnlyFixedRouteAndRejectsForeignExistingScopeOrNoncanonicalActor'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'draftSaveAndDiscardRecordedReceiptsBindExactEffectReferencesWithoutReturningProposal'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'jobReceiptsPreserveOpaqueCurrentAndLegacyStatesAndActualFiniteWorkerErrors'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'versionOneAbsenceRemainsUnknownAndOnlyVersionTwoMayReportAtomicNoEffect'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'prunedResultsKeepRecordedReferencesAndCannotSupplyAJobOrNoEffectShortcut'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'closedReplyRejectsForeignActorActionRequestBodyHashTargetAndEffectSubstitution'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'outcomeAndJobShapesCannotInventReferencesOrHideMissingRecordedJobs'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'receiptIntegersAndObservationBoundsAreExactWithoutRenewingHistoricalSessionTime'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'duplicateCaseUnknownNullMalformedUnicodeAndUnsafeResultNumbersFailClosed'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'htmlEscapedResultExpansionHasScopedFrameRawAndMinimalRepresentationBounds'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'reconciliationFrameOneMiBAndExistingLayerHalfMiBCapsRemainIndependent'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'exactOriginal262KiBBoundProducesBoundedCanonicalOuterBodyWithoutChangingVersion'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'resultTreesKeepObjectArrayAndDepthBoundsBeforeReturningOpaqueRawValues'),
        ('io.syn443.identity.AdminOperationReconcileTest', 'retainedSignedPreviewResultNeverMintsAFreshPreviewOrPublicationAfterReconciliation'),
        ('io.syn443.identity.AdminOperationProtocolTest', 'reconciliationSignsOnlyFixedUriTokenOuterBytesAndExactOwnedOriginal'),
        ('io.syn443.identity.AdminOperationProtocolTest', 'fullOriginalUsesScopedCanonicalProofBoundsWithoutChangingOrdinaryIdentityLimits'),
        ('io.syn443.identity.AdminOperationProtocolTest', 'httpDenialsAndNonceChallengesNeverRetryDispatchOrManufactureAnOperationReceipt'),
        ('io.syn443.identity.AdminOperationProtocolTest', 'changedSignedSourceRootAndAccountDuringSigningOrReplyCannotPublishAReceiptOrClock'),
        ('io.syn443.identity.AdminOperationProtocolTest', 'bootClockAndCancellationFenceSigningDispatchAndCompletedReplies'),
        ('io.syn443.identity.AdminOperationProtocolTest', 'malformedForeignAndUnboundRepliesNeverMintNoEffectOrAdvanceAcceptedTime'),
        ('io.syn443.identity.AdminOperationProtocolTest', 'largeEscapedJobRemainsMetadataAndCannotRenewPreviewActivationOrOrdinaryTransportLimits'),
        ('io.syn443.identity.AdminOperationHttpTest', 'fixedReconcileTlsUsesCapturedRouteAndExactScopedRequestAndReplyBounds'),
        ('io.syn443.identity.AdminOperationHttpTest', 'reconcileTlsRejectsOversizeOriginAndAmbiguousFramingWithoutFallbackDispatch'),
        ('io.syn443.identity.AdminOperationHttpTest', 'cancelledOrInvalidatedTlsReadsRetainActualWorkerOwnershipUntilExit'),
        ('io.syn443.identity.AdminOperationVersionTest', 'protocolVersionReadUsesOnlyCurrentSignedControlOriginAndVerifiableOneShotProof'),
        ('io.syn443.identity.AdminOperationVersionTest', 'optionalPromotionFeatureIsExactAndDoesNotChangeDefaultNegotiation'),
        ('io.syn443.identity.AdminOperationVersionTest', 'oldPromotionProbeDeniedIsUnavailableButMfaAndOrdinaryDenialStayStrict'),
        ('io.syn443.identity.AdminOperationVersionTest', 'guardedDraftDiscoveryIsIndependentAndKeepsExactDeclaredMutationVersion'),
        ('io.syn443.identity.AdminOperationVersionTest', 'localTrialLaunchRequiresItsOwnVersionTwoReadAfterPreflight'),
        ('io.syn443.identity.AdminOperationVersionTest', 'localTrialLaunchRejectsMixedAndMalformedDescriptorsWithoutReplay'),
        ('io.syn443.identity.AdminOperationVersionTest', 'localTrialLaunchFencesSessionClockCancellationAndMfa'),
        ('io.syn443.identity.AdminOperationVersionTest', 'closedVersionReplyRejectsNumbersShapeUtf8AndHeadersWithoutPublishingRejectedClock'),
        ('io.syn443.identity.AdminOperationVersionTest', 'onlyExplicitOldUnsupportedRoutesReturnOneWithoutAuthorityOrClockPromotion'),
        ('io.syn443.identity.AdminOperationVersionTest', 'deniedMfaQuotaTransientMalformedAndNonceRepliesNeverFallbackOrRetry'),
        ('io.syn443.identity.AdminOperationVersionTest', 'sourceRootAccountBootClockAndCancellationFenceBothSidesOfSingleDispatch'),
        ('io.syn443.identity.AdminOperationVersionTest', 'eachNewMutationReadsAgainWithoutCachingOrRewritingAnyStoredVersionOneOperation'),
        ('io.syn443.identity.AdminOperationGoConformanceTest', 'generatedGoCorpusIsRequiredBoundedOwnedAndPinnedToAcceptedSource'),
        ('io.syn443.identity.AdminOperationGoConformanceTest', 'allEightGoOriginalsRetainExactBytesHashesVersionsAndDerivedJobIds'),
        ('io.syn443.identity.AdminOperationGoConformanceTest', 'bothGoReconcileFramesCarryOnlyTheSameOwnedOriginalBytes'),
        ('io.syn443.identity.AdminOperationGoConformanceTest', 'allThirtySixActualGoOutcomesParseWithoutManufacturingLegacyAbsenceOrEffects'),
        ('io.syn443.identity.AdminOperationGoConformanceTest', 'actualGoPreviewSignaturesVerifyAgainstOnlyTheirEphemeralPublicSpki'),
        ('io.syn443.identity.AdminOperationGoConformanceTest', 'retainedGoPreviewAndPublicationMetadataCannotPromoteRestoredAuthority'),
        ('io.syn443.identity.AdminEditorAuthorityTest', 'signedLeaseAndFloorUpdatesKeepEditorOwnerWhileInvalidatingOldLiveSessions'),
        ('io.syn443.identity.AdminEditorAuthorityTest', 'stableEditorAuthorityBindsServiceAnchorOrdinaryProjectionAndCompleteAdminTuple'),
        ('io.syn443.identity.AdminEditorAuthorityTest', 'editorAuthorityDoesNotAlterTheExistingFullDiscoveryOrOauthAuthorityFormula'),
        ('io.syn443.identity.AdminEditorAuthorityTest', 'editorDigestDefaultsAreCompatibleButMalformedStableOrLegacyValuesFailClosed'),
        ('io.syn443.identity.AdminEditorAuthorityTest', 'freshVerifiedAccountsRemainSeparateEvenWhenTheyShareStableServiceAuthority'),
        ('io.syn443.identity.AdminEditorAuthorityTest', 'stableEditorValuesCannotAuthorizeCancelledRemovedOrLoggedOutCredentials'),
        ('io.syn443.identity.BoundedHttpCancellationRaceTest', 'cancelledSocketFailureCannotOvertakeExplicitCancelBeforeFutureCancellation'),
        ('io.syn443.identity.BoundedHttpCancellationRaceTest', 'uncancelledSocketResetKeepsTransportClassificationAndDoesNotInventCancellation'),
        ('io.syn443.identity.BoundedHttpCancellationRaceTest', 'cancelledButUnretiredSocketWorkersRetainBothPermitsAndQueuedCapacity'),
    ],
    'emulator': [
        ('io.syn443.android.AdminPublishDispatchDeadlineTest', 'currentReviewDispatchesOnlyAfterActualEncryptedPendingAndRetainsOrdinaryOwner'),
        ('io.syn443.android.AdminPublishDispatchDeadlineTest', 'originalReviewExpiryAtAdmissionAndBootChangeCannotDispatchFreshPublication'),
        ('io.syn443.android.AdminPublishDispatchDeadlineTest', 'reviewDeadlineAfterActualJournalCommitKeepsExactPendingAndRejectsLateHttpWithoutPolling'),
        ('io.syn443.android.AdminOperationCoordinatorTest', 'unknownVersionTwoKeepsExactEncryptedDebtAndOnlyMatchingLookupArmsExplicitSeal'),
        ('io.syn443.android.AdminOperationCoordinatorTest', 'explicitVersionTwoNoEffectClearsOnlyMatchingDebtThenReadsCurrentHeadAndCompleteDraftState'),
        ('io.syn443.android.AdminOperationCoordinatorTest', 'versionOneUnknownNeverAdvertisesOrSendsSealAndCannotAcceptNoEffect'),
        ('io.syn443.android.AdminOperationCoordinatorTest', 'recordedDraftAcknowledgementPreservesLocalTextAndRequiresFreshHeadDraftReadbackIncludingConflict'),
        ('io.syn443.android.AdminOperationCoordinatorTest', 'recordedQueuedAndRunningRemainExactPendingWithoutAutomaticPollRetryOrPreview'),
        ('io.syn443.android.AdminOperationCoordinatorTest', 'historicalReadyAndLaterPollCannotMintReviewAndRequireExplicitNewPreviewBeforePublish'),
        ('io.syn443.android.AdminOperationCoordinatorTest', 'recordedPublishedAcknowledgesOnlyDesiredHeadWithoutAnotherMutationOrVpnActivation'),
        ('io.syn443.android.AdminOperationCoordinatorTest', 'unavailableLegacyAndRejectedHistoricalResultsNeverTurnUnknownPayloadIntoFreshGrant'),
        ('io.syn443.android.AdminOperationCoordinatorTest', 'cancellationRootBootLeaseAndConcurrentStoreReplacementFenceReceiptsBeforeAndAfterRpc'),
        ('io.syn443.android.AdminOperationCoordinatorTest', 'freshSavePreviewPublishProbeVersionButHistoricalRetryPollAndReconcileKeepOriginalVersionBytes'),
        ('io.syn443.android.AdminOperationUiTest', 'explicitLookupPrecedesSeparateBoundSealConfirmationWithoutPublishing'),
        ('io.syn443.android.AdminOperationUiTest', 'changedPendingOrDocumentAndBusyOrWithdrawnSealCannotDispatchStaleDialog'),
        ('io.syn443.android.AdminOperationUiTest', 'lookupAndNoEffectPresentationRetainUnacknowledgedTextWithoutAutoSave'),
        ('io.syn443.android.AdminOperationUiTest', 'unavailableRecordedResultAndUnknownErrorStayFiniteWithExplicitWebFallback'),
        ('io.syn443.android.AdminOperationUiTest', 'recompositionAndBackNeverAutomaticallyLookupSealRetryOrCreatePublication'),
        ('io.syn443.android.AdminOperationWireTest', 'closedOperationFrameRoundTripsAllOutcomesExactPendingBindingAndOwnedText'),
        ('io.syn443.android.AdminOperationWireTest', 'operationFieldsRejectMissingUnknownDuplicateNoncanonicalAndInvalidSealRelationships'),
        ('io.syn443.android.AdminOperationWireTest', 'operationFrameKeepsHardUtf8LimitAndRejectsMainBinderBeforeParsing'),
        ('io.syn443.android.AdminOperationRouteTest', 'routeLookupThenConfirmedSealCarriesExactPendingDocumentAndCasWithoutPublication'),
        ('io.syn443.android.AdminOperationRouteTest', 'explicitNativeSearchKeepsPrefixAcrossPagesAndForgetsItOnForegroundLoss'),
        ('io.syn443.android.AdminOperationRouteTest', 'explicitUserLookupKeepsOwnerAcrossPagesSearchAndRefreshUntilCleared'),
        ('io.syn443.android.AdminOperationRouteTest', 'userScopeRejectsChangedOwnersAndDenialsAndCancelsLookupAtLogout'),
        ('io.syn443.android.AdminOperationRouteTest', 'resumeAndAlarmAgeTheCardAndEachFilteredRowWithoutNetworkReads'),
        ('io.syn443.android.AdminOperationRouteTest', 'failedCardReadsDropStaleOwnersAndClearDocumentsWhenLocalStatusIsUnavailable'),
        ('io.syn443.android.AdminOperationRouteTest', 'revocationNeedsLiveCardAndFreshConfirmationThenRetiresOnlyThatRegistration'),
        ('io.syn443.android.AdminOperationRouteTest', 'revocationWithoutReceiptRequiresExplicitReadAndNeverRepeatsTheWrite'),
        ('io.syn443.android.AdminOperationRouteTest', 'revocationRechecksExactMembershipAndNeverFallsBackAfterScopeLoss'),
        ('io.syn443.android.AdminOperationRouteTest', 'revocationDropsLateReceiptsAndDoesNotReuseApprovalAfterSessionChange'),
        ('io.syn443.android.AdminOperationRouteTest', 'revocationKeepsTheReceiptWhenTheIssueReportExpiresDuringTheWrite'),
        ('io.syn443.android.AdminOperationRouteTest', 'explicitRegistrationReceiptRetiresTheRevokedCardAndAllowsExactLookupAfterRemoval'),
        ('io.syn443.android.AdminOperationRouteTest', 'registrationLookupChecksUserMembershipAndDiscardsAnAnswerAfterAdminTurnover'),
        ('io.syn443.android.AdminOperationRouteTest', 'onlyExplicitReadsCanShowTheSameDiagnosticWindowToTheSameCardAndSession'),
        ('io.syn443.android.AdminOperationRouteTest', 'delayedRuntimeCannotRestoreExpiredReportsOrDiscardAnIndependentEditor'),
        ('io.syn443.android.AdminOperationRouteTest', 'favoritesOpenExactDeviceAcrossPagesAndClearOnStop'),
        ('io.syn443.android.AdminOperationRouteTest', 'favoritesRejectPrefixNeighboursAndRevokedAccess'),
        ('io.syn443.android.AdminOperationRouteTest', 'favoritesRejectBusyForeignAndOverLimitChanges'),
        ('io.syn443.android.AdminOperationRouteTest', 'favoritesRejectLateAccountChange'),
        ('io.syn443.android.AdminOperationRouteTest', 'busyLookupStopAndRapidResumeDropLateSealPermissionWithoutAutomaticReplay'),
        ('io.syn443.android.AdminOperationRouteTest', 'failedLookupRetainsLocalTextAndWebFallbackWhileReauthenticationClearsOnlyUiRam'),
        ('io.syn443.android.AdminOperationRouteTest', 'browserAndServicePanelDropLateRepliesAcrossPauseAndResume'),
        ('io.syn443.android.AdminOperationRouteTest', 'browserResumeWithoutStopRefreshesOnlyPendingLogin'),
        ('io.syn443.android.AdminOperationRouteTest', 'retiredServiceRequiresAnExplicitReturnInsteadOfRetryingLogin'),
        ('io.syn443.android.AdminOperationRouteTest', 'inventoryWithdrawalDiscardsDetailsAndShortcutsWithoutSigningOut'),
        ('io.syn443.android.AdminEditorOwnerMigrationTest', 'exactCurrentLegacyMigrationPreservesPendingBytesCasAndExistingAesKey'),
        ('io.syn443.android.AdminEditorOwnerMigrationTest', 'stableRecoveryAndClosedTombstonesStayReadOnlyUntilAnExplicitNewCreate'),
        ('io.syn443.android.AdminEditorOwnerMigrationTest', 'unknownPastFloorsForeignActorsAndMissingCurrentProofNeverRebindOrExposePending'),
        ('io.syn443.android.AdminEditorOwnerMigrationTest', 'concurrentRecoveryMigratesOnceAndOldSnapshotsCannotResolveTheNewOwner'),
        ('io.syn443.android.AdminEditorOwnerMigrationTest', 'migrationRejectsWrongThreadsCounterExhaustionCorruptionAndLostAesWithoutReset'),
    ],
}
if mode in ADMIN_OPERATION_RECONCILE_REQUIRED:
    assert set(ADMIN_OPERATION_RECONCILE_REQUIRED[mode]) <= set(identities), "Missing exact operation outcome, deadline, stable editor ownership or explicit presentation outcomes"

if mode == 'jvm':
    assert ('io.syn443.decision.PathStabilityHistoryTest',
            'threeAttributedFailuresAmongFiveRequireThreeFreshSuccessesForRecovery') in identities, "Missing route stability recovery evidence"
    assert ('io.syn443.decision.PathStabilityHistoryTest',
            'selectedAssessmentRequiresItsExactSuccessAndAgesWithoutChangingLiveEvidence') in identities, "Missing selected route stability snapshot evidence"
    assert ('io.syn443.decision.PathStabilityHistoryTest',
            'advisoryResetKeepsOtherPathsAndRejectsLateOrReplayedEvidence') in identities, "Missing exact path stability reset evidence"

if mode == 'identity':
    for case in (
        'exactOnlineBodyAndReceiptNeedSeparateConfirmationAndConsumeOnce',
        'ownerAssignmentScopeBootOrFreshnessLossCannotApplyOrStrandReplacement',
        'foreignExpiredOrMalformedReceiptsAndMfaDenialsCannotRetry',
    ):
        assert ('io.syn443.identity.RouteAdvisoryResetTest', case) in identities, "Missing exact one-shot advisory reset authorization evidence"

if mode == 'emulator':
    for case in (
        ('io.syn443.android.AdminAdvisoryResetUiTest', 'explicitLocalPathConfirmationShowsDenialWithoutRetryOrSuccess'),
        ('io.syn443.android.AdminAdvisoryResetUiTest', 'pauseClosesForegroundPipeAndCannotSurfaceLateAdvisoryConfirmation'),
        ('io.syn443.android.AdminAdvisoryResetUiTest', 'foregroundCloseDuringReceiptVerificationBlocksTheSynchronousEffect'),
        ('io.syn443.android.ManagedAdaptiveRoutesTest', 'advisoryResetRechecksLiveNativeSelectionAndLeaseWithoutDispatch'),
    ):
        assert case in identities, "Missing exact administrator advisory reset evidence"

ADAPTIVE_SEARCH_REQUIRED = [
    ('io.syn443.android.RouteSearchStatusTest', 'mixedOptionalAndManualChecksLeaveTheFirstSlotForAdaptiveRecovery'),
    ('io.syn443.android.RouteSearchStatusTest', 'mixedRequiredCheckPrecedesExplorationWithoutLosingTheAdaptiveCandidate'),
    ('io.syn443.android.RouteSearchStatusTest', 'mixedStaticTurnYieldsToAdaptiveManualWorkAndCanUseAnEmptyFrontierPage'),
    ('io.syn443.android.IngressDependencyProjectionTest', 'immutableCooldownHonorsExactExpiryClockAndNumericBounds'),
    ('io.syn443.android.IngressDependencyProjectionTest', 'localProjectionRejectsUnknownFieldsReasonsAndCoercedNumbersWithoutWalkingThem'),
    ('io.syn443.android.ManagedAdaptiveRoutesTest', 'actualIngressFailureProjectionRequiresLocalOptInAndNeverRenewsItsDeadline'),
    ('io.syn443.android.ManagedAdaptiveRoutesTest', 'genericMalformedOrExpiredFailureCannotPublishAnIngressDependency'),
    ('io.syn443.android.RouteSearchStatusTest', 'onlyFreshSelectedRoutesShowPassiveStabilityForTheirCurrentOwner'),
    ('io.syn443.android.RouteSearchStatusTest', 'ingressDependencyProjectionRequiresOptInCurrentScopeAndUnexpiredClock'),
    ('io.syn443.android.RouteSearchStatusTest', 'ingressDependencyScreenIsPassiveAndDropsUnknownOrExpiredDetails'),
    ('io.syn443.android.ManagedAdaptiveRoutesFairnessTest', 'signedMandatoryIncumbentPrecedesAnotherGroupsOptionalTurnWithoutExtraStarts'),
    ('io.syn443.android.ManagedAdaptiveRoutesTest', 'emptyReservePageKeepsIncumbentFreshAndResumesFromItsCursor'),
    ('io.syn443.android.ManagedAdaptiveRoutesTest', 'lowerLatencyThroughAnExtraProxyDoesNotDisplaceAHealthySharedExit'),
    ('io.syn443.android.ManagedAdaptiveRoutesTest', 'threeAttributedFailuresLetAStableSlowerReserveReplaceTheRecoveredIncumbent'),
    ('io.syn443.android.ManagedAdaptiveRoutesFairnessTest', 'sparseRecoveryFindsTheLastEligibleHopWithoutForceOrExtraNetworkProbes'),
    ('io.syn443.android.RouteSearchStatusTest', 'singleRouteControlKeepsItsRowAndRejectsAReplacedNetworkOrConfiguration'),
    ('io.syn443.android.ManagedAdaptiveSearchStatusTest', 'onlyFreshSelectedAcknowledgementChangesSearchingToVerified'),
    ('io.syn443.android.ManagedAdaptiveSearchStatusTest', 'minuteBudgetWaitRetainsContinuationWithoutInventingNoCandidateVerdict'),
    ('io.syn443.android.ManagedAdaptiveSearchStatusTest', 'cpuYieldAndExhaustedMetadataDoNotHideAnIndependentlyVerifiedGroup'),
    ('io.syn443.android.ManagedAdaptiveSearchStatusTest', 'nativeEpochScopeAndPolicyRebindCannotBorrowAnOldVerifiedProjection'),
    ('io.syn443.android.ManagedAdaptiveSearchStatusTest', 'expiredLeaseAndBackwardClockRetireStatusWithoutErasingAdmissions'),
    ('io.syn443.android.ManagedAdaptiveSearchStatusTest', 'sixteenGroupProjectionIsClosedBoundedAndFailuresStayGroupLocal'),
    ('io.syn443.android.RouteSearchStatusTest', 'lifecycleRevisionMustMatchBeforeReportingVerifiedAdaptiveRoute'),
    ('io.syn443.android.RouteSearchStatusTest', 'mixedChecksRequireIndependentCurrentReceiptsAndDropOldModeWork'),
    ('io.syn443.android.RouteSearchStatusTest', 'verifiedProjectionJoinsExactExistingTtlScopeReadinessAndFutureSampleGuards'),
    ('io.syn443.android.RouteSearchStatusTest', 'diagnosticProjectionCannotAuthorizeRequiredReadinessOrActivation'),
    ('io.syn443.android.RouteSearchStatusTest', 'failedOrExpiredPathAndAbsentLatencyHaveDistinctLabels'),
    ('io.syn443.android.RouteSearchStatusTest', 'activeAdaptiveRouteShowsOnlyComparableConfirmedApplicationTimings'),
    ('io.syn443.android.RouteSearchStatusTest', 'copiedSixteenGroupProjectionRejectsOverflowForeignScopeAndClearsOnInvalidate'),
    ('io.syn443.android.RouteSearchStatusTest', 'finiteSearchLabelsNeverClaimNoRoutesAndRecompositionDispatchesNothing'),
]
if mode=="emulator":
    assert set(ADAPTIVE_SEARCH_REQUIRED) <= set(identities), "Missing exact bounded adaptive search diagnostic outcomes"

CHECK_PLAN_REQUIRED = {'policy': [('io.syn443.policy.RouteCheckProfileTest', 'confirmedCountryRequiresAPassedCountryLeafAndOneUnambiguousClass'),
            ('io.syn443.policy.RouteCheckProfileTest', 'conditionSummaryPreservesMandatoryGatesAndOrderedBoundedPredicates'),
            ('io.syn443.policy.RouteCheckProfileTest', 'conditionSummaryContainsOnlyOrdinalsAndCannotMutateOrEvaluateProfile'),
            ('io.syn443.policy.RouteCheckProfileTest',
             'sharedClosedProfilesAcceptNineValidAndRejectAllFortyThreeInvalidVectors'),
            ('io.syn443.policy.RouteCheckProfileTest', 'successfulLeavesSupportExactlyThePositiveCasesInTheSharedTruthTable'),
            ('io.syn443.policy.RouteCheckProfileTest',
             'ownedSortedLeavesAndCompleteWirePreserveOrderedExpressionsWithoutLeakingTargets'),
            ('io.syn443.policy.RouteCheckProfileTest',
             'securityLeavesAreUnconditionalAndPublicIntentRequiresMatchingCountryGate'),
            ('io.syn443.policy.RouteCheckProfileTest', 'sevenNodeDepthFourProgramAndExactIntegerEndpointsStayBounded'),
            ('io.syn443.policy.RouteCheckProfileTest',
             'duplicateDefinitionsReferencesAndUnknownOrUnusedLeavesCannotInflateQuorum'),
            ('io.syn443.policy.RouteCheckProfileTest', 'originalEngineFieldRetainsDuplicateEscapedAndNumericLexemeGuards'),
            ('io.syn443.policy.RouteCheckProfileTest',
             'profileByteCostAndUnsafePrimitiveTargetsFailBeforeRuntimeConstruction'),
            ('io.syn443.policy.RouteCheckProfileTest',
             'legacyOrderedArrayHashAndOpaqueMetadataAreNotConvertedIntoVersionTwo'),
            ('io.syn443.policy.RouteCheckPlanPolicyTest',
             'signedCompositionRequiresExactCapabilityHealthConfigureAndKeyBinding'),
            ('io.syn443.policy.RouteCheckPlanPolicyTest',
             'countryAndIpLeavesKeepIndependentCapabilitiesAndCannotHideInAlternatives'),
            ('io.syn443.policy.RouteCheckPlanPolicyTest',
             'legacySignedBytesRemainOpaqueAndNullDuplicateCaseOrMixedProfileCannotDowngrade'),
            ('io.syn443.policy.RouteCheckPlanPolicyTest', 'assignedReferenceMatchesOnlyExactVerifiedPolicyAndTrustedTime'),
            ('io.syn443.policy.RouteCheckPlanPolicyTest', 'assignedReferenceRejectsExternalTargetsAndLooseWireShapes')],
 'emulator': [('io.syn443.android.RouteCheckPlanTest', 'onlyFreshMatchedCountryEvidenceIsShownForTheCurrentMeasuredPath'),
              ('io.syn443.android.RouteCheckPlanTest', 'currentRuleExplanationKeepsAnyResultsSeparateAndNeverDispatchesOrSurvivesForeignScope'),
              ('io.syn443.android.RouteCheckPlanTest', 'countrySuccessCannotValidateAReportWithAnUnmetRequiredStage'),
              ('io.syn443.android.RouteCheckPlanTest', 'replacementCheckOrNetworkRequiresFreshProofBeforeShowingReadinessOrExit'),
              ('io.syn443.android.RouteCheckPlanTest', 'unsupportedIcmpAndUdpAreRejectedOnAConcreteTcpProxyChain'),
              ('io.syn443.android.RouteCheckPlanTest', 'canceledBatchClearsEarlierSuccessfulLeafOutcomes'),
              ('io.syn443.android.RouteCheckPlanTest',
               'ordinaryRequestOwnsWholeProfileAndNeverFlattensOrBorrowsMutatedInput'),
              ('io.syn443.android.RouteCheckPlanTest',
               'originalDuplicateNumericNullAndMixedProfileFieldsFailBeforeActivation'),
              ('io.syn443.android.RouteCheckPlanTest',
               'concretePathIncludesTerminalDirectButRejectsVariableOverlayCycleAndFailover'),
              ('io.syn443.android.RouteCheckPlanTest',
               'adaptiveCountryMustBeUnconditionalMatchingGateAndWholeProfileReachesNativeRender'),
              ('io.syn443.android.RouteCheckPlanTest', 'leafProjectionIsOwnedRedactedAndScopeBoundWithoutGrantingReadiness'),
              ('io.syn443.android.RouteCheckPlanTest',
               'unknownCancelledAndForeignDiagnosticNeverBecomeFailedProxyOrWorkingRoute'),
              ('io.syn443.android.RouteCheckPlanTest',
               'legacyArraysRemainCompatibleWhenNewEnrollmentsAdvertiseNamedChecks'),
              ('io.syn443.android.RouteCheckPlanTest', 'readOnlyPlanLabelsAreFiniteAndRecompositionDoesNotDispatch'),
              ('io.syn443.android.RouteCheckPlanTest', 'currentFailedCheckShowsOnlyItsOwnFiniteCauseAndClearsWithStaleEvidence'),
              ('io.syn443.android.RouteCheckPlanTest',
               'adaptiveProjectionWaitsForExactSelectedReceiptOwnsValuesAndClearsOnRebind'),
              ('io.syn443.android.RouteCheckPlanTest', 'assignedReferenceMapsOnlyCurrentOpaqueRouteWithoutMutatingHealth'),
              ('io.syn443.android.RouteCheckPlanTest', 'requiredStatusCannotActivateOrRestoreWorkingWithoutApplicationProof'),
              ('io.syn443.android.RouteCheckPlanTest', 'assignedReferenceDeniesAdaptiveLegacyAndUdpOnlySnapshots')]}
if mode in CHECK_PLAN_REQUIRED:
    required = set(CHECK_PLAN_REQUIRED[mode])
    assert len(required) == len(CHECK_PLAN_REQUIRED[mode]) == {'policy': 17, 'emulator': 19}[mode]
    assert required <= set(identities), "Missing exact closed check-plan, policy or passive projection outcomes"
    for classname in {classname for classname, _ in required}:
        folder = "core/policy/src/test/kotlin/io/syn443/policy" if mode == "policy" else "app/src/androidTest/kotlin/io/syn443/android"
        source = (root / folder / (classname.rsplit(".", 1)[1] + ".kt")).read_text(encoding="utf-8")
        methods = re.findall(r"@Test\s+fun\s+(\w+)", source)
        expected = {name for owner, name in required if owner == classname}
        assert len(methods) == len(set(methods)) == len(expected) and set(methods) == expected, "Check-plan test source inventory drift"
if mode == "policy":
    from coverage_evidence import POLICY_CHECK_PLAN_CLASSES, verify_classes
    verify_classes(root/"core/policy/build/reports/jacoco/test/jacocoTestReport.xml", POLICY_CHECK_PLAN_CLASSES)


DURABLE_BUDGET_REQUIRED = {'jvm': [('io.syn443.decision.AdaptiveProbeCheckpointTest',
          'checkpointOwnsEntriesAndExportDoesNotObserveSpendOrExposeHistory'),
         ('io.syn443.decision.AdaptiveProbeCheckpointTest',
          'sameBootRestorationExpiresOnlyActualElapsedDebtAtExactBoundaries'),
         ('io.syn443.decision.AdaptiveProbeCheckpointTest',
          'newBootRetainsSpacingMinuteHourAndRoutineRecoveryReserves'),
         ('io.syn443.decision.AdaptiveProbeCheckpointTest',
          'onlyANewValidBootClearsClockSealWithoutClearingSavedStarts'),
         ('io.syn443.decision.AdaptiveProbeCheckpointTest',
          'malformedCheckpointsRejectImpossibleCountsAgesOrderingAndTime'),
         ('io.syn443.decision.AdaptiveProbeCheckpointTest',
          'sequentialProcessAndRebootCheckpointsNeverReplenishAdmissionDebt'),
         ('io.syn443.decision.AdaptiveProbeCheckpointTest',
          'reservedLatestHandoffPreservesActualSpacingAcrossDelayProcessAndBoot')],
 'emulator': [('io.syn443.android.AdaptiveProbeStoreTest',
               'firstLoadAndAdmissionAreDurableBeforeOneBoundedMainCallback'),
              ('io.syn443.android.AdaptiveProbeStoreTest',
               'trialWaitsOnlyForDurableInitializationWithoutSpendingAnAttempt'),
              ('io.syn443.android.AdaptiveProbeStoreTest',
               'sameBootReopenKeepsSpacingMinuteAndHourDebtAndNewBootCarriesAges'),
              ('io.syn443.android.AdaptiveProbeStoreTest',
               'sameBootRollbackPersistsClockSealAndRebootPreservesReservedDebt'),
              ('io.syn443.android.AdaptiveProbeStoreTest',
               'malformedMissingPartialAndOversizeExistingStateNeverResetAnOwner'),
              ('io.syn443.android.AdaptiveProbeStoreTest',
               'syncDirectoryAndExactReadbackFailuresGrantNothingAndNeverRefundLiveDebt'),
              ('io.syn443.android.AdaptiveProbeStoreTest',
               'blockedSyncRetainsOneActualOwnerAndExpiredHandoffCannotDispatch'),
              ('io.syn443.android.AdaptiveProbeStoreTest',
               'copiedPreviewAndStaleCallerSamplesCannotSealOrReplenishTheWorker'),
              ('io.syn443.android.AdaptiveProbeStoreTest',
               'competingActorsCannotReplaceTheLifetimeFileOwnerOrEraseAnInterruptedStore'),
              ('io.syn443.android.AdaptiveProbeStoreTest',
               'mainAndBinderEntryOnlyScheduleWorkerIoAndLateMainDeliveryKeepsItsOriginalFence'),
              ('io.syn443.android.AdaptiveProbeStoreTest',
               'ordinaryDenialsDoNotWriteAndAFailedClockSealNeverBecomesAProxyFailureOrFreshBudget'),
              ('io.syn443.android.AdaptiveAdmissionCoordinatorTest',
               'asyncGrantNeedsMatchingNativeSelectionBeforeReadiness'),
               ('io.syn443.android.AdaptiveAdmissionCoordinatorTest',
                'manualCancellationRevokesOnlyItsDelayedAdmissionWithoutRefundingIt'),
              ('io.syn443.android.AdaptiveAdmissionCoordinatorTest',
               'busyDeniedAndLateGrantsLeaveCandidateEligibleWithoutCommands'),
              ('io.syn443.android.AdaptiveAdmissionCoordinatorTest',
               'deniedFrontierCandidateKeepsItsPlaceWithoutBlockingAnotherGroup'),
              ('io.syn443.android.AdaptiveAdmissionCoordinatorTest',
               'onlyNativeOutcomeAdvancesFrontierAfterHandoffRefusals'),
              ('io.syn443.android.AdaptiveAdmissionCoordinatorTest',
               'newNetworkScopeRestartsFrontierInsteadOfBorrowingHeldCandidate'),
              ('io.syn443.android.AdaptiveAdmissionCoordinatorTest',
               'networkPolicyAndOwnerRebindsRejectDelayedAdmission'),
              ('io.syn443.android.AdaptiveAdmissionCoordinatorTest',
               'nativeEpochScopeAndReadinessChangesRejectDelayedAdmission'),
              ('io.syn443.android.AdaptiveAdmissionCoordinatorTest',
               'originalAndCurrentLeaseDeadlinesFenceWaitingGrant'),
              ('io.syn443.android.AdaptiveAdmissionCoordinatorTest',
               'externalAuthorityFenceRejectsCompletionWithoutStrandingNextAttempt'),
              ('io.syn443.android.AdaptiveAdmissionCoordinatorTest',
               'deniedHalfOpenAdmissionDoesNotAcquireRetryOwnership'),
              ('io.syn443.android.AdaptiveAdmissionCoordinatorTest',
               'preJniRejectionKeepsHalfOpenFrontierCandidateUntilItsTrialExpires'),
              ('io.syn443.android.AdaptiveAdmissionCoordinatorTest',
               'sixteenGroupsRetainFairProgressRoutineReserveAndHourlyDebtAcrossRebind')]}
if mode in DURABLE_BUDGET_REQUIRED:
    required = set(DURABLE_BUDGET_REQUIRED[mode])
    assert len(required) == len(DURABLE_BUDGET_REQUIRED[mode]) == (7 if mode == "jvm" else 24), "Duplicate durable budget requirement"
    assert required <= set(identities), "Missing exact durable adaptive budget checkpoint or storage outcomes"
    for classname in {classname for classname, _ in required}:
        folder = "core/decision/src/test/kotlin/io/syn443/decision" if mode == "jvm" else "app/src/androidTest/kotlin/io/syn443/android"
        source = (root / folder / (classname.rsplit(".", 1)[1] + ".kt")).read_text(encoding="utf-8")
        methods = re.findall(r"@Test\s+fun\s+(\w+)", source)
        expected = {name for owner, name in required if owner == classname}
        assert len(methods) == len(set(methods)) == len(expected) and set(methods) == expected, "Durable budget test source inventory drift"
if mode == "jvm":
    from coverage_evidence import ADAPTIVE_BUDGET_CLASSES, verify_classes
    verify_classes(root/"core/decision/build/reports/jacoco/test/jacocoTestReport.xml", ADAPTIVE_BUDGET_CLASSES)


OWNER_TRANSITION_REQUIRED = {'jvm': [('io.syn443.decision.RouteHealthOwnerChangeTest',
          'ownerChangeRetractsOnlyPositiveEvidenceWithoutResettingFailureFences'),
         ('io.syn443.decision.RouteHealthOwnerChangeTest',
          'repeatedOwnerChangesPreserveOriginalCooldownAndHalfOpenDebt'),
         ('io.syn443.decision.RouteHealthOwnerChangeTest',
          'foreignContextRollbackAndBoundsNeverEraseCompatibleHistory')],
 'emulator': [('io.syn443.android.AdaptiveOwnerTransitionTest',
               'nativeEpochChangeRetractsReadinessAndUsesRecoveryBeforeRoutineCadence'),
              ('io.syn443.android.AdaptiveOwnerTransitionTest',
               'sameEpochScopeChangeCannotReuseSelectionReceiptOrLatency'),
              ('io.syn443.android.AdaptiveOwnerTransitionTest',
               'oldNativeWorkerRetainsBarrierUntilTypedCurrentIdleReport'),
              ('io.syn443.android.AdaptiveOwnerTransitionTest',
               'foreignAndMalformedReportsCannotReleaseAnOwnerTransition'),
              ('io.syn443.android.AdaptiveOwnerTransitionTest',
               'ownerTransitionTimeoutRetiresWithoutDispatchingAReplacement'),
              ('io.syn443.android.AdaptiveOwnerTransitionTest',
               'ownerChangeKeepsCompatibleNegativeCooldownAndHalfOpenDebt')]}
if mode in OWNER_TRANSITION_REQUIRED:
    required = set(OWNER_TRANSITION_REQUIRED[mode])
    assert len(required) == len(OWNER_TRANSITION_REQUIRED[mode]) == (3 if mode == "jvm" else 6), "Duplicate native owner transition requirement"
    assert required <= set(identities), "Missing exact native owner readiness and compatible health outcomes"
    for classname in {classname for classname, _ in required}:
        folder = "core/decision/src/test/kotlin/io/syn443/decision" if mode == "jvm" else "app/src/androidTest/kotlin/io/syn443/android"
        source = (root / folder / (classname.rsplit(".", 1)[1] + ".kt")).read_text(encoding="utf-8")
        methods = re.findall(r"@Test\s+fun\s+(\w+)", source)
        expected = {name for owner, name in required if owner == classname}
        assert len(methods) == len(set(methods)) == len(expected) and set(methods) == expected, "Native owner transition source inventory drift"
if mode == "jvm":
    from coverage_evidence import OWNER_HEALTH_CLASSES, verify_classes
    verify_classes(root/"core/decision/build/reports/jacoco/test/jacocoTestReport.xml", OWNER_HEALTH_CLASSES)


PATH_CONTINUITY_REQUIRED = {'jvm': [('io.syn443.decision.RouteHealthContinuityTest', 'samePathForkRetainsOnlyNegativeEntriesAndOriginalDeadlines'),
         ('io.syn443.decision.RouteHealthContinuityTest', 'repeatedForksRetainHalfOpenDebtAndRejectOldContextResults'),
         ('io.syn443.decision.RouteHealthContinuityTest',
          'invalidForkContextClockAndCapacityCannotCreateFreshEvidence'),
         ('io.syn443.decision.RouteHealthContinuityTest', 'nonadvancingNetworkEpochCannotResetAttemptOwnership'),
         ('io.syn443.decision.RouteHealthContinuityTest', 'carriedEarlyTrialKeepsItsDeadlineWithoutClaimingASample')],
 'emulator': [('io.syn443.android.AdaptivePathContinuityTest',
               'metadataChangesRetainOpaqueTokenButLossPathAndTransportRotateIt'),
              ('io.syn443.android.AdaptivePathContinuityTest',
               'compatibleMetadataRebindKeepsCooldownWithoutReadinessOrOldNativeProof'),
              ('io.syn443.android.AdaptivePathContinuityTest',
               'repeatedMetadataRebindsNeverExtendCooldownOrHalfOpenDebt'),
              ('io.syn443.android.AdaptivePathContinuityTest', 'changedTokenOwnerModeAndPolicyRejectNegativeCarry'),
              ('io.syn443.android.AdaptivePathContinuityTest', 'cellularQuarantineRequiresFreshWifiProbeAndCommitOnTheSamePath'),
              ('io.syn443.android.AdaptivePathContinuityTest', 'expiredLeaseBootAndClockCannotReviveCarriedHistory'),
              ('io.syn443.android.AdaptivePathContinuityTest',
               'physicalContextRoundTripRequiresFreshAckAndKeepsAdmissionDebt'),
              ('io.syn443.android.AdaptivePathContinuityTest', 'recentWorkingRouteIsRecheckedOnceBeforeResumingColdSearch'),
              ('io.syn443.android.AdaptivePathContinuityTest', 'expiredForeignOrSuspectWorkingPathsCannotLeadTheNewSearch'),
              ('io.syn443.android.AdaptivePathContinuityTest', 'activationRequiresANewProbeWhenAnEarlierSelectionArrivesLate')]}
if mode in PATH_CONTINUITY_REQUIRED:
    required = set(PATH_CONTINUITY_REQUIRED[mode])
    assert len(required) == len(PATH_CONTINUITY_REQUIRED[mode]) == (5 if mode == "jvm" else 10), "Duplicate negative path continuity requirement"
    assert required <= set(identities), "Missing exact compatible negative path continuity outcomes"
    for classname in {classname for classname, _ in required}:
        folder = "core/decision/src/test/kotlin/io/syn443/decision" if mode == "jvm" else "app/src/androidTest/kotlin/io/syn443/android"
        source = (root / folder / (classname.rsplit(".", 1)[1] + ".kt")).read_text(encoding="utf-8")
        methods = re.findall(r"@Test\s+fun\s+(\w+)", source)
        expected = {name for owner, name in required if owner == classname}
        assert len(methods) == len(set(methods)) == len(expected) and set(methods) == expected, "Negative path continuity source inventory drift"

SUPPORT_BUNDLE_REQUIRED = {'io.syn443.android.DiagnosticArchiveTest': ['storedArchiveHasExactNamesCrcManifestHashesAndOwnedInputBytes',
                                             'missingAndErroredComponentsRemainExplicitAndIncomplete',
                                             'duplicateAndTooManyComponentsFailBeforeArchiveCreation',
                                             'componentByteLimitOmitsWholePayloadWithoutTruncatingJson',
                                             'aggregateLimitIsDeterministicAndKeepsOtherComponents',
                                             'allAvailableComponentsAreCompleteOnlyWithNoneReasons',
                                             'truncatedAndProjectionOnlyComponentsNeverClaimComplete',
                                             'namesSizesAndDiagnosticsCannotEscapeOrEchoInputs'],
 'io.syn443.android.DiagnosticProjectionTest': ['knownSnapshotsProjectOnlyFixedPublicFields',
    'internetDnsProjectionExportsOnlyObservedCategories',
                                                'nestedSecretsLabelsTargetsAndFreeTextNeverReachComponents',
                                                'directLogResponseAndEveryArchivedEntryOmitPrivateTransportAndCrashText',
                                                'incorrectBooleanAndNumericTypesStayUnknownRatherThanFalseOrZero',
                                                'eventsKeepOnlyLast64OrderedAllowlistedRecords',
                                                'routeAndCheckCollectionsExposeCountsWithoutIdentifiers',
                                                'overlayProjectionPreservesTypedConnectionsAndKnownModesOnly',
                                                'crashesReprojectOnlyClosedKindsTimesAndStatuses',
                                                'unavailableSourcesAndInvalidVersionsRemainExplicitAndBounded',
                                              'emptyOrUnknownCheckAndOverlaySourcesAreMissingWhileMeasuredZeroIsAvailable'],
 'io.syn443.android.SupportBundleControllerTest': ['eventCutoffIsLocalToOneCollectionAndInvalidInputCannotRevokeTheArchive',
                                                   'encryptedArchiveHasOwnedMetadataAndWholeVerifiedChunkReadback',
                                                   'registeredRefreshArchiveRequiresExplicitCollectionAndLiveExportGrant',
                                                   'cancelledBlockedCollectorRetainsActualSlotAndRejectsLatePublication',
                                                   'grantAndReadyExpiryAndBackwardsClockNeverFreshenAnOldArtifact',
                                                   'grantsAreObjectBoundAndRepeatedReadsNeverReplayCollection',
                                                   'malformedIdsOffsetsAndUnknownJobsNeverReadOrCreateStorage',
                                                   'corruptedTruncatedAndOversizedCiphertextFailBeforeAnyPlaintextChunk',
                                                   'recreatedProcessOwnerCannotReuseAKeyGrantOrOldEncryptedArtifact',
                                                   'foreignFilesAndSymlinkFilesOrDirectoriesArePreservedAndFailClosed',
                                                   'blockedReadKeepsItsSingleSlotAndCancelledVerifiedBytesCannotPublish',
                                                   'failedSourcesAtomicWriteFailuresAndOverLimitComponentsNeverAutoRetry'],
 'io.syn443.android.SupportBundleSourcesTest': ['operatorRenderReturnsOnlyCurrentRedactedConfiguration', 'offlineArchiveContainsOnlyCurrentPhysicalFactsAndTypedPortalReason', 'passiveCaptureLeavesItsSourcesUnchangedAndRunsEachSupplierOnce',
                                                'changedContextRejectsCapturedHealthChecksAndOverlayWithoutRepeatingWork',
                                                'missingOrFailingSourcesBecomePartialWithoutRawExceptionText',
                                                'stateFileReadRejectsOversizeDepthUtf8TrailingAndSymlinkWithoutModifyingFiles',
                                                'readyEngineExportsOnlyAllowlistedCountsAndRenderedDefaults',
                                                'missingStoppedChangedGenerationAndReplacedEngineOmitConfigBytes'],
 'io.syn443.android.DiagnosticBundleUiTest': ['idlePresentationDoesNotCollectOrExportUntilAnExplicitClick',
                                              'readyPartialArchiveShowsCompositionSizeAndSeparateExportAction',
                                              'busyCollectionCannotOverlapOrExportAndCancellationIsExplicit',
                                              'routeCancellationRemainsResponsiveWhilePollingAndRejectsLateReadyReply',
                                              'malformedUnknownOrInconsistentManifestNeverEnablesExportOrEchoesValues',
                                              'delayedDocumentResultAfterRestorationUsesReviewedArtifactAndCancelledPickerNeverReplaysCollection'],
 'io.syn443.android.PassivePolicyDiagnosticTest': ['historicalExportKeepsRealBatchWithoutInventingActivationOrChangingAuthority',
                                                   'expiredRetiredAndBackwardHistoryNeverBecomesCurrentOrGetsANewSampleTime'],
 'io.syn443.android.SupportBundleClientTest': ['blockedCancellationAndDocumentWriteFailureRetainExportOwnershipUntilActualExit'],
 'io.syn443.android.BundleShellConnectionTest': ['onlyOwnerCanReleaseTheSingleExternalCall', 'abandonedConnectionExpiresAndReleasesItsSlot']}
SUPPORT_BUNDLE_EXTERNAL_REQUIRED = ('io.syn443.android.SupportBundleProtocolTest', 'freshProviderCollectExportAndCancelNeverInitializesVpnOrIdentity')
if mode == "emulator":
    required = {(owner, name) for owner, names in SUPPORT_BUNDLE_REQUIRED.items() for name in names}
    required.add(SUPPORT_BUNDLE_EXTERNAL_REQUIRED)
    assert len(required) == 51, "Duplicate support bundle requirement"
    assert required <= set(identities), "Missing exact offline support archive outcomes"
    for owner, expected in SUPPORT_BUNDLE_REQUIRED.items():
        path = root / "app/src/androidTest/kotlin/io/syn443/android" / (owner.rsplit(".", 1)[1] + ".kt")
        methods = re.findall(r"@Test\s+fun\s+(\w+)", path.read_text(encoding="utf-8"))
        assert len(methods) == len(set(methods)) == len(expected) and set(methods) == set(expected), "Support archive test source inventory drift"
    import ast
    smoke = ast.parse((root / "tools/run_support_bundle_smoke.py").read_text(encoding="utf-8"))
    declarations = []
    for node in ast.walk(smoke):
        if isinstance(node, ast.Call):
            fields = {entry.arg: entry.value.value for entry in node.keywords if entry.arg in {"classname", "name"} and isinstance(entry.value, ast.Constant)}
            if set(fields) == {"classname", "name"}: declarations.append((fields["classname"], fields["name"]))
    assert declarations == [SUPPORT_BUNDLE_EXTERNAL_REQUIRED], "Support archive external source inventory drift"


OVERLAY_REPORT_REQUIRED = {
    'io.syn443.android.HandoverContentionTest': {
        'cancelledPeerAndRouteStartsKeepTheirDebtAndLeaveRecoveryCapacity',
    },
    'io.syn443.android.NetBirdProbeEvidenceTest': {
        'echoTotalsCoverAllRetainedPagesAndPartialTail',
        'inconsistentEchoTotalsNeverReplaceVisibleEvidence',
        'visibleOutcomesDoNotExtrapolateBetweenPagesOrChunks',
        'malformedOrRetiredJobsNeverPublishCurrentReplyTotals',
        'finishTimeBelongsToTheJobAndRequiresOrderedPlausibleTimestamps',
        'screenSeparatesHistoricalResultsFromCurrentPageWithoutRequests',
    },
    'io.syn443.android.NetBirdReportTest': {
        'peerServiceRequiresScopedFreshTerminalEvidence',
        'peerServiceWithdrawsOnNetworkLossAndInvalidMetadata',
        'assignedResourceChecksRequireOrderedOutcomesMatchingTheFreshRoute',
        'assignedResourceChecksRejectMalformedRowsAndUnknownMethods',
        'selectedVlessLeafNeedsFreshActiveAndConsistentConnectionEvidence',
        'selectedProxyAndObservedTcpPathRemainIndependent',
        'tcpPathRejectsMalformedOrInconsistentSocketEvidence',
        'tcpPathAndSelectionRespectUtf8ByteBoundaries',
        'unknownConnectionFieldsNeverBecomeDisconnectedZeroPeersOrVless',
        'knownAndLegacySnapshotsRetainExplicitConnectionAndProxyLabels',
        'pagedPeerCountsDistinguishDisplayedRetainedAndOmittedRows',
        'completedPartialCancelledAndUnknownCoverageNeverClaimAllChecked',
        'malformedPagesFieldsUtf8AndOverLimitPayloadsFailBounded',
    },
    'io.syn443.android.NetBirdPagingUiTest': {
        'recentEchoSummarySurvivesPagingAndExpiresWithoutANewRequest',
        'peerServiceExpiresIndependentlyOfEchoAndRouteChecks',
        'multipleAssignedResourcesShowOnlyCurrentNumberedChecksWithoutCommands',
        'onlyCurrentViewResponseCompletesPendingPageWithoutExtraCommands',
        'peerAndDiagnosticPagingControlsRespectBoundsAndOutstandingRequests',
        'latePageReceiptsStayWithTheirSectionRequestAndOwner',
        'peerStartRequiresStrictDisplayedNetworkOwner',
        'slowPeerStartHasOneSlotAndNeverBlocksCancellation',
        'fastPeerCompletionRetiresPendingStartAndLateAcknowledgement',
    },
    'io.syn443.android.PeerStartGateTest': {
        'acceptsOnlyTheDisplayedOwnerOrCurrentShellSnapshot',
        'handlerBacklogCannotGrowAndFailedDispatchReleasesItsSlot',
        'peerSnapshotMustBeActiveForThisNetworkAndHaveNoRunningDiagnostic',
        'rechecksPendingOwnerAtHandlerReceiptAndHostClaim',
        'requiredWorkCancelsQueuedStartWithoutRestoringItsCharge',
        'hostCanClaimOnlyOneTimelyGrantAndLateWorkCannotDisplaceItsSuccessor',
        'startHasAnAbsoluteTwoSecondLimitAndCannotSpendRecoveryCapacity',
    },
    'io.syn443.android.NetBirdViewBridgeTest': {
        'nativeViewBridgeExistsAndInactiveQueryStartsNoEngineOrProbe',
        'viewSlotsDeliverOnlyCurrentCachedPagesWithoutAnExtraHeartbeat',
        'viewSlotsReleaseAfterRejectedDispatchOrReadFailure',
        'newNetworkReplacesOnlyRetiredPeerPage',
        'newNetworkReplacesOnlyRetiredDiagnosticPage',
    },
}
if mode == "emulator":
    required = {(owner, name) for owner, names in OVERLAY_REPORT_REQUIRED.items() for name in names}
    assert len(required) == 41 and required <= set(identities), "Missing exact NetBird report outcomes"
    for classname, expected in OVERLAY_REPORT_REQUIRED.items():
        source = (root / "app/src/androidTest/kotlin/io/syn443/android" / (classname.rsplit(".", 1)[1] + ".kt")).read_text(encoding="utf-8")
        methods = re.findall(r"@Test\s+fun\s+(\w+)", source)
        assert len(methods) == len(set(methods)) == len(expected) and set(methods) == expected, "NetBird report source inventory drift"

PACKAGED_CHAIN_REQUIRED = {
    ("io.syn443.android.PackagedProxyChainTest", "packagedHttpEntryCarriesVlessToBannerTarget"),
    ("io.syn443.android.PackagedProxyChainTest", "refusedHttpEntryNeverFallsBackToVlessOrTarget"),
    ("io.syn443.android.PackagedProxyChainTest", "refusedTcpConnectionReportsItsCauseWithoutEndpointDetails"),
    ("io.syn443.android.PackagedProxyChainTest", "packagedHTTPSStatusChecksExactResponseAndRequiresTLS"),
    ("io.syn443.android.PackagedProxyChainTest", "packagedXhttpStreamOneCarriesVlessOverTlsHttp2AndRejectsWrongName"),
}
if mode == "emulator":
    assert PACKAGED_CHAIN_REQUIRED <= set(identities), "Missing packaged proxy chain outcomes"
    assert ("io.syn443.android.RouteSnapshotTest", "currentFailedProbeOnlyShowsKnownCauseForItsStage") in identities
    assert ("io.syn443.android.RouteFailureLabelTest", "routeScreenExplainsEachFailureAndClearsItAfterRecovery") in identities
    assert ("io.syn443.android.LoginControllerTest", "foregroundPollRenewsExpiredCommittedPolicyWithoutStartingVpnOrChangingIdentity") in identities

if mode == "emulator":
    assert {
        ("io.syn443.android.LoginControllerTest", "explicitConnectWaitsForTheCurrentCommittedPermitAndCompletesOnce"),
        ("io.syn443.android.LoginControllerTest", "cancelledConnectRejectsAResultThatArrivesFromAnAlreadyRunningRenewal"),
        ("io.syn443.android.LoginControllerTest", "explicitConnectJoinsAnAlreadyRunningCachedSessionRefresh"),
        ("io.syn443.android.LoginControllerTest", "cachedSessionRefreshRetriesItsOriginalRequestWithoutRevivingACancelledTap"),
        ("io.syn443.android.LoginControllerTest", "refreshingInitialProvisioningCannotBorrowAnExplicitConnectOrCachedRetry"),
        ("io.syn443.android.LoginControllerTest", "cachedSessionRefreshDenialInvalidatesTheWaitingConnect"),
        ("io.syn443.android.LoginControllerTest", "foregroundRetriesLostRefreshWithALivePolicyBeforeTheReplayWindowCloses"),
        ("io.syn443.android.LoginControllerTest", "foregroundRetriesTemporaryRefreshOutageBeforeTheReplayDeadline"),
        ("io.syn443.android.LoginControllerTest", "runningTunnelRetriesTemporaryRefreshOutageWithoutReenrollment"),
        ("io.syn443.android.LoginControllerTest", "runningTunnelRetriesLostRefreshWithoutWaitingForPolicyExpiry"),
        ("io.syn443.android.LoginControllerTest", "interruptedRefreshExpirySurvivesRestartWithoutExtendingPolicyOrRepeatingEnrollment"),
        ("io.syn443.android.LoginControllerTest", "interruptedRefreshServerDenialCannotRestoreALiveSignedLeaseAfterRestart"),
        ("io.syn443.android.LoginControllerTest", "waitingConnectRejectsExpiredReceiptsNewVpnGenerationsAndPolicyDenial"),
        ("io.syn443.android.LoginControllerTest", "waitingConnectCannotStartOnAValidatedCandidateBeforeAnActivePermitExists"),
        ("io.syn443.android.VpnPrimaryActionTest", "waitingPolicyConnectShowsCancelInTheAppAndTileWhileVpnRemainsOff"),
        ("io.syn443.android.VpnPrimaryActionTest", "staleConsentResultCannotLaunchAfterStopOrReplacementIntent"),
        ("io.syn443.android.VpnPrimaryActionTest", "vpnConsentDispatchesOnceWithoutWaitingForAStatusPoll"),
        ("io.syn443.android.VpnPrimaryActionTest", "vpnConsentDropsDeniedLockedOrAbandonedResultsUntilAnotherTap"),
        ("io.syn443.android.VpnPrimaryActionTest", "vpnConsentRestoresTheOpenDialogButNeverReplaysAnApproval"),
        ("io.syn443.android.VpnPrimaryActionTest", "lateMarkerDenialCannotFenceStopOrItsReplacementConnect"),
        ("io.syn443.android.VpnPrimaryActionTest", "foregroundStartDenialOnlyRequestsActionForItsCurrentGeneration"),
        ("io.syn443.android.LoginControllerTest", "firstServiceTunnelRechecksTheAcceptedPermitAndPreservesSystemIsolation"),
    } <= set(identities), "Missing explicit connection renewal outcomes"

JOURNAL_REQUIRED = {
    "observability": {
        "io.syn443.observability.StructuredEventTest": (
            "knownLifecycleInputsProduceClosedChannelsAndGenerationStamps",
            "unknownPhasesAndSecretBearingCodesCannotBeRetained",
            "correlationStorageAndReturnedBytesHaveNoMutableAliases",
            "eventClockSequenceAndGenerationBoundsAreChecked",
            "finiteEngineSignalsRemainDistinctAndPulseIsNotAnEvent",
            "managedDecisionFieldsRequireExactCodeAndPairedKnownRevision",
            "registeredRefreshEventsHaveNoIdentityOrLifecycleGeneration",
        ),
        "io.syn443.observability.JournalRetentionTest": (
            "sameBootExpiryUsesElapsedAndHonoursExactSevenDayBoundary",
            "rebootNeverComparesElapsedAcrossDifferentBootsWithNewEpoch",
            "rollbackFutureAndMissingFloorPreserveWitnessesAndDenyReadOrAppend",
            "capacityEvictsOldestOwnedSegmentsIncludingPendingWholeFrameAndSlot",
            "invalidDuplicateUnorderedAndOverflowMetadataProducesNoDeletionPlan",
            "retentionPlansAreOwnedAndRepeatedPlanningCannotExtendOriginalAge",
        ),
    },
    "emulator": {
        "io.syn443.android.StructuredJournalCodecTest": (
            "typedLifecycleAndEngineFramesRoundTripWithoutMutableOrFreeTextAliases",
            "malformedDuplicateUnknownDeepAndSecretBearingFramesNeverExport",
            "registeredRefreshArchiveContainsOnlyClosedLocalEvidence",
            "exactFrameRowNumericAndWholeFrameBoundariesRemainClosed",
        ),
        "io.syn443.android.JournalWriterTest": (
            "blockedWriterBoundsQueueAndRetainsActualOwnershipUntilExit",
            "writerFailureOrRejectedDispatchLatchesWithoutRetryOrProducerFailure",
            "batchingPreservesOriginalTimesCorrelationSequenceAndMinimumWriteSpacing",
        ),
        "io.syn443.android.JournalCipherStoreTest": (
            "historicalSliceUsesLatestClockFenceWithinEightReads",
            "historicalSliceIncludesOnlyCommittedFrames",
            "emptyHistoricalSliceCannotFallBackToCurrentEvents",
            "historicalSliceRejectsRollbackExpiryAndDamagedFloor",
            "historicalSliceRejectsConcurrentPublication",
            "deniedLoginHistorySurvivesRecreationAndPreservesCurrentVpnState",
            "passiveSnapshotIsEncryptedOnDiskReadOnlyAndWorksAcrossStoreRecreation",
            "registeredRefreshUsesEncryptedBoundedSameBootRetention",
            "expiredFloorSurvivesFailedReplacementAndRejectsRollbackAfterRecreation",
            "passiveReadOverlappingNewCommittedFloorCannotPublishOldHistory",
            "renamedOrDamagedCiphertextAndForeignEntriesFailClosedWithoutCleanup",
            "readBudgetReportsPartialAndNewBootNeverReexportsPreviousEpoch",
            "archiveUsesStructuredHistoryWithoutReadingOrRewritingItAgain",
        ),
    },
}
if mode in JOURNAL_REQUIRED:
    inventory = JOURNAL_REQUIRED[mode]
    actual = {(owner, name) for owner, methods in inventory.items() for name in methods}
    assert len(actual) == {"observability": 13, "emulator": 20}[mode] and len(identities) >= minimum + len(actual)
    assert actual <= set(identities), "Missing exact structured journal outcomes"
    prefix = root / ("app/src/androidTest/kotlin" if mode == "emulator" else "core/observability/src/test/kotlin")
    for classname, expected in inventory.items():
        path = prefix / (classname.replace(".", "/") + ".kt")
        methods = re.findall(r"@Test\s+fun\s+(\w+)", path.read_text(encoding="utf-8"))
        assert len(methods) == len(set(methods)) == len(expected) and set(methods) == set(expected), "Structured journal test source inventory drift"

if mode == "emulator":
    operator_read = {("io.syn443.android.OperatorReadConsentTest", method) for method in (
        "shellCanReadOnlyDuringAnExplicitLocalDiagnosticsGrant",
        "monotonicReadWindowEndsAtItsDeadlineAndRejectsAnImpossibleClock",
        "routeHealthProjectionPreservesOrdinalFreshnessAndDropsPrivateFields",
        "stabilityProjectionRequiresExplicitOptInFreshEvidenceAndClosedFields",
        "grantedRouteProjectionIncludesOnlyFiniteDependencyFieldsAndLeavesOtherExportsClosed",
    )}
    operator_read.add(("io.syn443.android.TransportPathsTest", "engineRejectsManagementListenersAndRendersOnlyTun"))
    assert operator_read <= set(identities), "Missing ordinary operator read consent, deadline or management boundary evidence"
    route_history = {("io.syn443.android.RouteFailureHistoryTest", method) for method in (
        "oldWriteCannotPublishAfterClearOrOverwriteANewOwner",
        "expiredRevokedOrReversedSamplesNeverEnterTheHistoryQueue",
        "sameBootCiphertextRecoversAndExpiresWithoutAffectingOtherOwners",
        "countIsCappedAndCorruptOrRolledBackRecordsStayUnavailable",
        "clockAnchorsTheSampleRatherThanTheConfirmationAndHonorsTheSignedWindow",
        "crossBootRequiresNonOverlappingTrustAndNeverRestampsTheObservation",
        "transientReadFailureRetriesOnlyAfterReopeningOrReceivingAnOwnedSample",
        "existingV1CiphertextIsVisibleOnlyInItsOwnBootWithoutEpochInference",
    )}
    route_history.add(("io.syn443.android.VpnPrimaryActionTest", "diagnosticsShowOnlyBoundedAccountRouteHistoryAsHistorical"))
    assert route_history <= set(identities), "Missing bounded historical route failure evidence"

CHAT_PAUSE_REQUIRED = {
    'identity': [
        ('io.syn443.identity.AuthProtocolTest', 'onlyExactChatSendRefusalCanInvalidateSealedUploadIds'),
    ],
    'emulator': [
        ('io.syn443.android.ChatPauseTest', 'explicitRetryAfterUnpublishedSendReusesClientIdsAndReacquiresOnlyExpiredBytes'),
        ('io.syn443.android.ChatPauseTest', 'ambiguousSendRepliesNeverReopenSealedUploadsOrChangeTheBody'),
        ('io.syn443.android.ChatPauseTest', 'explicitPauseSurvivesReopenSkipsPollingAndContinuesOnlyMissingParts'),
        ('io.syn443.android.ChatPauseTest', 'lifecycleCancellationKeepsAutomaticRetryDistinctFromUserPause'),
        ('io.syn443.android.ChatPauseTest', 'sendDispatchWinsLatePauseAndLostResponseReplaysTheExactBodyWithoutBegin'),
        ('io.syn443.android.ChatPauseTest', 'expiredRemoteUploadStopsAutomaticRetriesUntilExplicitReacquisition'),
        ('io.syn443.android.ChatPauseTest', 'stalePauseResumeAndReceiptCannotOwnAReplacementAttempt'),
        ('io.syn443.android.ChatPauseTest', 'discardRollsBackDraftAndChunksAndRejectsAnotherDialogOrGeneration'),
        ('io.syn443.android.ChatPauseUiTest', 'onlyLiveUploadsOfferPauseAndOnlyPausedDraftsOfferContinue'),
    ],
}
if mode in CHAT_PAUSE_REQUIRED:
    assert set(CHAT_PAUSE_REQUIRED[mode]) <= set(identities), "Missing chat pause and resume outcomes"

if mode == "emulator":
    chat_operation_required = {
        "cancelledOperationKeepsAdmissionUntilOwnedChildrenActuallyComplete",
        "immediateCompletionReleasesTheInstalledOwnerWithoutStickingBusy",
        "disposedOwnerCannotClearOrCancelItsReplacementInTheSameScope",
        "committedDraftConsumesComposerButDoesNotSendAfterLifecycleCancellation",
    }
    chat_operation_class = "io.syn443.android.ChatOperationOwnerTest"
    assert {(chat_operation_class, method) for method in chat_operation_required} <= set(identities), "Missing owned chat operation completion outcomes"
    path = root / "app/src/androidTest/kotlin/io/syn443/android/ChatOperationOwnerTest.kt"
    methods = re.findall(r"@Test\s+fun\s+(\w+)", path.read_text(encoding="utf-8"))
    assert len(methods) == len(set(methods)) == len(chat_operation_required) and set(methods) == chat_operation_required, "Chat operation ownership source inventory drift"

if mode == "policy":
    support_status_required = {
        "sharedPermitVectorsBindTheOriginalCommandAndCurrentSessionWithoutVpnPolicy",
        "signatureTypeRootAndCanonicalSubstitutionCannotBecomeAStatusPermit",
        "closedOriginalCommandAndPermitRejectMissingNullUnknownAndUnboundedData",
        "originalCommandIdentifiersAndWholeSecondTtlRespectSharedBoundaries",
        "currentSessionAndWholeTrustedTimeWindowCannotBeBorrowedOrExtended",
        "opaqueCommandBindingsMayRotateTogetherButNeverClaimCurrentAccountAuthority",
    }
    support_status_class = "io.syn443.policy.SupportStatusPermitTest"
    assert {(support_status_class, method) for method in support_status_required} <= set(identities), "Missing closed support status permit outcomes"
    path = root / "core/policy/src/test/kotlin/io/syn443/policy/SupportStatusPermitTest.kt"
    methods = re.findall(r"@Test\s+fun\s+(\w+)", path.read_text(encoding="utf-8"))
    assert len(methods) == len(set(methods)) == len(support_status_required) and set(methods) == support_status_required, "Support status permit source inventory drift"
    support_status_classes = {"io.syn443.policy.VerifiedSupportStatusPermit", "io.syn443.policy.VerifiedSupportStatusPermit.Companion"}
    verify_classes(root / "core/policy/build/reports/jacoco/test/jacocoTestReport.xml", support_status_classes)

if mode == "identity":
    support_status_transport_required = {
        "explicitOfferBindsTheEmptyPostAndVerifiesTheCurrentSessionWithoutVpnPolicy",
        "absentOffersAndMalformedClosedRepliesNeverCreateAnAuthority",
        "signedExpiredOrForeignOffersAndLateOwnerLossCannotBePublished",
        "immutableResultRetriesBindTheExactBytesAndKeepTheOriginalCompletedReceipt",
        "changedMalformedOrUncorrelatedReceiptsCannotConfirmThePreparedResult",
        "ownerRevocationDuringSigningAndSessionOrTimeChangesBlockDispatch",
    }
    owner = "io.syn443.identity.SupportStatusTransportTest"
    assert {(owner, method) for method in support_status_transport_required} <= set(identities), "Missing explicit support status transport outcomes"
    path = root / "core/identity/src/test/kotlin/io/syn443/identity/SupportStatusTransportTest.kt"
    methods = re.findall(r"@Test\s+fun\s+(\w+)", path.read_text(encoding="utf-8"))
    assert len(methods) == len(set(methods)) == len(support_status_transport_required) and set(methods) == support_status_transport_required, "Support status transport source inventory drift"
    wire_method = "supportStatusFenceStopsBothPathsAtBothActualTlsWriteBoundaries"
    assert ("io.syn443.identity.BoundedHttpTest", wire_method) in identities, "Missing both-path actual TLS status write fences"
    methods = re.findall(r"@Test\s+fun\s+(\w+)", (root / "core/identity/src/test/kotlin/io/syn443/identity/BoundedHttpTest.kt").read_text(encoding="utf-8"))
    assert methods.count(wire_method) == 1, "Support status TLS write source root drift"

    reconnect_owner = "io.syn443.identity.SupportReconnectTransportTest"
    reconnect_roots = {
        "reconnectOfferBindsEmptyPostAndAdmitsOnlyTheCurrentDevice",
        "reconnectNoOfferAndMalformedSignedReplyDoNotCreateAnOffer",
        "reconnectResultBindsExactBytesAcrossNonceRetryAndChecksReceipt",
        "reconnectResultRejectsWrongActionDispositionHashAndAcceptanceTime",
        "reconnectOwnerLossDuringSigningOrNonceRetryFencesFurtherWrites",
        "reconnectSessionReplacementAndExpiryAtDispatchOrReadbackFailClosed",
    }
    assert {(reconnect_owner, method) for method in reconnect_roots} <= set(identities), "Missing reconnect transport outcomes"
    reconnect_source = root / "core/identity/src/test/kotlin/io/syn443/identity/SupportReconnectTransportTest.kt"
    found = re.findall(r"@Test\s+fun\s+(\w+)", reconnect_source.read_text(encoding="utf-8"))
    assert len(found) == len(reconnect_roots) and set(found) == reconnect_roots, "Reconnect transport source inventory drift"
    reconnect_wire = "supportReconnectFenceStopsBothPathsAtBothActualTlsWriteBoundaries"
    assert ("io.syn443.identity.BoundedHttpTest", reconnect_wire) in identities, "Missing reconnect TLS outcome"
    assert methods.count(reconnect_wire) == 1, "Reconnect TLS write source root drift"

RECONNECT_SUGGESTION_REQUIRED = {
    "policy": ("io.syn443.policy.SupportReconnectPermitTest", "core/policy/src/test/kotlin/io/syn443/policy/SupportReconnectPermitTest.kt", (
        "sharedReconnectVectorBindsOriginalPurposeSubjectAndCanonicalHashes",
        "statusApprovalOtherRootsAndNoncanonicalSignaturesCannotBecomeReconnectOffers",
        "closedReconnectDocumentsRejectUnknownNullDuplicateAndNumericSubstitutions",
        "reconnectRequiresPositiveAuthorityWholeSecondTtlAndCanonicalIdentifiers",
        "exactCommandAndWholeTrustedIntervalCannotBeBorrowedOrExtended",
    )),
    "emulator": ("io.syn443.android.SupportReconnectDialogTest", "app/src/androidTest/kotlin/io/syn443/android/SupportReconnectDialogTest.kt", (
        "verifiedForegroundSuggestionAcknowledgesOnlyOnceWithClosedResponse",
        "explicitDismissIsDistinctFromPassiveBackDismissal",
        "pauseAndRemovalDiscardWithoutResponsesOrResurrection",
        "expiryAndReplacedSessionBootOrOwnerCannotEmitLateDisposition",
        "offerDecoderRequiresBootstrapAuthorityCurrentSessionAndTrustedTimeWithoutVpnPolicy",
    )),
}
if mode in RECONNECT_SUGGESTION_REQUIRED:
    owner, source, expected = RECONNECT_SUGGESTION_REQUIRED[mode]
    assert {(owner, name) for name in expected} <= set(identities), "Missing informational reconnect outcomes"
    methods = re.findall(r"@Test\s+fun\s+(\w+)", (root / source).read_text(encoding="utf-8"))
    assert len(methods) == len(set(methods)) == len(expected) and set(methods) == set(expected), "Reconnect source inventory drift"
    if mode == "policy":
        from coverage_evidence import verify_classes
        verify_classes(root / "core/policy/build/reports/jacoco/test/jacocoTestReport.xml", {
            "io.syn443.policy.VerifiedSupportReconnectPermit", "io.syn443.policy.VerifiedSupportReconnectPermit.Companion"})

if mode == "emulator":
    chat_video_timeout_required = {
        "io.syn443.android.ChatVideoTimeoutTest": {
            "ownVideoTimeoutWaitsForOwnedCleanupAndBecomesActionableFailure",
            "explicitVideoCancellationRemainsCancellationAfterCleanup",
            "cancellationDuringOwnedTimeoutCleanupStillRemainsCancellation",
            "enclosingVideoTimeoutRemainsCancellationAfterCleanup",
            "successfulVideoBudgetKeepsChildrenAndUnrelatedFailures",
        },
        "io.syn443.android.ChatAttachmentNoticeTest": {
            "composerExplainsLocalStorageFailureAndClearsItForRetry",
            "composerExplainsVideoTimeoutAndClearsItForRetry",
        },
    }
    assert {(owner, method) for owner, names in chat_video_timeout_required.items() for method in names} <= set(identities), "Missing actionable local video timeout or cancellation outcomes"
    for owner, names in chat_video_timeout_required.items():
        path = root / "app/src/androidTest/kotlin" / (owner.replace(".", "/") + ".kt")
        methods = re.findall(r"@Test\s+fun\s+(\w+)", path.read_text(encoding="utf-8"))
        assert len(methods) == len(set(methods)) == len(names) and set(methods) == names, "Chat video timeout source inventory drift"

ASSIGNED_ROUTE_HOST_REQUIRED = {
    "privateCapabilityStartsOnceAndReadsOnlyItsNativeRequest",
    "ownerDeathBeforeAndDuringPreparationCannotStartLateNativeHandle",
    "replayedOldOwnerDeathAndCancelCannotAffectReplacementCapability",
    "foreignUidCannotStartReadOrCancelPrivateCapability",
    "scopeLossBeforeStartAndAfterReadCannotPublishCurrentResult",
    "originalBoottimeDeadlineIsBoundedAndCannotRenewOnReadback",
    "closedProjectionRejectsForeignScopeMalformedAndExtraNativeData",
    "nativeFailureRetiresOnlyItsHandleWithoutAnEngineRestartCallback",
    "actualPrivateHostStubRefusesWithoutAReadyEngineAndStartsNoService",
    "cancellationDoesNotWaitForABlockedNativeStartOrPublishItsLateResult",
}
if mode == "emulator":
    owner = "io.syn443.android.AssignedRouteHostOwnerTest"
    path = root / "app/src/androidTest/kotlin/io/syn443/android/AssignedRouteHostOwnerTest.kt"
    methods = re.findall(r"@Test\s+fun\s+(\w+)", path.read_text(encoding="utf-8"))
    assert len(methods) == len(ASSIGNED_ROUTE_HOST_REQUIRED) and set(methods) == ASSIGNED_ROUTE_HOST_REQUIRED, "Assigned route test source inventory drift"
    assert {(owner, method) for method in ASSIGNED_ROUTE_HOST_REQUIRED} <= set(identities), "Missing assigned route owner outcome"

ASSIGNED_ROUTE_PERMIT_REQUIRED = {
    "sharedGoVectorsPreserveRecursiveHashesWholeSecondTtlsAndSafeIntegerLimits",
    "otherPurposesAndUntrustedSignaturesCannotBecomeRouteDiagnosticPermits",
    "closedDiagnosticDocumentsRejectUnknownNullDuplicateAndNumericSubstitutions",
    "diagnosticRequiresPositiveAuthorityWholeSecondTtlAndCanonicalIdentifiers",
    "exactCommandAndWholeTrustedIntervalCannotBeBorrowedOrExtended",
    "nestedRouteReferenceRejectsLooseShapeAndEveryDigestSubstitution",
    "currentSignedPolicyMustMatchSubjectReferenceAuthorityAndEntirePermitCutoff",
}
if mode == "policy":
    owner = "io.syn443.policy.AssignedRouteDiagnosticPermitTest"
    path = root / "core/policy/src/test/kotlin/io/syn443/policy/AssignedRouteDiagnosticPermitTest.kt"
    methods = re.findall(r"@Test\s+fun\s+(\w+)", path.read_text(encoding="utf-8"))
    assert len(methods) == len(set(methods)) == len(ASSIGNED_ROUTE_PERMIT_REQUIRED) and set(methods) == ASSIGNED_ROUTE_PERMIT_REQUIRED, "Assigned route permit source inventory drift"
    assert {(owner, method) for method in ASSIGNED_ROUTE_PERMIT_REQUIRED} <= set(identities), "Missing assigned route permit outcome"
    from coverage_evidence import verify_classes
    verify_classes(root / "core/policy/build/reports/jacoco/test/jacocoTestReport.xml", {
        "io.syn443.policy.VerifiedAssignedRouteDiagnosticPermit", "io.syn443.policy.VerifiedAssignedRouteDiagnosticPermit.Companion"})

ASSIGNED_ROUTE_BRIDGE_REQUIRED = {
    'exactPermitNeedsItsOwnStartTokenAndReturnsOnlyAnOwnedCompletedProjection',
    'foregroundAndBinderLossCannotBeReplacedByASignedPermitOrAliveProcess',
    'cancellationDuringDelayedPreparationClosesTheLateHandleWithoutStarting',
    'blockedStartCancellationDoesNotWaitOrPublishTheLateNativeReply',
    'replacedSessionOrPolicyInvalidatesEvenWhenTheRawConfigurationIsIdentical',
    'stopAndNetworkGenerationChangesDiscardResultsBeforeAndAfterReadback',
    'stagedAssignmentCannotBorrowThePreviouslyCommittedRuntimePermission',
    'conservativeSignedAndManagedDeadlinesRejectEqualityRollbackAndRenewal',
    'malformedNativeProjectionRetiresOnlyItsRequestAndNeverUpdatesRouteHealth',
    'oldClosureCannotCancelAReplacementOwnerAndMainCannotRunWorkerEffects',
    'absentReadyServiceDoesNotBindStartOrExposeAnyProductionCommand',
}
if mode == "emulator":
    owner = "io.syn443.android.AssignedRouteDiagnosticOwnerTest"
    path = root / "app/src/androidTest/kotlin/io/syn443/android/AssignedRouteDiagnosticOwnerTest.kt"
    methods = re.findall(r"@Test\s+fun\s+(\w+)", path.read_text(encoding="utf-8"))
    assert len(methods) == len(set(methods)) == len(ASSIGNED_ROUTE_BRIDGE_REQUIRED) and set(methods) == ASSIGNED_ROUTE_BRIDGE_REQUIRED, "Assigned route bridge source inventory drift"
    assert {(owner, method) for method in ASSIGNED_ROUTE_BRIDGE_REQUIRED} <= set(identities), "Missing private assigned route bridge outcome"

if mode == 'emulator':
    transport_paths = {
        ('io.syn443.android.TransportPathsTest', 'engineRejectsASecondNetBirdNetworkEvenBehindASelector'),
        ('io.syn443.android.TransportPathsTest', 'engineRejectsPlannedOverlayProvidersWithOrWithoutManagedMetadata'),
        ('io.syn443.android.TransportPathsTest', 'allBranchesRespectFourHopLimitIncludingSharedSuffixes'),
        ('io.syn443.android.TransportPathsTest', 'dnsAndPayloadUseCarrierCapabilitiesWithoutDirectFallback'),
        ('io.syn443.android.TransportPathsTest', 'relayAndPhysicalUnderlayAreNotInterchangeable'),
        ('io.syn443.android.TransportPathsTest', 'explicitRoutesBlockUnsupportedPacketsAndLocalKeyFiles'),
    }
    assert transport_paths <= set(identities), 'Missing mandatory Android transport path checks'

if mode == 'emulator':
    # One packaged instrumentation run already executes every source method.
    # Pin this feature's source and successful XML outcomes independently of totals.
    from run_packaged_instrumentation import source_inventory
    local_route_tests = {
        'LocalRouteTrafficReadinessTest': {
            'requiresThreeSeparatedSamplesAndTheFullQuietWindow',
            'startupAndPendingOwnerDoNotContributeStableTime',
            'epochChangeBeforeBaselineRestartsOnlyTheQuietWindow',
            'aFrozenBaselineCannotCrossAnOwnerOrEpochChange',
            'elapsedRollbackAndTheOriginalStartDeadlineFailClosed',
        },
        'LocalMeshAttemptTest': {
            'emptyAndBeforeRpcAreReadOnly',
            'attemptOrRegisteredManifestRestrictsSetup',
            'dispatchDoesNotReplaceMissingSdkMaterialOrCompletedRegistration',
            'orphanedOrManagedRecordsRejectRecovery',
            'canonicalEvidenceAndExactManifestAreMandatory',
            'privateFilesAndDirectoriesCannotBeAliased',
            'invalidNamespaceAndMainThreadNeverInspectStorage',
        },
        'LocalOrderedDnsTest': {
            'tlsProjectionDistinguishesApexFromChildren',
            'tlsProjectionChecksNestedNamesAcrossWifiScopes',
            'tlsProjectionRejectsOpaqueInterceptionBeforePrivateFinal',
            'tlsProjectionKeepsUnconditionalPrivateFallbackAndSourcePriority',
            'rejectsNetBirdDnsShadowAcrossNamesAndSuffixes',
            'keepsNetBirdDnsLabelAndApexBoundaries',
            'checksNetBirdDnsOnlyOnSharedWifiScopes',
            'checksNetBirdDnsOrderWithOpaqueMatchersAndLargeLists',
            'checksBootstrapBindingOrderCyclesAndResolverOptions',
            'checksNumericAddressesPortsAndHttpsAuthorityAndPath',
            'keepsWifiExceptionsBeforeFallbackAndRequiresAnExactHomeSubset',
            'rejectsCoercionUnsupportedOptionsAndOversizedDocuments',
            'requiresDistinctTagsAndRealTargetsOfTheExpectedKind',
            'requiresExplicitArrayMatchersAndKnownRuleSets',
            'validatesMixedServersAndKeepsOrderedSourceUnchanged',
        },
        'LocalProxyOptionsTest': {
            'validatesDirectAndSelectorWithoutCoercion',
            'validatesRealityAndEncryptionWire',
            'validatesTlsWebSocketAndResolver',
            'validatesUrlTestTargetsAndIntervals',
            'validatesXhttpStringRangesAndBounds',
        },
        'LocalRouteActivityTest': {
            'activityWindowIsStrictAndBoundToTheWholeSnapshot',
            'markCountsFreshDecisionsAndNeverInfersAnAnswerOrMember',
            'markRetiresOnMissingRegressedOrReassignedRowsAndReusedTotals',
            'markBoundsLifetimeAndMarksOnlySaturatedProtocolsUnknown',
            'replyPathsFollowNestedGroupsAndOriginalRulePositions',
            'replyPathsRejectMalformedOrUncountedMetadata',
            'replyPathsRequireEveryDeclaredHopInOrder',
            'replyPathsBoundDepthAndSharedGroupMembership',
            'replyPathsFitAllRulesAndDefaultAtMaximumCounts',
        },
        'LocalRouteControlsTest': {
            'recoveringLocalPeerRequiresItsOwnReviewEvenForIdenticalBytes',
            'recoveryTransferBindsReviewToOneInstallationAndClearsBytes',
            'ssidDnsConflictExplainsWhyTlsIsUnavailableUntilRefresh',
            'localActivityWithoutWindowKeepsOnlyCumulativeCounts',
            'localActivityMarkReadsFreshCountsAndClearsWithoutChangingTotals',
            'localActivityExpiredMarkReturnsToExplanationFromLastRule',
            'localActivityMarkRejectsLateBaselineAcrossForegroundVisits',
            'localActivityMarkResumesFromFreshStateAndResetsOnNewWindow',
            'meshPreviewShowsTransportAndRegistrationBeforeExplicitInstall',
            'meshPreviewFitsNarrowViewportAtDoubleFontScale',
            'invalidMeshPreviewBlocksInstallAndNeverEchoesInput',
            'localActivityReplyPathsFollowLatestSnapshotAndClearOnRefresh',
            'peerServicePreviewRequiresAnExplicitBooleanAndNeverShowsItsEndpoint',
            'previewStartsAtTopAndStatusRetryRequiresFreshConfirmation',
            'localActivityIsRefreshableAndSeparatesSelectionFromDelivery',
            'reviewedRouteInstallsOnlyBeforeTransferDeadline',
            'expiredPreviewReplyCannotBecomeInstallable',
            'backwardClockPermanentlyRetiresRouteTransfer',
            'cancelledPickerOpenCannotFeedTheNextTransfer',
            'cancelledPickerReadClosesTheBlockedStream',
            'busyImportCanBeCancelledAndReopenedWithANewRecipient',
            'bindsPreviewAndErasesEachCopy',
            'distinguishesManualGroupsAndAutomaticSelections',
            'manualGroupSelectionRejectsOldVisitsAndLateOwnerReplies',
            'engineReplacementRequiresFreshExplicitReview',
            'closedTransferExplainsHowToRestartWithoutReusingTheFile',
            'limitsWifiAccessToExplicitSteps',
            'pickerBoundsAndSafeErrors',
            'showsPublicRecipientAndRequiresReviewedDigest',
            'publicRecipientExportIsLocalAndExpiresWithTransfer',
        },
        'LocalRouteInputTest': {
            'unknownLengthPipeDeliversWholeDocumentAndClosesDescriptors',
            'idlePipeCancelsBeforeWriterCloses',
            'fileAssetReadsOnlyDeclaredSliceAndClosesDescriptor',
        },
        'LocalRouteReceiverTest': {
            'statusRetryKeepsRecipientAndOriginalDeadline',
            'pickerCancellationPreservesRecipientAndRetiredResultsStayWithTheirOwner',
        },
        'LocalRouteEnvelopeTest': {
            'admitsOnlyOneConcurrentOpen',
            'enforcesBoundsClosureAndMonotonicExpiry',
            'opensMaximumOnceAndPreservesOnlyPublicIdentity',
            'rejectsForeignOrTamperedEnvelopeWithoutDetail',
        },
        'LocalRouteExplanationTest': {
            'skipsSniffAndUsesFirstOutboundWhenFinalIsImplicit',
            'explainsDnsInterceptionWithoutGuessingSniffedProtocol',
            'bindsApplicationsByCurrentUidIncludingSharedPackages',
            'keepsUnobservedHomeAndSourceConditionsIndeterminate',
            'separatesTypedDnsFromOutboundLookupsAndPredefinedAnswers',
            'honorsRuleAndMatcherBoundsWithoutFallingThrough',
            'preservesOrdinaryProfilesAndRedactsImportedAliases',
        },
        'LocalSubscriptionControlsTest': {
            'backgroundRevocationWakesIdleSubscriptionsOnlyWhileVisible',
            'subscriptionCommitDuringFirstReadCannotLeaveAStaleStatus',
            'shortManualReplyRestartsStatusReadsForTheRequestedSlot',
            'idleSubscriptionExpiryReadsOnlyTheNearestDeadlineAndSurvivesClockChanges',
            'providerUsageShowsOnlyFreshConsistentSubscriptionAmounts',
            'manualRefreshTargetsOneEligibleSourceWithoutEditingThePlan',
            'separatesLastAttemptFromSuccessAndShowsEffectiveLimits',
            'panelFreshnessMessagesDistinguishOlderAndUnverifiedCopies',
            'localRefreshButtonNamesTheStatusOnly',
            'disablesModeChangesWhileVpnIsActive',
            'distinguishesSourcesAndOnlySavesModeChanges',
            'previewsPanelRefreshBeforeInstallation',
            'rendersSafeResultsAndRefreshesFromState',
        },
        'LocalSubscriptionJournalTest': {
            'committedJournalChangesNotifyOnlyThePrivateSubscriptionUri',
            'interruptedDailyReadShowsTheInheritedDeadlineAfterReboot',
            'unrelatedReplacementsRetireOldTimersWithoutDiscardingRestrictions',
            'damagedJournalAllowsOfflineReplacementButNeverARead',
            'directAdmissionSurvivesReimportWithoutCarryingOverAddresses',
            'revokedReaderSurvivesReimportInBothSourceModes',
            'legacyReplacementIsIdempotentAndPreservesCurrentProjection',
            'readerAndProviderRestrictionsFollowTheirOwnIdentity',
            'movedProviderKeepsDailyPauseAcrossReplacementAndReboot',
            'reimportedLimitsRequireFreshPanelRenewalWithoutOldAddresses',
            'currentBootDispatchSupersedesElapsedLegacyAndRebootedAttempts',
            'sameBootIntervalsFollowElapsedAcrossWallJumpsAndProcessRestarts',
            'interruptedDirectRefreshAndRollbackCompletionKeepModeSpecificDeadlines',
            'legacyAndRebootedAttemptsUseWallWhileNewFailuresUseElapsed',
            'responseTimePrecedesDecoderContentionAndCancellationClearsTheBody',
            'delayedJournalCommitSeparatesResponseTimeFromSiblingMaintenance',
            'countersNeverAuthorizeAccessAndOnlyBelongToTheirMeasuredSource',
            'providerSamplesExpireOnEitherClockWithoutLosingAConfirmedAddress',
            'dispatchedReadKeepsItsIntervalAcrossProcessDeathAndSiblings',
            'overlappingReadsRemainScopedUntilTheirOwnSlotIsRetired',
            'movedSourceCannotOverlapByReaderOrProviderDuringRetirement',
            'timingAndLimitEvidenceStaysWithTheCorrectSource',
            'siblingModeSwitchPreservesCompletedAddressAndRevocation',
            'activeReadRejectsOwnModeRoundTripAndReplacedOwner',
            'independentPeriodsSurviveModeChangeAndColdStart',
            'earlyLateAndRevokedRunsStayWithinTheirSlot',
            'backupOnlySubscriptionRecordPreservesRevocation',
            'panelFreshnessStatusesPreserveCopyDeadlineAndSchedule',
            'panelRenewalRejectsRollbackAcrossScheduledReadsAndRestarts',
            'stalePanelSuccessCannotClearNewerSpentQuota',
            'repeatedExplicitDeadlineRejectsOlderRenewals',
            'activeVpnAddressesFollowEachSourceAndOnlyItsEffectiveServers',
            'changedModeFollowsRenewalWithoutClearingActiveRestrictions',
            'siblingAndLegacyAttemptsRetireOnlyElapsedCopies',
            'observedExpirySurvivesRollbackAndColdStartForEveryReadPath',
            'addressRotationIsSealedAndOnlyAffectsNextEngine',
            'failureKeepsKnownAddressesAndDenialNeverFallsBack',
            'onlyScopedEgressAndSingleVlessAssignmentsAreAdmitted',
            'panelFirstAndDirectAreExplicitAndPrivate',
            'panelRejectsNonJsonAndCredentialDenialBeforeParsing',
            'transientFailuresPreserveAddressesAndDoNotDelayOtherSources',
            'expiredAndExhaustedSourcesRequireConfirmedRenewal',
            'panelAccessHeaderBindsStatusAndRejectsAmbiguity',
            'panelQuotaRenewalSurvivesModeChanges',
            'panelBoundsRequireOneConsistentCombinedDenial',
            'freshPanelSpentBlocksDespiteStaleOrUnknownExpiry',
            'freshPanelExpiryOnlyShortensDespiteStaleSpent',
            'olderPanelCannotReplaceDirectEvidence',
            'directRejectedResponsesCanOnlyTightenConfirmedExpiry',
            'inheritedCeilingConstrainsNewReadersWithoutRenewingAnExistingDeadline',
            'cachedRestrictionCannotUndoANewerDirectRenewal',
            'refreshChecksOwnershipCancellationAndRevokedRetirement',
            'missingNetworkAndHandoverLeaveDailySourceDueWithoutDelayingHourlyPoll',
            'stableDnsTlsFailuresAndLossAfterAdmissionConsumeOnlyTheirOwnInterval',
            'cancellationDuringNetworkSelectionOrDispatchNeverRecordsAnAttempt',
            'scheduleAndResponseLimitsFollowTheSelectedSources',
        },
        'LocalSubscriptionPreviewTest': {
            'twoSourcesCoverOnlyDistinctVlessExits',
            'partialCoverageAndSourceCountsFitANarrowPreview',
            'missingOrInconsistentMetadataNeverClaimsCoverage',
        },
        'LocalSubscriptionWorkTest': {
            'manualReadNeverQueuesBehindPeriodicWorkOrChangesAnotherSlot',
            'delayedSourceCannotBlockItsSiblingOrExceedTwoActiveSlots',
            'passiveRecoverySkipsOnlyUncommittedProfilesAndNeverSkipsRetirement',
            'slotTagsAndMigrationContainOnlyOrdinals',
            'reconcilesOnlyChangedSlotsAndPreservesConcurrentEdits',
            'reorderedSourcesUseJournalTimeEvenWhenTheirPeriodsMatch',
            'reconcilesPeriodAndInterruptedModeChanges',
            'recoveryCannotSupersedeRestartOrCancellation',
            'doesNotRetireANewerSchedule',
            'mapsControllerUnlockAndRefreshOutcomes',
            'serializesRemoteCompletionAndKeepsLatestIntent',
            'usesPrivateControllerAndOnlyRoutingMetadata',
        },
        'LocalNetworkPermissionTest': {
            'declaresPermissionOnAndroid17',
            'hidesUnsupportedAndGrantedActions',
            'refreshesOnResumeWithoutRequesting',
            'requestsOnlyOnTapAndExplainsDenial',
        },
        'LocalRoutePlanTest': {
            'importRequiresNewReviewIfSetupWasAttemptedAfterPreview',
            'importRejectsChangedOrMissingRecoveryEvidence',
            'recoveryPinSurvivesSelectionRemovalAndReturn',
            'recoveryRequiresExactKeylessLiveProof',
            'importRejectsDamagedRecoveryWithoutLeakingTheCause',
            'importPreservesConfirmedProofAcrossNewGrants',
            'ssidOnlyMeshZoneKeepsOriginalOrderAndRejectsTls',
            'meshFinalCannotHideInterceptionAfterWifiRulesDrop',
            'unconditionalMeshSuffixProtectsTlsBeforeAndAfterProof',
            'meshFinalProtectsTlsWithoutMatchingFallbackRules',
            'meshPreviewTracksPreparedPeerAndRejectsChangedRegistration',
            'preparedTransferReachesPackagedEngineOnBothNetworks',
            'importedMeshSelectorWarnsAcrossManualSelections',
            'nestedMeshSelectorPreservesFirstMatchForLaterMesh',
            'nonMeshSelectorOnlyShieldsItsDeclaredPrefix',
            'localPeerServiceRendersOnlyOnNetBirdAcrossBothPaths',
            'localPeerServiceRejectsMalformedTargetsAndWrongOwners',
            'remoteRuleSetCacheTracksEachUrlButSurvivesExitAddressRotation',
            'liveActivityMapsRenderedRulesToTheOriginalDocument',
            'liveActivityRejectsMismatchedOrUnboundedNativeReads',
            'interruptedAtomicWritesRecoverOnlyCommittedRouteState',
            'damagedLegacySelectionAllowsOnlyAReviewedReplacement',
            'atomicSelectionIsBoundToOneDocumentAndSurvivesEnrollment',
            'oneSelectionRecordWithoutMeshDoesNotChangeTheDocumentOrImportOldChoices',
            'bindsOnlyConfiguredPackages',
            'localMeshErasesEnrollmentAndPreservesSelectionsThroughKeylessRecovery',
            'equivalentOriginsCannotAccidentallyEnrollASecondPeer',
            'localMeshReceiptSurvivesAProfileWithoutNetBird',
            'localMeshReceiptSurvivesAnotherEnrolledPeer',
            'removedPendingMeshNeverRestoresItsSetupKey',
            'peerHistoryRejectsReplayedScopeOrPendingCredential',
            'localMeshNeverTrustsAnUnboundOrReplayedReceipt',
            'lostSelectorRepliesRestoreOnlyTheOwningSession',
            'onlySelectorsAcceptChanges',
            'preservesOrderAndBothPaths',
            'protectsHomeAndKeepsWireGuardFallback',
            'refusesUntrustedOptionsAndMalformedInput',
            'localSnapshotIncludesTunnelAndHidesPrivateLabels',
            'selectionsAreRevisionScopedAndEncrypted',
        },
        'LocalWireGuardTest': {
            'addressesAndAllowedNetworksBothConstrainWireGuardFamilies',
            'directNumericDnsMustMatchOneWireGuardPeer',
            'detouredVlessResolvesItsNameLocallyOnlyWithAnExplicitBinding',
            'endpointAndPeerAllowOnlyBoundedUserspaceOptions',
            'legacyDnsUsesFirstOutboundAndRequiresAnEarlierBootstrapTransport',
            'legacySuccessIsAnAnswerOnlyAndCannotOwnAnOutboundOrResolver',
            'localDnsChecksReferencesAndRealTransportsInBothFormats',
            'namedAndLiteralPeersDistinguishDnsReferencesFromLookups',
            'reviewedEndpointDoesNotBecomeAnOrdinaryOrAssignedOutbound',
            'wireGuardUsesEveryUdpCarrierAndSharesTheHopAndCycleBudget',
        },
        'RoutingPlatformTest': {
            'backgroundLocationChangesReplaceWifiWatchOnSameNetwork',
            'backgroundLocationChangeDuringRegistrationRejectsFirstSample',
            'connectionOwnerUsesOriginalTupleAndNeverResolvesNames',
            'inactiveBinderDoesNotGrantLocalGroupControl',
            'onlySelectedWifiCanRefreshOrClearAnExactMatch',
            'packagedBridgeRequestsNetworkIdentityOnStartupAndHandover',
        },
    }
    local_route_package = 'io.syn443.android.'
    expected_routes = {(local_route_package + owner, name)
                       for owner, names in local_route_tests.items() for name in names}

    def local_route_cases(cases):
        return {(owner, name) for owner, name in cases
                if owner.startswith(local_route_package + 'LocalRoute')
                or owner.startswith(local_route_package + 'LocalSubscription')
                or owner.removeprefix(local_route_package) in local_route_tests}

    assert local_route_cases(source_inventory(root)) == expected_routes, 'Local route source inventory drift'
    assert local_route_cases(identities) == expected_routes, 'Missing or unexpected local route outcomes'
    print(f'Local routes verified in {len(local_route_tests)} Android classes with {len(expected_routes)} outcomes')
