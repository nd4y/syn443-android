"""Required real JVM and AndroidKeyStore component outcomes, not a trial pilot."""
import re

ROOTS = {
    'io.syn443.identity.LocalTrialAdmissionTest': {
        'exactStableAdmissionReservesFixedFutureWindowsWithoutChangingOrdinaryJournal',
        'unstableForegroundNetworkAndRestartEvidenceCannotAdmitATrial',
        'insufficientSignedReserveOrActualBaselineLeaseFailsBeforeAnyExecutorExists',
        'everyCapturedOwnerPolicyAndClockChangeInvalidatesOnlyTheOldPlan',
        'expiredTrialCanRestoreOnlyWithFreshExactOrdinaryAuthorityAndOriginalCutoff',
        'exactCompiledBytesAndNoOverlayScopeRemainRequiredAfterSignatureVerification',
    },
    'io.syn443.identity.LocalTrialSupervisorTest': {
        'explicitSuccessRetiresCandidateBeforeOneFreshBaselineRestoreAndNeverPublishes',
        'delayedPreparationRetainsItsSlotAndStopClosesLateHandleWithoutStartOrRestore',
        'stopImmediatelyRevokesPendingStartAndRestoreBeforeTheirQueuedCallbacks',
        'deadlineAndBackgroundUseOrdinaryRestoreAuthorityWithoutRenewingExpiredTrial',
        'networkPolicyDeviceAndProcessChangesHaveDistinctOwnedOutcomes',
        'queuedTerminalSignalsKeepTheStrongestReason',
        'frozenCleanupAndLateCallbacksNeverFreeOrClearAnotherOwnedOperation',
        'storageAndExecutorFailuresNeverCreateAnUnrecordedNativeStartOrFalseRestore',
        'reservationPrecedesPreparationAndDispatchChargesAreSeparateFromOngoingAuthority',
        'reservationDriftAndUnknownReleaseNeverAdmitAnotherOwnedExecution',
        'unadmittedExecutorCallbacksCannotClaimNativeStartOrRestoration',
    },
    'io.syn443.android.LocalTrialJournalTest': {
        'encryptedConsumedIdSurvivesNewStoreAndCannotBeReplayedOrBorrowed',
        'everyInterruptedPhaseIsAbandonedOnceWithoutCandidateOrRestorationAuthority',
        'liveSpentCapacityAndClockFloorAreNeverEvictedToAdmitAnotherTrial',
        'corruptMissingOrWrongKeyJournalCannotRecreateAUsableEmptyLedger',
        'illegalMetadataTransitionsAndMainThreadStorageNeverCreateExecutionAuthority',
    },
    'io.syn443.android.LocalTrialReservationStoreTest': {
        'reservationAndUnusedReleaseDoNotChargeHistoryOrCreateOrdinaryState',
        'eachOwnedCandidateAndRestorationDispatchChargesExactlyOnce',
        'outsideOrdinaryChargesInvalidateTrialWithoutOverspendOrRefund',
        'processAndBootAbandonRequireOwnerExitAndKeepPreviouslyChargedStarts',
        'stopDeadlinesClockChangesAndMalformedHoldsNeverMintStartAuthority',
        'simultaneousReservationsHaveOneWinnerAndStaleReleaseCannotClearNewOwner',
    },
}
COVERAGE = {'io.syn443.identity.' + name for name in (
    'LocalTrialAdmission', 'LocalTrialPlan', 'LocalTrialBaselineAuthority',
    'LocalTrialSupervisor', 'LocalTrialSupervisor.Run', 'LocalTrialSupervisor.Companion')}


def verify_uninstalled(root):
    allowed = {
        'core/identity/src/main/kotlin/io/syn443/identity/LocalTrialAdmission.kt',
        'core/identity/src/main/kotlin/io/syn443/identity/LocalTrialSupervisor.kt',
        'core/identity/src/main/kotlin/io/syn443/identity/LocalTrialReservation.kt',
        'app/src/main/kotlin/io/syn443/android/vpn/LocalTrialJournal.kt',
        'app/src/main/kotlin/io/syn443/android/vpn/LocalTrialReservationStore.kt',
        'app/src/main/kotlin/io/syn443/android/vpn/LocalTrialBaselineProbe.kt',
    }
    for prefix in ('app/src/main', 'core/identity/src/main'):
        for path in (root / prefix).rglob('*.kt'):
            if path.relative_to(root).as_posix() in allowed:
                continue
            source = path.read_text(encoding='utf-8')
            if path.relative_to(root).as_posix() == 'app/src/main/kotlin/io/syn443/android/vpn/TunnelService.kt':
                from local_trial_baseline_probe import strip_capture
                source = strip_capture(source)
            assert not re.search(r'\bLocalTrial(?:Admission|Plan|Supervisor|Journal|Reservation|ReservationStore)\b', source), 'Standalone trial unexpectedly installed'


def verify(root, mode, identities, coverage_path=None):
    assert mode in ('identity', 'emulator'), 'Unexpected local trial component gate mode'
    verify_uninstalled(root)
    for owner, names in ROOTS.items():
        android = owner.startswith('io.syn443.android.')
        if android != (mode == 'emulator'):
            continue
        module = 'app/src/androidTest' if android else 'core/identity/src/test'
        file = root / module / 'kotlin' / owner.replace('.', '/')
        methods = re.findall(r'@Test\s+fun\s+(\w+)', file.with_suffix('.kt').read_text(encoding='utf-8'))
        assert len(methods) == len(set(methods)) and set(methods) == names, 'Local trial component source roots changed'
        actual = [(c, n) for c, n in identities if c == owner]
        assert len(actual) == len(names) and set(actual) == {(owner, n) for n in names}, 'Missing exact local trial component outcomes'
    if mode == 'identity':
        from coverage_evidence import verify_classes
        verify_classes(coverage_path or root / 'core/identity/build/reports/jacoco/test/jacocoTestReport.xml', COVERAGE)
