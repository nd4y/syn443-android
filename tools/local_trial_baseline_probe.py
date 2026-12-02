"""Exact baseline-only probe evidence; never trial/candidate/TUN acceptance."""
import re

OWNER = 'io.syn443.android.LocalTrialBaselineProbeTest'
ROOTS = {
    'explicitBaselineAttemptReturnsOnlyWholeCompletedOutcomeWithoutHealthEffects',
    'signedBaselineAndProfileCannotBeReplacedByCandidateOrCallerBytes',
    'changedAssignmentIntentNetworkEngineBootOrScreenCannotBorrowTheCapture',
    'deadlineEqualityRollbackAndStaleObservationCannotRenewNativeReadiness',
    'foregroundPipeAndBinderDeathCancelOnlyTheOwnedRequest',
    'cancellationDuringCreationClosesLateHandleWithoutStartingOrReopening',
    'cancellationDuringBlockedStartDoesNotWaitOrPublishLateNativeSuccess',
    'lateOrMalformedReportNeverPublishesBaselineSuccess',
    'mainThreadAndAbsentOwnerCannotBindStartOrSpendAnyReplacement',
    'closedFailuresAndUnknownEvidenceAreNotCollapsedIntoPassed',
}
PREFIX = 'app/src/main/kotlin/io/syn443/android/vpn/'
BEGIN = '    // BEGIN PRIVATE LOCAL TRIAL BASELINE CAPTURE - no production caller.\n'
END = '    // END PRIVATE LOCAL TRIAL BASELINE CAPTURE\n'


def strip_capture(source):
    assert source.count(BEGIN) == source.count(END) == 1, 'Missing bounded baseline capture'
    before, rest = source.split(BEGIN)
    capture, after = rest.split(END)
    assert capture.count('internal fun localTrialBaselineProbe(') == 1, 'Missing private baseline method'
    for required in ('policies.allowed(', 'policies.leaseDeadline(', 'Recovery.current(',
                     'latest.ticket == ticket', 'initial.readiness.engine === runtime',
                     'initial.readiness.physical === physical', 'prepareAssignedRouteCheck(',
                     'it == initial.login', 'hasDiagnosticPermit(initial.baseline)', 'BOOT_COUNT', 'physical.validated'):
        assert required in capture, 'Missing baseline authority/owner fence'
    for effect in ('bindService(', 'startService(', 'blackhole(', 'retire(', '.start(', '.checkRoutes(',
                   'policies.begin(', 'policies.finish(', 'store.update', 'adjustCheckpoint(', 'LocalTrialSupervisor'):
        assert effect not in capture, 'Baseline capture gained a replacement or ordinary effect'
    return before + after.removeprefix("\n")


def verify_source(root):
    service = (root / (PREFIX + 'TunnelService.kt')).read_text(encoding='utf-8')
    ordinary = strip_capture(service)
    assert 'LocalTrial' not in ordinary, 'Trial installed outside private baseline capture'
    for prefix in ('app/src/main', 'core/identity/src/main'):
        for path in (root / prefix).rglob('*.kt'):
            if path.relative_to(root).as_posix() in (PREFIX + 'TunnelService.kt', PREFIX + 'LocalTrialBaselineProbe.kt'):
                continue
            text = path.read_text(encoding='utf-8')
            assert not re.search(r'\b(?:localTrialBaselineProbe|LocalTrialBaselineProbe)\b', text), 'Baseline probe gained a production caller'
    adapter = (root / (PREFIX + 'LocalTrialBaselineProbe.kt')).read_text(encoding='utf-8')
    for denied in ('LocalTrialExecutor', 'LocalTrialSupervisor', 'LocalTrialReservation', 'RouteSnapshot.',
                   'newRuntime(', 'bindService(', 'checkRoutes(', 'leaseDeadline(', 'candidateReady'):
        assert denied not in adapter, 'Baseline probe acquired execution/health authority'


def verify(root, identities):
    verify_source(root)
    file = root / 'app/src/androidTest/kotlin/io/syn443/android/LocalTrialBaselineProbeTest.kt'
    methods = re.findall(r'@Test\s+fun\s+(\w+)', file.read_text(encoding='utf-8'))
    assert len(methods) == len(set(methods)) == len(ROOTS) and set(methods) == ROOTS, 'Baseline probe source inventory drift'
    actual = [(owner, name) for owner, name in identities if owner == OWNER]
    assert len(actual) == len(ROOTS) and set(actual) == {(OWNER, name) for name in ROOTS}, 'Missing exact baseline native probe outcome'
