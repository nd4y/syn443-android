"""Exact owned-renewal reporting outcomes; not physical TUN acceptance."""
import re

ROOTS = {
    'identity': ('core/identity/src/test/kotlin/io/syn443/identity/AssignmentsTest.kt', 'io.syn443.identity.AssignmentsTest', {
        'freshOwnedRenewalObservationUsesNewEnvelopeWithoutChangingExecutionState',
        'renewalObservationRejectsOldReceiptGenerationOwnerAndCurrentAuthorityChanges',
        'renewalObservationRejectsNonCurrentPhasesAndConflictingReport',
        'renewalObservationKeepsDegradedOutcomeAndIsIdempotent',
    }),
    'emulator': ('app/src/androidTest/kotlin/io/syn443/android/LoginControllerTest.kt', 'io.syn443.android.LoginControllerTest', {
        'renewedActivationReportRequiresNewReceiptAndReusesBoundedDelivery',
        'renewedActivationReportRejectsOwnerLossBeforeWorkerAndDurableCommitQuietly',
        'renewedActivationReportRechecksSignedTimeAfterFinalOwnerFence',
        'renewedActivationReportFenceUsesPreparedBootWithoutBinderReads',
    }),
}
VPN = 'app/src/main/kotlin/io/syn443/android/vpn/'


def verify_source(root):
    service = (root / (VPN + 'TunnelService.kt')).read_text(encoding='utf-8')
    probe_start = '    private fun probe(earlyHandover: Boolean = false, replaceWifiWake: Boolean = false, fromTick: Boolean = false) {'
    assert service.count(probe_start) == 1, 'Required HTTPS confirmation entry point is missing or ambiguous'
    probe = service.split(probe_start, 1)[1].split('    private val earlyProbe', 1)[0]
    capture = 'val reportTicket = if(synthetic)null else policies.pendingActivationReport(reportHash)'
    assert probe.count(capture) == 1 and probe.index(capture) < probe.index('job.run(targets)'), 'Renewal receipt was not captured before the request'
    assert service.count('policies.confirmActive(') == 1, 'Unexpected confirmation caller'
    success = probe.split('                if (ok) {', 1)[1].split('                } else {', 1)[0]
    assert 'result.complete && result.values().all {it}' in probe and 'policies.confirmActive(ticket,reportHash)' in success
    for fence in ('!destroyed', '!retiring', 'ready', 'currentToken!=null', 'token==currentToken',
                  'epoch==currentEpoch', 'boundGeneration==generation', 'runningConfigHash==reportHash',
                  'Recovery.current(store.checkpoint(),generation)'):
        assert fence in success, 'Missing current native owner fence'
    controller = (root / (VPN + 'LoginController.kt')).read_text(encoding='utf-8')
    confirmation = controller.split('internal fun confirmActiveAssignment(', 1)[1].split('    internal fun beginAssignment(', 1)[0]
    assert confirmation.count('pendingActivationReport(hash)==ticket') == 2 and '&& canCommit() &&' in confirmation
    assert 'quiet=true,refreshOverlays=false' in confirmation and 'Assignments.confirmActive(' in confirmation
    runtime = (root / (VPN + 'AssignedPolicyRuntime.kt')).read_text(encoding='utf-8')
    fence = runtime.split('fun pendingActivationReport(', 1)[1].split('    fun read(', 1)[0]
    assert 'window.upperMs<active.payload.offlineUntilMs' in fence and 'usable(active)' in fence
    assert 'boot()' not in fence and 'time.window(time.boot,now)' in fence
    assignment = (root / 'core/identity/src/main/kotlin/io/syn443/identity/Assignments.kt').read_text(encoding='utf-8')
    assert 'if(leaseRenewal(state,login,payload,verified))return state.copy(time=reply.time,activationReport=null' in assignment


def verify(root, mode, identities):
    assert mode in ROOTS, 'Unexpected renewal evidence mode'
    verify_source(root)
    path, owner, names = ROOTS[mode]
    methods = re.findall(r'@Test\s+fun\s+(\w+)', (root / path).read_text(encoding='utf-8'))
    assert all(methods.count(name) == 1 for name in names), 'Renewal source inventory changed'
    actual = [(c, n) for c, n in identities if n in names]
    assert len(actual) == len(names) and set(actual) == {(owner, name) for name in names}, 'Missing exact renewal outcomes'
