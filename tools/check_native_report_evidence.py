"""Require source-bound NetBird report and bridge outcomes in each Go stream."""
import json
from pathlib import Path
import sys

from check_native_protocol_evidence import (
    _closing, _function, _invalid_constant, _literal_loop, _positions, _tokens, _unique_object,
)

MODULE = 'io.syn443/engine-netbird'
BRIDGE = 'io.syn443/bridge'
ROSTER_ROOT = 'TestLocalServiceHonorsOriginalRosterLimit'
ROSTER_CASES = ('target-retained', 'target-removed', 'oversized-tail')
ROSTER_LEAVES = frozenset(f'{ROSTER_ROOT}/{case}' for case in ROSTER_CASES)
MODULE_ROOTS = frozenset({
    'TestRemoteDNSPreservesTransportLifecycle',
    'TestRemoteDNSPublishesOnlyTUNAnswersAcrossAliases',
    'TestRemoteDNSRejectsInterruptedAnswers',
    'TestRemoteDNSRejectsMissingOrLocalOwner',
    'TestRegistrationAttemptLifecycle',
    'TestRegistrationAttemptCompatibility',
    'TestRegistrationAttemptRejectsDamagedRecord',
    'TestRegistrationAttemptRechecksIdentity',
    'TestOverlayExchangeUsesCurrentAssignment',
    'TestOverlayLookupUsesCurrentAssignment',
    'TestManagedNamesHonorsExactTTLAndUnknownAddresses',
    'TestManagedNamesReplacesAnswersAndSeparatesFamilies',
    'TestManagedNamesRejectsStaleOwnerAndResponses',
    'TestManagedNamesResetRequiresFreshAnswer',
    'TestManagedNamesRejectsConflictingLiveAssignments',
    'TestManagedNamesConcurrentQueriesAndReset',
    'TestManagedNamesBoundsCanonicalChainLifetime',
    'TestManagedNamesEnforcesQueryAndAddressLimits',
    'TestManagedNamesValidatesReplyAndSeparatesFamilies',
    'TestManagedTransportSharesOnlyPeerAssignments',
    'TestManagedTransportFencesInterruptedExchange',
    'TestManagedTransportIgnoresServiceAndLocalQueries',
    'TestManagedTransportRequiresLiveAssignmentGuard',
    'TestLocalRecoveryEvidenceRequiresExclusiveBinding',
    'TestLocalRecoveryEvidenceRequiresExistingOwner',
    'TestLocalRecoveryEvidenceRestoresOnlyAfterLiveStart',
    'TestLocalRecoveryEvidenceFencesMarkerLossDuringStart',
    'TestInterruptedSetupRecoversSamePeer',
    'TestInterruptedSetupDistinguishesDenialAndStorage',
    'TestLocalServiceRequiresOptionalOwnerAndLiteral',
    'TestLocalServiceSingleTCPIndependentOfEcho',
    'TestLocalServiceRequiresUniqueCurrentPeer',
    ROSTER_ROOT,
    'TestLocalServiceIndeterminateDialDoesNotPublishSuccess',
    'TestLocalServiceRetiresLateDialWithJob',
    'TestLocalServiceBlocksRetiredSnapshotAndForgedResults',
    'TestManagedRestartBeforeControllerProofSkipsSetup',
    'TestManagedFailedStartPreservesSealedRetry',
    'TestManagedStartCorruptionRejectedBeforeSDK',
    'TestManagedStartRechecksKeysAndManifest',
    'TestManagedStartWriteFailureStopsDeferredRetry',
    'TestManagedStopDuringSuccessfulStartKeepsKeylessRecovery',
    'TestReportViewRequiresConfirmedVLESSSelection',
    'TestProxyPathsGroupDial',
    'TestProxyPathsLocalSelectionAfterFailedDial',
    'TestProxyPathsUnknown',
    'TestProxyPathsLifecycle',
    'TestProxyPathsConcurrentReset',
    'TestReportTCPPathLocalNamesAndFallback',
    'TestReportTCPPathRetiredOwner',
    'TestReportTCPPathRequiresClosedShapeAndConfirmedMode',
    'TestReportEchoCountsFollowExplicitBatchesAcrossPages',
    'TestReportEchoCountsRequireFreshFinishedJob',
    'TestReportEchoCountsRejectContradictoryOrMalformedTotals',
    'TestReportViewBoundsVLESSSelectionDepth',
    'TestReportViewStrictRequestsCannotMutateOwnerOrCallSDK',
    'TestReportViewPeersPageRealRosterWithoutWholeSliceRetention',
    'TestReportViewDiagnosticTargetsAndCoverageRemainBounded',
    'TestReportViewPartialCancelledAndInvalidTargetsNeverClaimComplete',
    'TestReportViewUTF8IdentifiersAndNumericBoundsAreOwned',
    'TestReportViewConcurrentSectionsClampAndEchoIndependentRequests',
    'TestReportViewDeferredFallbackPreservesCriticalConnectionHeader',
    'TestReportViewBlockedSnapshotAndCancelledWorkerRetainAdmission',
})
BRIDGE_ROOTS = frozenset({
    'TestManagedDNSOwnerRequiresExclusiveManagedPath',
    'TestManagedDNSOwnerRejectsAmbiguousGraphs',
    'TestManagedDNSOwnerAgreesOnUnicodeTagBoundaries',
    'TestManagedDNSOwnerBoundsNestedGroups',
    'TestManagedDNSOwnerShadowsEarlierContexts',
    'TestManagedDNSRemoteRegistryAcrossProtocols',
    'TestNetBirdAttemptedChecksCountOnlyCompletedPrefix',
    'TestNetBirdAttemptedChecksRequireCurrentConfirmedPath',
    'TestNetBirdAttemptedChecksStayOutOfOtherReports',
    'TestNetBirdViewBridgeRejectsInactiveRuntimeWithoutStartingOwner',
    'TestNetBirdViewBridgeRetainsLeaseExpiryAndNoOwnerRecovery',
})
MAX_BYTES = 64 * 1024 * 1024


def report_sources(root):
    module = '\n'.join((root / 'native/engine-netbird' / name).read_text(encoding='utf-8')
                       for name in ('dns_assignment_test.go', 'managed_dns_test.go', 'managed_transport_test.go',
                                    'local_peer_service_test.go', 'managed_start_test.go', 'remote_dns_test.go',
                                    'registration_attempt_test.go', 'registration_recovery_test.go', 'report_echo_counts_test.go',
                                    'report_view_test.go', 'report_tcp_paths_test.go', 'proxy_paths_test.go'))
    bridge = '\n'.join((root / 'native/bridge' / name).read_text(encoding='utf-8')
                       for name in ('netbird_view_test.go', 'route_attempted_checks_test.go',
                                    'managed_dns_owners_test.go', 'managed_dns_registry_test.go'))
    return module, bridge


def _roster_bindings(body):
    start, end = _literal_loop(body, 'kind', ROSTER_CASES)
    run = ['t', '.', 'Run', '(']
    calls = _positions(body, run)
    assert len(calls) == 1 and start < calls[0] < end, 'Roster cases must run inside their table'
    call = run + ['kind', ',', 'func', '(', 't', '*', 'testing', '.', 'T', ')', '{']
    opening = calls[0] + len(call) - 1
    assert body[calls[0]:opening + 1] == call, 'Roster subtest name binding drift'
    assert opening + 1 < _closing(body, opening) < end, 'Missing roster subtest body'


def source_bindings(module_source, bridge_source):
    for source, required in ((module_source, MODULE_ROOTS), (bridge_source, BRIDGE_ROOTS)):
        tokens = _tokens(source)
        actual = [tokens[i + 1] for i in range(len(tokens) - 2)
                  if tokens[i] == 'func' and tokens[i + 1].startswith('Test') and tokens[i + 2] == '(']
        assert len(actual) == len(set(actual)) == len(required) and set(actual) == required, 'Report source inventory drift'
        for name in required:
            body = _function(tokens, name)
            assert body, 'Empty report test root'
            if name == ROSTER_ROOT:
                _roster_bindings(body)
    return {MODULE: MODULE_ROOTS, BRIDGE: BRIDGE_ROOTS}


def verify(lines, module_source, bridge_source):
    required = source_bindings(module_source, bridge_source)
    all_roots = MODULE_ROOTS | BRIDGE_ROOTS
    states = {package: {} for package in required}
    started, completed, size = set(), set(), 0
    for line in lines:
        assert isinstance(line, str), 'Invalid report evidence input'
        size += len(line.encode('utf-8'))
        assert size <= MAX_BYTES and len(line) <= 1024 * 1024, 'Unbounded report evidence'
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
        assert isinstance(row, dict), 'Invalid report event'
        action, package, imported, test = (row.get(key) for key in ('Action', 'Package', 'ImportPath', 'Test'))
        assert isinstance(action, str) and action, 'Invalid report action'
        for key in ('Package', 'ImportPath', 'Test'):
            assert key not in row or isinstance(row[key], str) and row[key], 'Invalid report metadata'
        assert package is not None or imported is not None, 'Missing report package'
        root = test.split('/')[0] if test else None
        if root in all_roots:
            expected = MODULE if root in MODULE_ROOTS else BRIDGE
            assert package == expected and imported in (None, expected), 'Foreign report outcome'
            if root == ROSTER_ROOT and test != root:
                assert test in ROSTER_LEAVES, 'Unknown roster subtest'
        target = package if package in required else imported if imported in required else None
        if target is None:
            continue
        assert package in (None, target) and imported in (None, target), 'Ambiguous report package'
        assert target not in completed, 'Report event after package completion'
        assert action not in {'fail', 'skip', 'error', 'build-fail'} and row.get('Error') in (None, ''), 'Report package failed or skipped'
        if action == 'build-output':
            assert test is None and target not in started, 'Late report build output'
            continue
        assert package == target and action in {'start', 'run', 'pause', 'cont', 'pass', 'output'}, 'Invalid report lifecycle'
        if action == 'start':
            assert test is None and target not in started and not states[target], 'Duplicate report package start'
            started.add(target)
            continue
        assert target in started, 'Report event before package start'
        state = states[target]
        if test is None:
            if action == 'pass':
                assert required[target] <= state.keys() and all(value == 'passed' for value in state.values()), 'Incomplete report package'
                completed.add(target)
            else:
                assert action == 'output', 'Invalid report package terminal'
        elif action == 'run':
            assert test not in state and len(state) < 65536, 'Duplicate or unbounded report outcomes'
            if root in all_roots and '/' in test:
                assert state.get(root) == 'running', 'Report leaf outside its root lifetime'
            state[test] = 'running'
        elif action == 'pass':
            assert state.get(test) == 'running', 'Report pass without one start'
            if test == ROSTER_ROOT:
                assert ROSTER_LEAVES <= state.keys(), 'Missing roster subtest'
            if root == test and root in all_roots:
                assert all(value == 'passed' for name, value in state.items() if name.startswith(root + '/')), 'Report root passed before its leaves'
            state[test] = 'passed'
        elif action in {'pause', 'cont'}:
            assert state.get(test) == ('running' if action == 'pause' else 'paused'), 'Invalid report parallel lifecycle'
            state[test] = 'paused' if action == 'pause' else 'running'
        else:
            assert action == 'output' and test in state, 'Report output without start'
    assert completed == started == set(required), 'Missing actual report package completion'
    return {package: len(roots) for package, roots in required.items()}


def main():
    assert len(sys.argv) == 2, 'Expected one native report JSON stream'
    path = Path(sys.argv[1])
    assert path.is_file() and 0 < path.stat().st_size <= MAX_BYTES, 'Missing native report evidence'
    root = Path(__file__).resolve().parent.parent
    sources = report_sources(root)
    with path.open(encoding='utf-8') as stream:
        result = verify(stream, *sources)
    print(f'Native report evidence for {len(MODULE_ROOTS)} module and {len(BRIDGE_ROOTS)} bridge roots, '
          f'{len(ROSTER_LEAVES)} roster leaves, ordered passes and both package completions')
    return result


if __name__ == '__main__':
    main()
