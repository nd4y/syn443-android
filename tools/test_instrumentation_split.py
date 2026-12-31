import ast
import copy
from contextlib import ExitStack, nullcontext
from itertools import combinations
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

from run_packaged_instrumentation import (
    ADMIN_LOGIN_CLASSES, ADMIN_LOGIN_SECONDS, ADMIN_UI_CLASSES, ADMIN_UI_COUNT, ADMIN_UI_SECONDS,
    CHAT_STORAGE_CLASS, CHAT_STORAGE_SECONDS, INVITATION_CLASSES, INVITATION_COUNT, INVITATION_SECONDS,
    EDITOR_UI_CLASSES, EDITOR_UI_COUNTS, EDITOR_UI_SECONDS,
    InstrumentationInterrupted, LIFECYCLE_CLASS, LIFECYCLE_SECONDS,
    LOCAL_ROUTE_CLASSES, LOCAL_ROUTE_SECONDS, STATE_UI_CLASSES, STATE_UI_COUNTS, STATE_UI_SECONDS,
    TRIAL_HOST_CLASS, TRIAL_HOST_SECONDS,
    main, merge_phases, phase_inventory, separate_classes, source_inventory,
)


def registered_cases():
    # Read the acceptance gate's literals without importing its executable checks.
    tree = ast.parse(Path(__file__).with_name('check_test_evidence.py').read_text(encoding='utf-8'))

    def literal(name):
        declaration, = (node for node in ast.walk(tree) if isinstance(node, ast.Assign)
                        and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                        and node.targets[0].id == name)
        return ast.literal_eval(declaration.value)

    package = literal('local_route_package')
    local = {package + owner: names for owner, names in literal('local_route_tests').items()}
    return local, literal('ADMIN_INVITATION_REQUIRED')['emulator']


OTHER = ('io.syn443.android.ExampleTest', 'ordinaryCase')
LIFECYCLE = {(LIFECYCLE_CLASS, 'case' + str(i)) for i in range(30)}
LOCAL_REGISTRY, INVITATION_REGISTRY = registered_cases()
LOCAL_CLASSES = tuple(LOCAL_REGISTRY)
LOCAL_ROUTES = {(owner, method) for owner in LOCAL_CLASSES for method in ('firstCase', 'secondCase')}
ADMIN_CLASSES = ('io.syn443.android.LoginControllerTest', 'io.syn443.android.AdminOperationRouteTest')
ADMIN_LOGIN = {(owner, method) for owner in ADMIN_CLASSES for method in ('firstCase', 'secondCase')}
# Pin method identities independently of the runner's class counts and
# the current Kotlin sources, including same-size replacements.
STATE_METHODS = {
    'io.syn443.android.AccountNavigationTest': (
        'cachedPolicyShowsUpdateFailureOnlyWhileOfflineAccessIsAuthorized',
        'signedServiceKeepsPortalSeparateFromDeviceLoginAndRevokesItsShortcut',
        'lateAccountSnapshotsKeepConnectionMountedUntilScreenRemoval',
        'restartingCannotLaunchThePreviousBrowserRequest',
        'stalledLoginReleasesBothActionsWithoutSubmittingTwice',
        'largeTypePreservesStartCancelAndDisconnectActions',
    ),
    'io.syn443.android.NetBirdProfileStateTest': (
        'plannedProvidersNeverInspectNetBirdAndReturnOnlyTheirAvailability',
        'overlayControlTransportRequiresMatchingNetBirdEvidenceAndNeverClaimsAPeerPath',
        'overlayHealthSeparatesControlPeerPathAndAssignedTargetWithoutIdentifiers',
        'overlayHealthRejectsStaleConflictingAndIncompleteEvidenceAtPageAndTimeLimits',
        'overlayHealthRechecksReadyOwnerGenerationEpochAndRevision',
        'peerRowsAndSummaryRejectConflictingOrRetiredPathEvidence',
        'currentUpstreamAndRelayRequireMatchingProfileEvidence',
        'tcpPathNeedsFreshMatchingVlessAndRejectsDirect',
        'tcpPathAndSelectedProxyChangeIndependentlyOnScreen',
        'upstreamAndRelayWithdrawAndRecoverOnScreen',
        'peerScreenWithdrawsContradictoryPathAndRestoresConfirmedRelay',
        'overlayHealthSummaryLimitsClaimsToCurrentPageAndClearsRetiredPeers',
        'runningProfileEvidenceRequiresAReadyCurrentOwnerAndSuppressesRetiredRows',
        'registrationReceiptDoesNotOverrideAFailedOrStaleConnection',
        'profileWithoutNetBirdHasOneExplanationAndConfiguredModuleKeepsItsControls',
        'mainConnectionUsesFreshScopedControlChannelsWithoutPromotingPeerResults',
        'statusDoesNotReuseOverlayObservationFromAnotherGenerationOrPhysicalNetwork',
        'primaryScreenShowsOverlayLimitationAlongsideRunningVPN',
    ),
    'io.syn443.android.PackagedSharedIngressTest': (
        'packagedSharedIngressRefusalRecoversBothGroupsWithoutExitPenalty',
        'packagedSharedSshResponseRecoversWithoutExitPenalty',
        'packagedSharedDnsFailureRecoversBothGroupsWithoutPathPenalty',
    ),
    'io.syn443.android.AdminEditorRouteTest': (
        'explicitDeviceRestoreRequiresConfirmationAgainstTheDisplayedCard',
        'routeReadsDeviceAndExplicitlySavesPreviewsAndConfirmsOneBoundPublication',
        'explicitFirstAssignmentOpensOnlyTheSelectedServerDraftWithoutPublishing',
        'stopRemovalAndHostRecreationClearUnsavedRamWithoutAutomaticEditorCommands',
        'busyPreviewBlocksDuplicatesAndStopCancelsItBeforeLateResultCanReopenEditor',
        'finiteEditorErrorPreservesDisplayAndReauthenticationClearsPrivilegedRamWithoutAutoLogin',
    ),
}
STATE_OWNERS = tuple(STATE_METHODS)
STATE_CASES = {(owner, method) for owner, methods in STATE_METHODS.items() for method in methods}
EDITOR_METHODS = {
    'io.syn443.android.AdminEditorUiTest': (
        'dnsPromotionRequiresAnExplicitParentAndShowsOnlyReadOnlyRecipientProjection',
        'expiredOrUnsupportedPromotionShowsNoRecipientProjectionOrDestinationAction',
        'reviewedPromotionShowsExplicitDestinationSaveAndReportsItsIndependentOutcome',
        'unknownDestinationDraftRequiresExplicitSealConfirmation',
        'destinationDraftSealRejectsUnavailableOrStaleConfirmation',
        'smallEditorSeparatesLocalSaveServerDraftAndPreviewAndShowsParentProvenance',
        'offlineDraftNeedsExplicitSavedRecheckAndOffersNoServerMutation',
        'sixtyFourPagesExposeFullRangeWithoutTruncatingOrJoiningProposalOnMain',
        'splittingFullPagePreservesUnicodeAndReviewUntilContentChanges',
        'fullPageOffersNoLayoutMutationAtCapacityOrWithReadOnlyAccess',
        'localEditPermanentlyInvalidatesSameReviewAcrossAcknowledgementAndBusyPhaseUpdates',
        'publicationNeedsExplicitRecipientConfirmationAndSendsOriginalBindingOnlyOnce',
        'lateConfirmationExpiryAndSameBindingDeadlineExtensionNeverPublish',
        'busyAndReadOnlyStatesBlockMutationWhilePhaseAndClockCannotBypassReview',
        'reauthenticationRetainsUnacknowledgedDraftAndUnknownErrorsStayFinite',
        'uncertainAndConflictRequireExplicitReconciliationAndNeverAutomaticallySend',
        'unassignedAndLimitedModesOfferFullPanelWithoutFirstConfigurationOrVpnClaims',
        'presentationModelOwnsBoundedPagesAndRejectsInvalidUtf16BeforeRendering',
    ),
    'io.syn443.android.AdminTrialUiTest': (
        'trialCheckRequiresOneLiveRecipientAndOneExplicitTap',
        'trialProgressAndResultStaySeparateFromPublication',
        'trialReviewRefusesStaleBusyEditedAndExpiredActions',
    ),
    'io.syn443.android.AdminTrialRouteTest': (
        'trialRouteDispatchesOneBoundReviewAndWaitsForVerifiedResult',
        'trialPauseRetiresOwnerAndRejectsLateReplyAfterNewPreview',
        'trialRouteDiscardsResultsAfterGenerationChangeOrDisposal',
        'trialRouteExpiresAndPreservesUnsentEditsAcrossPause',
        'trialRouteExplicitConfirmationKeepsSameOwnerUntilStop',
        'trialRouteRejectedConfirmationImmediatelyReleasesOwner',
        'trialRouteRevokesUnconfirmedOfferAcrossFocusLossAndPause',
        'trialRouteFocusLossDuringCheckRetiresADeferredOffer',
        'trialProgressRestoresAcrossFirstDeadlineWithoutPublishing',
        'trialProgressShowsUnverifiedAndStopsPolling',
        'trialProgressRejectsLateReplyAfterFocusLoss',
        'trialProgressExpiresAtOriginalReviewAndRejectsLateSuccess',
        'trialProgressExpiresAtEarlierRestoreCutoff',
        'trialProgressRejectsChangedGeneration',
        'trialProgressDoesNotExtendALateConfirmation',
        'trialRouteRevokesOfferWhenPublicationDialogLosesFocus',
    ),
    'io.syn443.android.AdminTrialConsentTest': (
        'trialOfferNeedsVerifiedCurrentReviewAndBothTimeBounds',
        'trialConsentKeyboardConfirmsOnceAtLargeTextWithoutPublishing',
        'trialConsentExcludesPublicationAndRejectsLateOrRepeatedTaps',
        'trialConsentRetiresOnPauseFocusBusyAndReviewChanges',
    ),
}
EDITOR_OWNERS = tuple(EDITOR_METHODS)
EDITOR_CASES = {(owner, method) for owner, methods in EDITOR_METHODS.items() for method in methods}
UI_CLASSES = tuple('io.syn443.android.' + name for name in (
    'AdminActivationInventoryTest', 'AdminAdvisoryResetUiTest', 'AdminComparisonRouteTest',
    'AdminComparisonUiTest', 'AdminEntryControlsTest', 'AdminNativeUiTest',
    'AdminOperationUiTest', 'AdminPanelEntryTest', 'AdminPublicationUiTest', 'ServiceAdminEntryTest',
))
ADMIN_UI = {(UI_CLASSES[i % len(UI_CLASSES)], f'adminUiCase{i}') for i in range(51)}
INVITE_OWNERS = tuple('io.syn443.android.' + name for name in (
    'AdminInvitationIpcTest', 'AdminInvitationLinkTest', 'AdminInvitationReturnTest', 'AdminInvitationUiTest',
))
INVITATIONS = {identity for identity in INVITATION_REGISTRY if identity[0] in INVITE_OWNERS}
CHAT_CLASS = 'io.syn443.android.ChatStorageTest'
CHAT_STORAGE = {(CHAT_CLASS, 'chatCase' + str(i)) for i in range(24)}
TRIAL_CLASS = 'io.syn443.android.TrialEngineHostTest'
TRIAL_HOST = {
    (TRIAL_CLASS, 'invalidTrialTransactionsCloseEveryDescriptorWithoutClaimingTheHost'),
    (TRIAL_CLASS, 'signedTrialHostCannotOutliveItsOriginalBootDeadline'),
    (TRIAL_CLASS, 'confirmedSessionRestoresOnlyAfterRemoteCandidateExit'),
    (TRIAL_CLASS, 'oneTunCarriesSignedBaselineCandidateAndRestoredBaseline'),
}
EXPECTED = frozenset({OTHER} | STATE_CASES | ADMIN_UI | INVITATIONS | CHAT_STORAGE |
                     LOCAL_ROUTES | EDITOR_CASES | ADMIN_LOGIN | TRIAL_HOST | LIFECYCLE)
PHASES = ({OTHER}, STATE_CASES, ADMIN_UI, INVITATIONS, CHAT_STORAGE, LOCAL_ROUTES,
          EDITOR_CASES, ADMIN_LOGIN, TRIAL_HOST, LIFECYCLE)


def suite(identities):
    result = ET.Element('testsuite', tests=str(len(identities)))
    for classname, name in sorted(identities):
        ET.SubElement(result, 'testcase', classname=classname, name=name)
    return result


def stream(identities):
    rows = []
    for index, (classname, name) in enumerate(sorted(identities), 1):
        for code in (1, 0):
            for key, value in dict(**{'class': classname}, test=name, current=index,
                                   numtests=len(identities), id='AndroidJUnitRunner').items():
                rows.append(f'INSTRUMENTATION_STATUS: {key}={value}\n')
            rows.append(f'INSTRUMENTATION_STATUS_CODE: {code}\n')
    return (''.join(rows) + 'INSTRUMENTATION_CODE: -1\n').encode()


def source(root, name, methods):
    path = root / ('app/src/androidTest/kotlin/io/syn443/android/' + name + '.kt')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('package io.syn443.android\nclass ' + name + ' {\n' +
                    '\n'.join('@Test fun ' + method + '() {}' for method in methods) + '\n}\n')
    return path


def all_sources(root, missing=None):
    source(root, 'VpnLifecycleTest', [name for _, name in sorted(LIFECYCLE)])
    source(root, 'ExampleTest', [OTHER[1]])
    if missing != TRIAL_CLASS:
        source(root, 'TrialEngineHostTest', [name for _, name in sorted(TRIAL_HOST)])
    if missing != CHAT_CLASS:
        source(root, 'ChatStorageTest', [name for _, name in sorted(CHAT_STORAGE)])
    for owners, cases in ((STATE_OWNERS, STATE_CASES), (UI_CLASSES, ADMIN_UI),
                          (INVITE_OWNERS, INVITATIONS), (EDITOR_OWNERS, EDITOR_CASES)):
        for owner in owners:
            if owner != missing:
                source(root, owner.rsplit('.', 1)[1], sorted(name for cls, name in cases if cls == owner))
    for owner in (*LOCAL_CLASSES, *ADMIN_CLASSES):
        if owner != missing:
            source(root, owner.rsplit('.', 1)[1], ['firstCase', 'secondCase'])


class InstrumentationSplitTest(unittest.TestCase):
    def test_current_source_inventory_covers_every_identity_and_exact_lifecycle_class(self):
        observed = source_inventory(Path(__file__).resolve().parents[1])
        self.assertEqual(30, sum(owner == LIFECYCLE_CLASS for owner, _ in observed))
        self.assertIn((LIFECYCLE_CLASS, "secondUidAccountsConcurrentTcpUdpAcrossBothSwitches"), observed)
        self.assertIn((LIFECYCLE_CLASS, "packagedXhttpCarriesSecondUidIpv6ThroughTun"), observed)
        self.assertIn((LIFECYCLE_CLASS, "packagedSshCarriesXhttpDnsFromSecondUidAndRejectsWrongPin"), observed)
        self.assertIn((LIFECYCLE_CLASS, "repeatedStopAfterControllerDeathRetiresFrozenTunOwnerWithoutRestart"), observed)
        self.assertIn((LIFECYCLE_CLASS, "controllerDeathBeforeIdentityLockRetiresFrozenTunOwnerBeforeRestart"), observed)
        self.assertIn((LIFECYCLE_CLASS, "nativeNetworkAcknowledgementRestoresTrafficWithoutDiagnosticConsent"), observed)
        self.assertIn((LIFECYCLE_CLASS, "retainedTunStopsAndRestoresDnsAndIpv6ForAnotherUid"), observed)
        self.assertIn((LIFECYCLE_CLASS, "unavailableNetBirdKeepsSplitDnsPrivateAndAssignedHttpReachableForAnotherUid"), observed)
        self.assertGreater(len(observed), 790)
        (main_cases, state_ui, admin_ui, invitation, chat_storage, local_routes,
         editor_ui, isolated, trial_host, lifecycle) = phase_inventory(observed)
        self.assertEqual(TRIAL_CLASS, TRIAL_HOST_CLASS)
        self.assertEqual(TRIAL_HOST, trial_host)
        self.assertEqual(STATE_OWNERS, STATE_UI_CLASSES)
        self.assertEqual(dict(zip(STATE_OWNERS, (6, 18, 3, 6), strict=True)), STATE_UI_COUNTS)
        self.assertEqual(33, len(state_ui))
        self.assertEqual(STATE_CASES, state_ui)
        self.assertEqual(10, len(set(UI_CLASSES)))
        self.assertEqual(UI_CLASSES, ADMIN_UI_CLASSES)
        self.assertEqual(51, ADMIN_UI_COUNT)
        self.assertEqual(51, len(admin_ui))
        self.assertEqual({identity for identity in observed if identity[0] in UI_CLASSES}, admin_ui)
        self.assertEqual(EDITOR_OWNERS, EDITOR_UI_CLASSES)
        self.assertEqual(dict(zip(EDITOR_OWNERS, (18, 3, 16, 4), strict=True)), EDITOR_UI_COUNTS)
        self.assertEqual(sum(EDITOR_UI_COUNTS.values()), len(editor_ui))
        self.assertEqual(EDITOR_CASES, editor_ui)
        self.assertEqual(4, len(set(INVITE_OWNERS)))
        self.assertEqual(INVITE_OWNERS, INVITATION_CLASSES)
        self.assertEqual(24, INVITATION_COUNT)
        self.assertEqual(24, len(invitation))
        self.assertEqual(INVITATIONS, invitation)
        self.assertEqual({identity for identity in observed if identity[0] in INVITE_OWNERS}, invitation)
        # Controller and invitation privacy methods still run in the ordinary invocation.
        self.assertLessEqual(set(INVITATION_REGISTRY) - INVITATIONS, main_cases)
        self.assertEqual(CHAT_CLASS, CHAT_STORAGE_CLASS)
        self.assertEqual(24, len(chat_storage))
        self.assertEqual({identity for identity in observed if identity[0] == CHAT_CLASS}, chat_storage)
        self.assertIn((CHAT_CLASS, 'chatSqlChunksPreserveTwentyFiveMiBAndRejectOversize'), chat_storage)
        self.assertIn((CHAT_CLASS, 'chatVideoLateExportFailureDiscardsLargeOriginalBeforeRetry'), chat_storage)
        self.assertEqual(18, len(LOCAL_CLASSES))
        self.assertEqual(LOCAL_CLASSES, LOCAL_ROUTE_CLASSES)
        self.assertEqual({(owner, method) for owner, names in LOCAL_REGISTRY.items() for method in names},
                         local_routes)
        self.assertEqual(ADMIN_CLASSES, ADMIN_LOGIN_CLASSES)
        self.assertEqual(set(ADMIN_CLASSES), {owner for owner, _ in isolated})
        self.assertIn(('io.syn443.android.OperatorReadConsentTest',
                       'shellCanReadOnlyDuringAnExplicitLocalDiagnosticsGrant'), main_cases)
        phases = (main_cases, state_ui, admin_ui, invitation, chat_storage, local_routes,
                  editor_ui, isolated, trial_host, lifecycle)
        self.assertEqual(observed, frozenset().union(*phases))
        self.assertEqual(len(observed), sum(map(len, phases)))
        merged = merge_phases(*(suite(cases) for cases in phases), observed)
        self.assertCountEqual(observed, [(c.get('classname'), c.get('name')) for c in merged])

    def test_exact_local_classes_include_future_methods_but_not_lookalike_owners(self):
        lookalikes = {(CHAT_CLASS + 'Extra', 'firstCase'), ('other.ChatStorageTest', 'secondCase'),
                      (STATE_OWNERS[0] + 'Extra', 'firstCase'), ('other.AccountNavigationTest', 'secondCase'),
                      (UI_CLASSES[0] + 'Extra', 'firstCase'), ('other.AdminNativeUiTest', 'secondCase'),
                      (INVITE_OWNERS[0] + 'Extra', 'firstCase'), ('other.AdminInvitationUiTest', 'secondCase'),
                      (EDITOR_OWNERS[0] + 'Extra', 'firstCase'), ('other.AdminTrialConsentTest', 'secondCase'),
                      (TRIAL_CLASS + 'Extra', 'firstCase'), ('other.TrialEngineHostTest', 'secondCase'),
                      (LOCAL_CLASSES[0] + 'Extra', 'firstCase'),
                      ('other.' + LOCAL_CLASSES[0].rsplit('.', 1)[1], 'secondCase')}
        extra = (LOCAL_CLASSES[-1], 'newRouteMethod')
        self.assertEqual(({OTHER} | lookalikes, STATE_CASES, ADMIN_UI, INVITATIONS, CHAT_STORAGE,
                          LOCAL_ROUTES | {extra}, EDITOR_CASES, ADMIN_LOGIN, TRIAL_HOST, LIFECYCLE),
                         phase_inventory(EXPECTED | lookalikes | {extra}))

    def test_inventory_rejects_empty_phases_and_duplicate_or_overlapping_filter_owners(self):
        for index, cases in enumerate(PHASES):
            with self.subTest(phase=index), self.assertRaisesRegex(ValueError, 'Incomplete instrumentation phase inventory'):
                phase_inventory(EXPECTED - cases)
        for variable in ('LOCAL_ROUTE_CLASSES', 'ADMIN_LOGIN_CLASSES', 'STATE_UI_CLASSES',
                         'ADMIN_UI_CLASSES', 'EDITOR_UI_CLASSES', 'INVITATION_CLASSES'):
            with self.subTest(variable=variable), mock.patch('run_packaged_instrumentation.' + variable, ()):
                with self.assertRaisesRegex(ValueError, 'Incomplete instrumentation phase inventory'):
                    phase_inventory(EXPECTED)
        for extra in (CHAT_CLASS, LOCAL_CLASSES[0], ADMIN_CLASSES[0], STATE_OWNERS[0],
                      UI_CLASSES[0], INVITE_OWNERS[0], EDITOR_OWNERS[0], TRIAL_CLASS, LIFECYCLE_CLASS):
            with self.subTest(owner=extra), \
                    mock.patch('run_packaged_instrumentation.LOCAL_ROUTE_CLASSES', (*LOCAL_CLASSES, extra)), \
                    self.assertRaisesRegex(ValueError, 'Incomplete instrumentation phase inventory'):
                phase_inventory(EXPECTED)

    def test_trial_host_opt_in_requires_all_three_distinct_source_methods(self):
        extra = (TRIAL_CLASS, 'unexpected')
        for identity in TRIAL_HOST:
            for changed in (EXPECTED - {identity}, EXPECTED | {extra}, (EXPECTED - {identity}) | {extra},
                            [*EXPECTED, identity]):
                with self.subTest(method=identity[1], count=len(changed)), self.assertRaisesRegex(
                        ValueError, 'Incomplete instrumentation phase inventory'):
                    phase_inventory(changed)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            all_sources(root)
            source(root, 'TrialEngineHostTest', [name for _, name in sorted(TRIAL_HOST)] + [min(TRIAL_HOST)[1]])
            with self.assertRaisesRegex(ValueError, 'Duplicate instrumented source identity'):
                source_inventory(root)

    def test_simple_source_inventory_matches_all_methods_without_discovery_or_dummy_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            all_sources(root)
            self.assertEqual(EXPECTED, source_inventory(root))
            self.assertEqual(PHASES, phase_inventory(EXPECTED))

    def test_source_inventory_rejects_missing_lifecycle_or_duplicate_methods(self):
        for methods in ([name for _, name in sorted(LIFECYCLE)][1:],
                        [name for _, name in sorted(LIFECYCLE)] + ['unexpected'],
                        [name for _, name in sorted(LIFECYCLE)] + ['case0']):
            with self.subTest(methods=len(methods)), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source(root, 'VpnLifecycleTest', methods)
                source(root, 'ExampleTest', [OTHER[1]])
                with self.assertRaises(ValueError):
                    source_inventory(root)

    def test_source_inventory_rejects_unparsed_annotations_and_wrong_source_class(self):
        for text in ('package io.syn443.android\nclass Other { @Test fun value() {} }',
                     'package io.syn443.android\nclass ExampleTest { @Test(timeout=3) fun value() {} }'):
            with self.subTest(text=text), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source(root, 'VpnLifecycleTest', [name for _, name in sorted(LIFECYCLE)])
                path = source(root, 'ExampleTest', [OTHER[1]])
                path.write_text(text)
                with self.assertRaises(ValueError):
                    source_inventory(root)

    def test_merge_preserves_full_disjoint_union_and_one_copy_of_every_case(self):
        merged = merge_phases(*(suite(cases) for cases in PHASES), EXPECTED)
        self.assertEqual(str(len(EXPECTED)), merged.get('tests'))
        self.assertEqual(EXPECTED, {(c.get('classname'), c.get('name')) for c in merged})

    def test_phase_swaps_are_rejected_even_when_counts_and_global_inventory_match(self):
        for first, second in combinations(range(len(PHASES)), 2):
            phases = [suite(cases) for cases in PHASES]
            phases[first][0], phases[second][0] = phases[second][0], phases[first][0]
            with self.subTest(first=first, second=second), self.assertRaises(ValueError):
                merge_phases(*phases, EXPECTED)

    def test_merge_rejects_missing_foreign_duplicate_and_wrong_partition_identities(self):
        for index, identities in enumerate(PHASES):
            other_phase = PHASES[(index + 1) % len(PHASES)]
            reduced = identities - {min(identities)}
            duplicate = suite(identities)
            duplicate.append(copy.deepcopy(duplicate[0]))
            duplicate.set('tests', str(len(duplicate)))
            invalid = (suite(reduced), suite(reduced | {('io.syn443.android.ForeignTest', 'value')}),
                       duplicate, suite(reduced | {min(other_phase)}), suite(identities | other_phase))
            for bad in invalid:
                phases = [suite(cases) for cases in PHASES]
                phases[index] = bad
                with self.subTest(index=index, size=len(bad)), self.assertRaises(ValueError):
                    merge_phases(*phases, EXPECTED)

    def test_merge_rejects_malformed_xml_and_wrong_test_counts_in_each_phase(self):
        for index in range(len(PHASES)):
            for defect in ('root', 'count', 'case', 'nested'):
                phases = [suite(cases) for cases in PHASES]
                bad = phases[index]
                if defect == 'root':
                    bad.tag = 'testsuites'
                elif defect == 'count':
                    bad.set('tests', str(len(bad) + 1))
                elif defect == 'case':
                    bad[0].tag = 'unknown'
                else:
                    ET.SubElement(bad[0], 'testcase', classname=OTHER[0], name=OTHER[1])
                with self.subTest(index=index, defect=defect), self.assertRaises(ValueError):
                    merge_phases(*phases, EXPECTED)

    def test_merge_cannot_convert_any_nonpassing_phase_into_acceptance(self):
        for tag in ('failure', 'error', 'skipped'):
            for phase in range(len(PHASES)):
                phases = [suite(cases) for cases in PHASES]
                ET.SubElement(phases[phase][0], tag)
                with self.subTest(tag=tag, phase=phase), self.assertRaises(ValueError):
                    merge_phases(*phases, EXPECTED)

    def invoke(self, root, dispatch, seconds=1500, missing=None):
        all_sources(root, missing=missing)
        (root / 'build-manifest.json').write_text('{}')
        environment = dict(GITHUB_ACTIONS='true', SYN443_CI_AVD='syn443-ci', GITHUB_RUN_ID='12',
                           GITHUB_RUN_ATTEMPT='1', RUNNER_TEMP=str(root))
        with ExitStack() as stack:
            stack.enter_context(mock.patch.dict('os.environ', environment, clear=True))
            stack.enter_context(mock.patch('sys.argv', ['runner', 'run', '--timeout-seconds', str(seconds)]))
            stack.enter_context(mock.patch('run_packaged_instrumentation.__file__', str(root / 'tools/runner.py')))
            stack.enter_context(mock.patch('run_packaged_instrumentation.verify_apks'))
            stack.enter_context(mock.patch('run_packaged_instrumentation.subprocess.check_output',
                                          side_effect=['a' * 40, b'emulator-5554\n', b'syn443-ci\nOK\n']))
            ssh = ['-e', 'tunSshPort', '12345', '-e', 'tunSshHost', 'one', '-e', 'tunSshOther', 'two']
            stack.enter_context(mock.patch('run_packaged_instrumentation.tun_peer', return_value=nullcontext(ssh)))
            stack.enter_context(mock.patch('run_packaged_instrumentation.collect_instrumentation', side_effect=dispatch))
            main()

    def test_actual_normal_entry_uses_ten_exact_filters_budgets_and_complete_aggregate(self):
        excluded = (LIFECYCLE_CLASS, *ADMIN_CLASSES, *LOCAL_CLASSES, CHAT_CLASS,
                    *UI_CLASSES, *INVITE_OWNERS, *STATE_OWNERS, *EDITOR_OWNERS, TRIAL_CLASS)
        self.assertEqual(excluded, separate_classes())
        filters = [('notClass', ','.join(excluded)),
                   ('class', ','.join(STATE_OWNERS)),
                   ('class', ','.join(UI_CLASSES)),
                   ('class', ','.join(INVITE_OWNERS)),
                   ('class', CHAT_CLASS),
                   ('class', ','.join(LOCAL_CLASSES)), ('class', ','.join(EDITOR_OWNERS)),
                   ('class', ','.join(ADMIN_CLASSES)),
                   ('class', TRIAL_CLASS), ('class', LIFECYCLE_CLASS)]
        for seconds in (1200, 1500):
            calls = []
            def dispatch(command, *, timeout, timing):
                calls.append((command, timeout))
                self.assertFalse(path.exists())
                return subprocess.CompletedProcess(command, 0, stdout=stream(PHASES[len(calls) - 1]))
            with self.subTest(seconds=seconds), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                path = root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml'
                self.invoke(root, dispatch, seconds=seconds)
                cases = ET.parse(path).getroot()
                self.assertEqual(len(EXPECTED), len(cases))
                self.assertEqual(EXPECTED, {(c.get('classname'), c.get('name')) for c in cases})
                self.assertEqual([identity for phase in PHASES for identity in sorted(phase)],
                                 [(c.get('classname'), c.get('name')) for c in cases])
                self.assertEqual([seconds, 300, 360, 420, 240, 360, 420, 600, 90, 600],
                                 [timeout for _, timeout in calls])
                for (command, _), (key, value) in zip(calls, filters, strict=True):
                    self.assertEqual(['-e', key, value], command[-4:-1])
                    self.assertEqual(1, command.count('notClass') + command.count('class'))
                    self.assertEqual('io.syn443.android.test/io.syn443.android.EnrollmentDriver', command[-1])
                    self.assertNotIn('log', command)
                    self.assertNotIn('syn443RequireLockdown', command)
                    self.assertEqual(1, command.count('syn443CiFixtureWifi'))
                    wifi = command.index('syn443CiFixtureWifi')
                    self.assertEqual(['-e', 'syn443CiFixtureWifi', 'api29-open'], command[wifi - 1:wifi + 2])
                    if value == ','.join(EDITOR_OWNERS):
                        self.assertEqual(['-e', 'syn443CiFixtureWifi', 'api29-open'], command[-7:-4])
                    self.assertEqual(int(value == TRIAL_CLASS), command.count('syn443CiTrialHost'))
                    if value == TRIAL_CLASS:
                        self.assertEqual(['-e', 'syn443CiTrialHost', 'disposable'], command[-7:-4])
                    for key in ('tunSshPort', 'tunSshHost', 'tunSshOther'):
                        self.assertEqual(int(value == LIFECYCLE_CLASS), command.count(key))
                    self.assertFalse(any(arg.startswith('packagedSsh') for arg in command))
                    for argument in ('syn443PreparedRoute', 'syn443PreparedRouteDigest'):
                        self.assertEqual(int(value == ','.join(LOCAL_CLASSES)), command.count(argument))

    def test_changed_chat_storage_inventory_cannot_silently_change_the_required_count(self):
        for changed in (EXPECTED - {min(CHAT_STORAGE)}, EXPECTED | {(CHAT_CLASS, 'anotherCase')}):
            with self.subTest(count=len(changed)), self.assertRaisesRegex(ValueError, 'Incomplete instrumentation phase inventory'):
                phase_inventory(changed)

    def test_state_and_editor_ui_require_each_class_count_even_at_the_right_total(self):
        for owners, methods in ((STATE_OWNERS, STATE_METHODS), (EDITOR_OWNERS, EDITOR_METHODS)):
            for index, owner in enumerate(owners):
                identity = owner, methods[owner][0]
                moved = (EXPECTED - {identity}) | {(owners[index - 1], identity[1])}
                self.assertEqual(len(EXPECTED), len(moved))
                for changed in (EXPECTED - {identity}, EXPECTED | {(owner, 'anotherCase')},
                                moved, [*EXPECTED, identity]):
                    with self.subTest(owner=owner, count=len(changed)), self.assertRaisesRegex(
                            ValueError, 'Incomplete instrumentation phase inventory'):
                        phase_inventory(changed)

    def test_admin_ui_requires_the_exact_owner_set_even_at_the_right_count(self):
        missing = {identity for identity in ADMIN_UI if identity[0] == UI_CLASSES[0]}
        replacements = {(UI_CLASSES[1], name) for _, name in missing}
        self.assertEqual(len(EXPECTED), len((EXPECTED - missing) | replacements))
        for changed in (EXPECTED - {min(ADMIN_UI)}, EXPECTED | {(UI_CLASSES[0], 'anotherCase')},
                        (EXPECTED - missing) | replacements):
            with self.subTest(count=len(changed)), self.assertRaisesRegex(ValueError, 'Incomplete instrumentation phase inventory'):
                phase_inventory(changed)

    def test_invitation_requires_all_four_owners_even_at_the_right_count(self):
        for changed in (EXPECTED - {min(INVITATIONS)}, EXPECTED | {(INVITE_OWNERS[0], 'anotherCase')}):
            with self.subTest(count=len(changed)), self.assertRaisesRegex(ValueError, 'Incomplete instrumentation phase inventory'):
                phase_inventory(changed)
        for index, owner in enumerate(INVITE_OWNERS):
            missing = {identity for identity in INVITATIONS if identity[0] == owner}
            replacements = {(INVITE_OWNERS[index - 1], name) for _, name in missing}
            changed = (EXPECTED - missing) | replacements
            self.assertEqual(len(EXPECTED), len(changed))
            with self.subTest(owner=owner), self.assertRaisesRegex(ValueError, 'Incomplete instrumentation phase inventory'):
                phase_inventory(changed)

    def test_missing_required_phase_class_stops_before_dispatch(self):
        for missing in (CHAT_CLASS, TRIAL_CLASS, *STATE_OWNERS, *UI_CLASSES, *INVITE_OWNERS,
                        *LOCAL_CLASSES, *EDITOR_OWNERS, *ADMIN_CLASSES):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                path = root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml'
                path.parent.mkdir(parents=True)
                path.write_text('stale prior pass')
                dispatch = mock.Mock()
                with self.assertRaisesRegex(ValueError, 'Incomplete instrumentation phase inventory'):
                    self.invoke(root, dispatch, missing=missing)
                dispatch.assert_not_called()
                self.assertFalse(path.exists())

    def test_each_phase_interruption_keeps_final_aggregate_absent_and_never_dispatches_a_retry(self):
        for stop in range(1, len(PHASES) + 1):
            calls = []
            def dispatch(command, *, timeout, timing):
                calls.append(command)
                if len(calls) == stop:
                    raise subprocess.TimeoutExpired(command, timeout, output=b'INSTRUMENTATION_STATUS: partial')
                return subprocess.CompletedProcess(command, 0, stdout=stream(PHASES[len(calls) - 1]))
            with self.subTest(stop=stop), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                path = root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml'
                path.parent.mkdir(parents=True)
                path.write_text('stale prior pass')
                with self.assertRaises(InstrumentationInterrupted):
                    self.invoke(root, dispatch)
                self.assertFalse(path.exists())
                self.assertEqual(stop, len(calls))

    def test_malformed_or_wrong_partition_results_stop_each_phase_without_an_aggregate(self):
        for index, phase in enumerate(PHASES):
            first, *rest = sorted(phase)
            invalid = [b'INSTRUMENTATION_CODE: -1\n', stream(PHASES[index - 1]),
                       stream([(first[0], 'anotherCase'), *rest])]
            if rest:
                # Duplicate one result in place of another at the original count.
                invalid.append(stream([rest[0], *rest]))
            for raw in invalid:
                calls = []
                def dispatch(command, *, timeout, timing):
                    position = len(calls)
                    calls.append(command)
                    output = raw if position == index else stream(PHASES[position])
                    return subprocess.CompletedProcess(command, 0, stdout=output)
                with self.subTest(index=index, raw=len(raw)), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    with self.assertRaises(ValueError):
                        self.invoke(root, dispatch)
                    self.assertEqual(index + 1, len(calls))
                    self.assertFalse((root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml').exists())

    def test_reinstall_restores_vpn_permissions_before_external_ui_cases(self):
        shell = Path(__file__).with_name('run_emulator_tests.sh').read_text()
        setup, after = shell.split('prepare_vpn_permissions() {', 1)
        self.assertIn('python3 tools/run_invitation_camera_permission.py', setup)
        self.assertIn('test "${SYN443_CI_AVD:-}" = syn443-ci', setup)
        permissions, rest = after.split('\n}\n', 1)
        self.assertIn('adb -e shell appops set io.syn443.android ACTIVATE_VPN allow', permissions)
        self.assertIn('if [ "$emulator_sdk" -ge 33 ]; then\n'
                      '    adb -e shell pm grant io.syn443.android android.permission.POST_NOTIFICATIONS\n'
                      '  fi', permissions)
        self.assertTrue(rest.startswith('prepare_vpn_permissions\n'))
        fresh = rest.split('install_fresh_vpn_fixture() {', 1)[1].split('\n}', 1)[0]
        self.assertIn('adb -e uninstall io.syn443.android\n', fresh)
        self.assertIn('adb -e install -r', fresh)
        self.assertGreater(fresh.index('prepare_vpn_permissions'), fresh.rindex('adb -e install -r'))

    def test_job_cleanup_margin_preserves_lifecycle_deadline_and_required_apis(self):
        root = Path(__file__).resolve().parents[1]
        self.assertEqual(600, LIFECYCLE_SECONDS)
        self.assertEqual(90, TRIAL_HOST_SECONDS)
        self.assertEqual(600, ADMIN_LOGIN_SECONDS)
        self.assertEqual(420, EDITOR_UI_SECONDS)
        self.assertEqual(300, STATE_UI_SECONDS)
        self.assertEqual(360, ADMIN_UI_SECONDS)
        self.assertEqual(420, INVITATION_SECONDS)
        self.assertEqual(360, LOCAL_ROUTE_SECONDS)
        self.assertEqual(240, CHAT_STORAGE_SECONDS)
        shell = (root / 'tools/run_emulator_tests.sh').read_text()
        self.assertIn('instrumentation_seconds=1200\n'
                      'if [ "$emulator_sdk" = 37 ]; then instrumentation_seconds=1500; fi', shell)
        self.assertIn('timeout --signal=TERM --kill-after=20s "$((instrumentation_seconds + 2400))s"', shell)
        workflow = (root / '.github/workflows/ci.yml').read_text()
        self.assertIn("timeout-minutes: ${{ matrix.api == 35 && 195 || 180 }}", workflow)
        self.assertIn("api: [29, 35, '37.0']", workflow)
        for api, job_minutes, other_minutes in ((29, 180, 120), (35, 195, 135), (37, 180, 115)):
            with self.subTest(api=api):
                ordinary = 1500 if api == 37 else 1200
                wrapper = ordinary + 2400
                self.assertEqual(3900 if api == 37 else 3600, wrapper)
                self.assertEqual(other_minutes * 60, job_minutes * 60 - wrapper)
                ceilings = (ordinary + STATE_UI_SECONDS + ADMIN_UI_SECONDS + INVITATION_SECONDS +
                            CHAT_STORAGE_SECONDS + LOCAL_ROUTE_SECONDS + EDITOR_UI_SECONDS +
                            ADMIN_LOGIN_SECONDS + TRIAL_HOST_SECONDS + LIFECYCLE_SECONDS)
                self.assertEqual(4890 if api == 37 else 4590, ceilings)
                self.assertEqual(990, ceilings - wrapper)
                self.assertGreater(ceilings, wrapper)

    def test_actual_case_failure_stops_each_phase_without_an_aggregate(self):
        for stop in range(1, len(PHASES) + 1):
            calls = []
            def dispatch(command, *, timeout, timing):
                calls.append(command)
                raw = stream(PHASES[len(calls) - 1])
                if len(calls) == stop:
                    raw = raw.replace(b'INSTRUMENTATION_STATUS_CODE: 0\n',
                                      b'INSTRUMENTATION_STATUS_CODE: -2\n', 1)
                return subprocess.CompletedProcess(command, 0, stdout=raw)
            with self.subTest(stop=stop), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with self.assertRaises(SystemExit):
                    self.invoke(root, dispatch)
                self.assertEqual(stop, len(calls))
                self.assertFalse((root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml').exists())
                failed = ET.parse(root / 'public-evidence/emulator/instrumentation-phase-failure.xml').getroot()
                self.assertEqual(len(PHASES[stop - 1]), len(failed))
                self.assertEqual(PHASES[stop - 1], {(c.get('classname'), c.get('name')) for c in failed})
                self.assertEqual(1, len(failed.findall('.//failure')))

    def test_later_phases_cannot_borrow_earlier_outcomes(self):
        for stop in range(2, len(PHASES) + 1):
            calls = []
            def dispatch(command, *, timeout, timing):
                calls.append(command)
                cases = PHASES[len(calls) - 1]
                if len(calls) == stop:
                    cases = (cases - {min(cases)}) | {OTHER}
                return subprocess.CompletedProcess(command, 0, stdout=stream(cases))
            with self.subTest(stop=stop), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with self.assertRaises(ValueError):
                    self.invoke(root, dispatch)
                self.assertEqual(stop, len(calls))
                self.assertFalse((root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml').exists())

    def test_rejected_source_inventory_clears_stale_aggregate_without_any_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml'
            path.parent.mkdir(parents=True)
            path.write_text('stale prior pass')
            dispatch = mock.Mock()
            with mock.patch('run_packaged_instrumentation.source_inventory', side_effect=ValueError('bad inventory')):
                with self.assertRaises(ValueError):
                    self.invoke(root, dispatch)
            dispatch.assert_not_called()
            self.assertFalse(path.exists())


if __name__ == '__main__':
    unittest.main()
