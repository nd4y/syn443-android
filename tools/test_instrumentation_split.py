import copy
from contextlib import ExitStack
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

from run_packaged_instrumentation import (
    InstrumentationInterrupted, LIFECYCLE_CLASS, LIFECYCLE_SECONDS,
    main, merge_phases, source_inventory,
)


OTHER = ('io.syn443.android.ExampleTest', 'ordinaryCase')
LIFECYCLE = {(LIFECYCLE_CLASS, 'case' + str(i)) for i in range(27)}
EXPECTED = frozenset({OTHER} | LIFECYCLE)


def suite(identities):
    result = ET.Element('testsuite')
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


class InstrumentationSplitTest(unittest.TestCase):
    def test_current_source_inventory_covers_every_identity_and_exact_lifecycle_class(self):
        observed = source_inventory(Path(__file__).resolve().parents[1])
        self.assertEqual(27, sum(owner == LIFECYCLE_CLASS for owner, _ in observed))
        self.assertIn((LIFECYCLE_CLASS, "repeatedStopAfterControllerDeathRetiresFrozenTunOwnerWithoutRestart"), observed)
        self.assertIn((LIFECYCLE_CLASS, "controllerDeathBeforeIdentityLockRetiresFrozenTunOwnerBeforeRestart"), observed)
        self.assertIn((LIFECYCLE_CLASS, "nativeNetworkAcknowledgementRestoresTrafficWithoutDiagnosticConsent"), observed)
        self.assertIn((LIFECYCLE_CLASS, "retainedTunStopsAndRestoresDnsAndIpv6ForAnotherUid"), observed)
        self.assertIn((LIFECYCLE_CLASS, "unavailableNetBirdKeepsSplitDnsPrivateAndAssignedHttpReachableForAnotherUid"), observed)
        self.assertGreater(len(observed), 790)

    def test_simple_source_inventory_matches_all_methods_without_discovery_or_dummy_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source(root, 'VpnLifecycleTest', [name for _, name in sorted(LIFECYCLE)])
            source(root, 'ExampleTest', [OTHER[1]])
            self.assertEqual(EXPECTED, source_inventory(root))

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
        merged = merge_phases(suite({OTHER}), suite(LIFECYCLE), EXPECTED)
        self.assertEqual(str(len(EXPECTED)), merged.get('tests'))
        self.assertEqual(EXPECTED, {(c.get('classname'), c.get('name')) for c in merged})

    def test_merge_rejects_missing_foreign_duplicate_and_wrong_partition_identities(self):
        ordinary, lifecycle = suite({OTHER}), suite(LIFECYCLE)
        duplicate = copy.deepcopy(ordinary)
        duplicate.append(copy.deepcopy(duplicate[0]))
        invalid = [(suite(set()), lifecycle), (ordinary, suite(set(list(LIFECYCLE)[1:]))),
                   (suite({('io.syn443.android.ForeignTest', 'value')}), lifecycle),
                   (duplicate, lifecycle), (suite({OTHER} | LIFECYCLE), lifecycle)]
        for first, second in invalid:
            with self.subTest(first=len(first), second=len(second)), self.assertRaises(ValueError):
                merge_phases(first, second, EXPECTED)

    def test_merge_cannot_convert_any_nonpassing_phase_into_acceptance(self):
        for tag in ('failure', 'error', 'skipped'):
            for phase in (0, 1):
                phases = [suite({OTHER}), suite(LIFECYCLE)]
                ET.SubElement(phases[phase][0], tag)
                with self.subTest(tag=tag, phase=phase), self.assertRaises(ValueError):
                    merge_phases(*phases, EXPECTED)

    def invoke(self, root, dispatch):
        source(root, 'VpnLifecycleTest', [name for _, name in sorted(LIFECYCLE)])
        source(root, 'ExampleTest', [OTHER[1]])
        (root / 'build-manifest.json').write_text('{}')
        environment = dict(GITHUB_ACTIONS='true', SYN443_CI_AVD='syn443-ci', GITHUB_RUN_ID='12',
                           GITHUB_RUN_ATTEMPT='1', RUNNER_TEMP=str(root))
        with ExitStack() as stack:
            stack.enter_context(mock.patch.dict('os.environ', environment, clear=True))
            stack.enter_context(mock.patch('sys.argv', ['runner', 'run', '--timeout-seconds', '1500']))
            stack.enter_context(mock.patch('run_packaged_instrumentation.__file__', str(root / 'tools/runner.py')))
            stack.enter_context(mock.patch('run_packaged_instrumentation.verify_apks'))
            stack.enter_context(mock.patch('run_packaged_instrumentation.subprocess.check_output',
                                          side_effect=['a' * 40, b'emulator-5554\n', b'syn443-ci\nOK\n']))
            stack.enter_context(mock.patch('run_packaged_instrumentation.collect_instrumentation', side_effect=dispatch))
            main()

    def test_actual_normal_entry_uses_two_exact_filters_budgets_and_complete_aggregate(self):
        calls = []
        def dispatch(command, *, timeout, timing):
            calls.append((command, timeout))
            values = {OTHER} if 'notClass' in command else LIFECYCLE
            return subprocess.CompletedProcess(command, 0, stdout=stream(values))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.invoke(root, dispatch)
            path = root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml'
            self.assertEqual(len(EXPECTED), len(ET.parse(path).getroot()))
        self.assertEqual([1500, 600], [timeout for _, timeout in calls])
        for (command, _), key in zip(calls, ('notClass', 'class')):
            self.assertEqual(['-e', key, LIFECYCLE_CLASS], command[-4:-1])
            self.assertEqual('io.syn443.android.test/io.syn443.android.EnrollmentDriver', command[-1])
            self.assertNotIn('log', command)
            self.assertNotIn('syn443RequireLockdown', command)

    def test_each_phase_interruption_keeps_final_aggregate_absent_and_never_dispatches_a_retry(self):
        for stop in (1, 2):
            calls = []
            def dispatch(command, *, timeout, timing):
                calls.append(command)
                if len(calls) == stop:
                    raise subprocess.TimeoutExpired(command, timeout, output=b'INSTRUMENTATION_STATUS: partial')
                return subprocess.CompletedProcess(command, 0, stdout=stream({OTHER}))
            with self.subTest(stop=stop), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                path = root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml'
                path.parent.mkdir(parents=True)
                path.write_text('stale prior pass')
                with self.assertRaises(InstrumentationInterrupted):
                    self.invoke(root, dispatch)
                self.assertFalse(path.exists())
                self.assertEqual(stop, len(calls))

    def test_malformed_or_wrong_partition_results_do_not_dispatch_lifecycle_or_create_aggregate(self):
        for raw in (b'INSTRUMENTATION_CODE: -1\n', stream(LIFECYCLE)):
            calls = []
            def dispatch(command, *, timeout, timing):
                calls.append(command)
                return subprocess.CompletedProcess(command, 0, stdout=raw)
            with self.subTest(raw=len(raw)), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with self.assertRaises(ValueError):
                    self.invoke(root, dispatch)
                self.assertEqual(1, len(calls))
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
        shell = (root / 'tools/run_emulator_tests.sh').read_text()
        self.assertIn('instrumentation_seconds + 600 + 120', shell)
        workflow = (root / '.github/workflows/ci.yml').read_text()
        self.assertIn("timeout-minutes: ${{ matrix.api == '37.0' && 110 || matrix.api == 35 && 100 || 80 }}", workflow)
        self.assertIn("api: [29, 35, '37.0']", workflow)

    def test_actual_case_failure_stops_before_second_phase_without_an_aggregate(self):
        calls = []
        def dispatch(command, *, timeout, timing):
            calls.append(command)
            raw = stream({OTHER}).replace(b'INSTRUMENTATION_STATUS_CODE: 0\n',
                                         b'INSTRUMENTATION_STATUS_CODE: -2\n')
            return subprocess.CompletedProcess(command, 0, stdout=raw)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(SystemExit):
                self.invoke(root, dispatch)
            self.assertEqual(1, len(calls))
            self.assertFalse((root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml').exists())
            failed = ET.parse(root / 'public-evidence/emulator/instrumentation-phase-failure.xml').getroot()
            self.assertEqual(1, len(failed))
            self.assertIsNotNone(failed.find('.//failure'))

    def test_foreign_lifecycle_response_cannot_borrow_the_successful_main_outcomes(self):
        calls = []
        def dispatch(command, *, timeout, timing):
            calls.append(command)
            return subprocess.CompletedProcess(command, 0, stdout=stream({OTHER}))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(ValueError):
                self.invoke(root, dispatch)
            self.assertEqual(2, len(calls))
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
