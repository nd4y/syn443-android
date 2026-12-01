import copy
from contextlib import redirect_stdout
import io
from itertools import product
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import json
import re

from build_manifest import APKS, apk_record
from run_packaged_instrumentation import (
    LARGE_TEXT_CLASS, LARGE_TEXT_CODES, LARGE_TEXT_METHODS, LARGE_TEXT_STAGES,
    VPN_FIXTURE_HELPERS, VPN_FIXTURE_METHODS,
    deadline_failure, parse_run, verify_apks,
    main,
)


def event(name, position, code):
    fields = {'class': 'io.syn443.android.ExampleTest', 'test': name, 'current': position,
              'numtests': 2, 'id': 'AndroidJUnitRunner'}
    return ''.join(f'INSTRUMENTATION_STATUS: {key}={value}\n' for key, value in fields.items()) + f'INSTRUMENTATION_STATUS_CODE: {code}\n'


START = event('firstCase', 1, 1)
PASS = event('firstCase', 1, 0)
SECOND = event('secondCase', 2, 1)
END = 'INSTRUMENTATION_CODE: -1\n'


class VpnFixtureDiagnosticsTest(unittest.TestCase):
    def parse(self, stack, *, method='realTunTrafficAndExplicitStop', owner='VpnLifecycleTest', code=-2):
        pending = SECOND.replace('ExampleTest', owner).replace('secondCase', method)
        result = event(method, 2, code).replace('ExampleTest', owner)
        result = result.replace('INSTRUMENTATION_STATUS_CODE:', stack + 'INSTRUMENTATION_STATUS_CODE:')
        output = io.StringIO()
        with redirect_stdout(output):
            suite = parse_run(START + PASS + pending + result + END)
        return output.getvalue(), suite

    def test_airplane_guard_publishes_only_four_closed_codes_without_shell_comparison(self):
        for reason in ('enabled', 'disabled', 'unexpected', 'no_result'):
            for suffix in ('<enabled> but was:<synthetic-private-output>', '<en[abled]> but was:<di[sabled]>',
                           '<enabled> but was:<', '<enabled> but was:<>'):
                stack = ('INSTRUMENTATION_STATUS: stack=org.junit.ComparisonFailure: '
                         f'SYN443_VPN_FIXTURE_V1 airplane={reason} expected:{suffix}\n'
                         'synthetic-private-continuation\n')
                output, suite = self.parse(stack)
                self.assertIn('VPN fixture airplane guard: ' + reason, output.splitlines())
                for private in ('SYN443_VPN_FIXTURE_V1', 'synthetic-private', 'expected:', 'but was:'):
                    self.assertNotIn(private, output)
                self.assertIsNotNone(suite[1].find('failure'))

    def test_airplane_guard_rejects_foreign_case_exception_prefix_and_unlisted_code(self):
        valid = ('INSTRUMENTATION_STATUS: stack=org.junit.ComparisonFailure: '
                 'SYN443_VPN_FIXTURE_V1 airplane=disabled expected:<enabled> but was:<disabled>\n')
        for stack, method, owner in (
            (valid, 'secondCase', 'VpnLifecycleTest'),
            (valid, 'realTunTrafficAndExplicitStop', 'ExampleTest'),
            (valid.replace('org.junit.ComparisonFailure', 'private.Exception'), 'realTunTrafficAndExplicitStop', 'VpnLifecycleTest'),
            (valid.replace('airplane=disabled', 'airplane=private-value'), 'realTunTrafficAndExplicitStop', 'VpnLifecycleTest'),
            (valid.replace('SYN443_VPN_FIXTURE_V1', 'SYN443_VPN_FIXTURE_V2'), 'realTunTrafficAndExplicitStop', 'VpnLifecycleTest'),
            (valid.replace('disabled expected:', 'disabled private expected:'), 'realTunTrafficAndExplicitStop', 'VpnLifecycleTest'),
            (valid.replace(' expected:', ' unexpected:'), 'realTunTrafficAndExplicitStop', 'VpnLifecycleTest'),
        ):
            output, suite = self.parse(stack, method=method, owner=owner)
            self.assertNotIn('VPN fixture airplane guard:', output)
            self.assertNotIn('private-value', output)
            self.assertIsNotNone(suite[1].find('failure'))

    def test_only_first_exact_fixture_frame_adds_a_line_without_replacing_test_location(self):
        for helper in VPN_FIXTURE_HELPERS:
            stack = ('INSTRUMENTATION_STATUS: stack=java.lang.AssertionError: synthetic-private-detail\n'
                     '    at io.syn443.android.OtherTest.setup(OtherTest.kt:11)\n'
                     f'    at io.syn443.android.VpnLifecycleTest.{helper}(VpnLifecycleTest.kt:151)\n'
                     '    at io.syn443.android.VpnLifecycleTest.setup(VpnLifecycleTest.kt:246)\n'
                     '    at io.syn443.android.VpnLifecycleTest.realTunTrafficAndExplicitStop(VpnLifecycleTest.kt:999)\n')
            output, _ = self.parse(stack)
            self.assertEqual(['VPN fixture source line: 151'], [line for line in output.splitlines() if line.startswith('VPN fixture source line:')])
            self.assertIn('Test source line: 999', output.splitlines())
            self.assertNotIn('synthetic-private-detail', output)
            self.assertNotIn(helper + '(', output)

    def test_fixture_frames_reject_unknown_owners_files_helpers_lines_and_trailing_data(self):
        valid = '    at io.syn443.android.VpnLifecycleTest.setup(VpnLifecycleTest.kt:151)'
        invalid = (valid.replace('.VpnLifecycleTest.setup', '.OtherTest.setup'),
                   valid.replace('(VpnLifecycleTest.kt:', '(Other.kt:'),
                   valid.replace('.setup(', '.privateFunction('),
                   valid.replace('.setup(', '.setup$lambda$1('),
                   valid.replace(':151)', ':0)'), valid.replace(':151)', ':10000)'),
                   valid.replace(':151)', ':-1)'), valid + ' synthetic-private-tail')
        for frame in invalid:
            output, _ = self.parse('INSTRUMENTATION_STATUS: stack=java.lang.AssertionError\n' + frame + '\n')
            self.assertNotIn('VPN fixture source line:', output)
            self.assertNotIn('synthetic-private', output)
        for method, owner in (('secondCase', 'VpnLifecycleTest'), ('realTunTrafficAndExplicitStop', 'ExampleTest')):
            output, _ = self.parse('INSTRUMENTATION_STATUS: stack=java.lang.AssertionError\n' + valid + '\n', method=method, owner=owner)
            self.assertNotIn('VPN fixture source line:', output)
        output, _ = self.parse('INSTRUMENTATION_STATUS: stack=java.lang.AssertionError\n' + valid.replace(':151)', ':9999)') + '\n')
        self.assertIn('VPN fixture source line: 9999', output.splitlines())

    def test_diagnostics_never_turn_a_failure_into_pass_or_print_for_a_passing_outcome(self):
        stack = ('INSTRUMENTATION_STATUS: stack=org.junit.ComparisonFailure: '
                 'SYN443_VPN_FIXTURE_V1 airplane=disabled expected:<enabled> but was:<disabled>\n'
                 '    at io.syn443.android.VpnLifecycleTest.prepareFixtureWiFi(VpnLifecycleTest.kt:151)\n')
        output, suite = self.parse(stack)
        self.assertIsNotNone(suite[1].find('failure'))
        self.assertIn('VPN fixture airplane guard: disabled', output.splitlines())
        output, suite = self.parse(stack, code=0)
        self.assertEqual('', output)
        self.assertIsNone(suite[1].find('failure'))

    def test_fixture_allowlists_match_exact_source_and_keep_one_strict_airplane_comparison(self):
        root = Path(__file__).resolve().parent.parent
        kotlin = (root / 'app/src/androidTest/kotlin/io/syn443/android/VpnLifecycleTest.kt').read_text(encoding='utf-8')
        self.assertEqual(VPN_FIXTURE_METHODS, set(re.findall(r'@Test\s+fun\s+(\w+)', kotlin)))
        self.assertTrue(VPN_FIXTURE_HELPERS <= set(re.findall(r'fun\s+(\w+)\(', kotlin)))
        preparation = kotlin.split('private fun prepareFixtureWiFi() {', 1)[1].split('private fun enableFixtureWiFi()', 1)[0]
        self.assertEqual(1, preparation.count('shell("cmd connectivity airplane-mode")'))
        self.assertIn('assertEquals("SYN443_VPN_FIXTURE_V1 airplane=$airplaneReason", "enabled", airplane)', preparation)
        for mapping in ('"enabled" -> "enabled"', '"disabled" -> "disabled"', '"" -> "no_result"', 'else -> "unexpected"'):
            self.assertIn(mapping, preparation)
        self.assertLess(kotlin.index('require(emulator)'), kotlin.index(')) prepareFixtureWiFi()'))


class PackagedInstrumentationTest(unittest.TestCase):
    def test_kotlin_lambda_reports_only_the_current_source_line(self):
        for function in ("ExampleTest.secondCase$lambda$12", "ExampleTest.secondCase$lambda-12",
                         "ExampleTest$secondCase$2.invoke"):
            stack = ("INSTRUMENTATION_STATUS: stack=private message\n"
                     "    at io.syn443.android.ExampleTest.firstCase$lambda$12(ExampleTest.kt:72)\n"
                     f"    at io.syn443.android.{function}(ExampleTest.kt:81)\n"
                     "    at io.syn443.android.ExampleTest.secondCase(ExampleTest.kt:90)\n")
            failure = event("secondCase", 2, -2).replace("INSTRUMENTATION_STATUS_CODE:", stack + "INSTRUMENTATION_STATUS_CODE:")
            displayed = io.StringIO()
            with redirect_stdout(displayed):
                parse_run(START + PASS + SECOND + failure + END)
            self.assertIn("Test source line: 81", displayed.getvalue())
            for private in ("private message", "lambda", "line: 72", "line: 90"):
                self.assertNotIn(private, displayed.getvalue())

    def test_failure_location_contains_only_the_current_public_test_line(self):
        stack = ('INSTRUMENTATION_STATUS: stack=java.lang.AssertionError: private fixture message\n'
                 '    at io.syn443.android.AnotherTest.other(AnotherTest.kt:92)\n'
                 '    at io.syn443.android.ExampleTest.firstCase(ExampleTest.kt:93)\n'
                 '    at io.syn443.android.ExampleTest.secondCase(Other.kt:94)\n'
                 '    at io.syn443.android.ExampleTest.secondCase(ExampleTest.kt:42)\n')
        log = io.StringIO()
        with redirect_stdout(log):
            suite = parse_run(START + PASS + SECOND + stack + event('secondCase', 2, -2) + END)
        self.assertEqual(log.getvalue().splitlines(), ['failure: io.syn443.android.ExampleTest.secondCase',
                                                     'Test failure category: assertion', 'Test source line: 42'])
        self.assertEqual(suite[1][0].get('message'), 'AndroidJUnitRunner status -2')

    def test_vpn_deadline_prints_only_fixed_phase_reason_and_wifi_categories(self):
        for classname, phase, reason, expected in (
            ('VpnLifecycleTest', 'NoNetwork', 'network_unavailable', 'phase=NoNetwork, reason=network_unavailable'),
            ('VpnLifecycleTest', 'private-phase', 'private-reason', 'phase=unknown, reason=other'),
            ('ExampleTest', 'NoNetwork', 'network_unavailable', None),
        ):
            with self.subTest(classname=classname, phase=phase, reason=reason):
                pending = SECOND.replace('ExampleTest', classname)
                failure = event('secondCase', 2, -2).replace('ExampleTest', classname)
                stack = (f'INSTRUMENTATION_STATUS: stack=java.lang.AssertionError: VPN lifecycle deadline exceeded: '
                         f'phase={phase}, reason={reason}, wifi=false, desiredOn=private-state\n')
                log = io.StringIO()
                with redirect_stdout(log):
                    suite = parse_run(START + PASS + pending + stack + failure + END)
                self.assertEqual('failure', suite[1][0].tag)
                self.assertNotIn('private-', log.getvalue())
                snapshots = [l for l in log.getvalue().splitlines() if 'VPN lifecycle snapshot:' in l]
                self.assertEqual([] if expected is None else [f'VPN lifecycle snapshot: {expected}, wifi=false'], snapshots)

    def test_vpn_fixture_stage_is_closed_and_owned_by_lifecycle_deadline(self):
        for classname, prefix, stage, expected in (
            ('VpnLifecycleTest', 'VPN lifecycle deadline exceeded', 'unavailable_before_test', 'unavailable_before_test'),
            ('VpnLifecycleTest', 'VPN lifecycle deadline exceeded', 'unavailable_after_enable', 'unavailable_after_enable'),
            ('VpnLifecycleTest', 'VPN lifecycle deadline exceeded', 'association_unavailable', 'association_unavailable'),
            ('VpnLifecycleTest', 'VPN lifecycle deadline exceeded', 'private-synthetic-stage', None),
            ('VpnLifecycleTest', 'VPN lifecycle deadline exceeded', 'unavailable_before_test, private', None),
            ('VpnLifecycleTest', 'private synthetic message', 'unavailable_before_test', None),
            ('ExampleTest', 'VPN lifecycle deadline exceeded', 'unavailable_before_test', None),
        ):
            with self.subTest(classname=classname, prefix=prefix, stage=stage):
                pending = SECOND.replace('ExampleTest', classname)
                failure = event('secondCase', 2, -2).replace('ExampleTest', classname)
                stack = (f'INSTRUMENTATION_STATUS: stack=java.lang.AssertionError: {prefix}: '
                         'phase=NoNetwork, reason=network_unavailable, wifi=false, desiredOn=private-state'
                         f', fixtureWifi={stage}\n')
                log = io.StringIO()
                with redirect_stdout(log):
                    parse_run(START + PASS + pending + stack + failure + END)
                rows = [line for line in log.getvalue().splitlines() if line.startswith('VPN fixture Wi-Fi:')]
                self.assertEqual([] if expected is None else [f'VPN fixture Wi-Fi: {expected}'], rows)
                self.assertNotIn('private', log.getvalue())

    def test_saved_wifi_selection_opt_in_is_after_all_disposable_runner_guards(self):
        environment = {'GITHUB_ACTIONS': 'true', 'SYN443_CI_AVD': 'syn443-ci',
                       'GITHUB_RUN_ID': '12', 'GITHUB_RUN_ATTEMPT': '1'}
        cases = [({}, b'emulator-5554\n', b'syn443-ci\nOK\n', True),
                 ({'GITHUB_ACTIONS': 'false'}, b'emulator-5554\n', b'syn443-ci\nOK\n', False),
                 ({'SYN443_CI_AVD': 'unrelated'}, b'emulator-5554\n', b'syn443-ci\nOK\n', False),
                 ({}, b'physical-synthetic\n', b'syn443-ci\nOK\n', False),
                 ({}, b'emulator-5554\n', b'unrelated\nOK\n', False)]
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / 'build-manifest.json').write_text('{}')
            for override, serial, avd, admitted in cases:
                with self.subTest(admitted=admitted, override=override, serial=serial, avd=avd), \
                        mock.patch.dict('os.environ', dict(environment, RUNNER_TEMP=temp, **override), clear=True), \
                        mock.patch('sys.argv', ['run_packaged_instrumentation.py', 'run']), \
                        mock.patch('run_packaged_instrumentation.verify_apks'), \
                        mock.patch('run_packaged_instrumentation.subprocess.check_output',
                                   side_effect=['a' * 40, serial, avd]), \
                        mock.patch('run_packaged_instrumentation.subprocess.run',
                                   side_effect=RuntimeError('synthetic dispatch captured')) as dispatch:
                    with self.assertRaises(RuntimeError if admitted else ValueError):
                        main()
                    if admitted:
                        command = dispatch.call_args.args[0]
                        index = command.index('syn443CiFixtureWifi')
                        self.assertEqual(command[index - 1:index + 2], ['-e', 'syn443CiFixtureWifi', 'api29-open'])
                    else:
                        dispatch.assert_not_called()

    def test_failure_categories_never_disclose_names_or_messages(self):
        for exception, expected in [
            ('androidx.compose.ui.test.ComposeTimeoutException', 'compose_timeout'),
            ('java.lang.AssertionError', 'assertion'),
            ('private.application.Exception', None),
        ]:
            with self.subTest(exception=exception):
                stack = f'INSTRUMENTATION_STATUS: stack={exception}: private synthetic detail\n'
                log = io.StringIO()
                with redirect_stdout(log):
                    parse_run(START + PASS + SECOND + stack + event('secondCase', 2, -2) + END)
                lines = ['failure: io.syn443.android.ExampleTest.secondCase']
                if expected:
                    lines.append('Test failure category: ' + expected)
                self.assertEqual(log.getvalue().splitlines(), lines)

    def test_large_text_checkpoint_reports_only_closed_codes_for_each_known_case(self):
        for method, code in product(LARGE_TEXT_METHODS, LARGE_TEXT_CODES):
            with self.subTest(method=method, code=code):
                pending = SECOND.replace('io.syn443.android.ExampleTest', LARGE_TEXT_CLASS).replace('secondCase', method)
                failure = event('secondCase', 2, -2).replace('io.syn443.android.ExampleTest', LARGE_TEXT_CLASS).replace('secondCase', method)
                stack = ('INSTRUMENTATION_STATUS: stack=java.lang.AssertionError: '
                         f'SYN443_LARGE_TEXT_V1 stage=action code={code}\n'
                         'private synthetic continuation\n')
                log = io.StringIO()
                with redirect_stdout(log):
                    suite = parse_run(START + PASS + pending + stack + failure + END)
                self.assertEqual(log.getvalue().splitlines(), [
                    f'failure: {LARGE_TEXT_CLASS}.{method}', 'Test failure category: assertion',
                    f'Large-text checkpoint: stage=action, code={code}',
                ])
                self.assertEqual(suite[1][0].get('message'), 'AndroidJUnitRunner status -2')

    def test_large_text_checkpoint_rejects_foreign_context_and_unbounded_values(self):
        known = sorted(LARGE_TEXT_METHODS)[0]
        valid = 'java.lang.AssertionError: SYN443_LARGE_TEXT_V1 stage=large code=font_scale'
        cases = [
            ('io.syn443.android.ExampleTest', known, valid),
            (LARGE_TEXT_CLASS, 'secondCase', valid),
            (LARGE_TEXT_CLASS, known, valid.replace('stage=large', 'stage=private_stage')),
            (LARGE_TEXT_CLASS, known, valid.replace('code=font_scale', 'code=private_code')),
            (LARGE_TEXT_CLASS, known, valid + ' private synthetic trailing material'),
            (LARGE_TEXT_CLASS, known, valid.replace('java.lang.AssertionError', 'java.lang.IllegalStateException')),
            (LARGE_TEXT_CLASS, known, valid.replace('SYN443_LARGE_TEXT_V1', 'private_marker')),
        ]
        for classname, method, head in cases:
            with self.subTest(classname=classname, method=method, head=head):
                pending = SECOND.replace('io.syn443.android.ExampleTest', classname).replace('secondCase', method)
                failure = event('secondCase', 2, -2).replace('io.syn443.android.ExampleTest', classname).replace('secondCase', method)
                log = io.StringIO()
                with redirect_stdout(log):
                    parse_run(START + PASS + pending + 'INSTRUMENTATION_STATUS: stack=' + head + '\n' + failure + END)
                self.assertNotIn('Large-text checkpoint:', log.getvalue())
                self.assertNotIn('private', log.getvalue())

    def test_large_text_diagnostic_vocabulary_matches_the_owned_instrumentation_source(self):
        path = Path(__file__).resolve().parents[1] / 'app/src/androidTest/kotlin/io/syn443/android/LargeTextViewportTest.kt'
        source = path.read_text(encoding='utf-8')
        self.assertEqual(set(re.findall(r'@Test\s+fun\s+(\w+)', source)), LARGE_TEXT_METHODS)
        for name, expected in (('ProbeStage', LARGE_TEXT_STAGES), ('ProbeCode', LARGE_TEXT_CODES)):
            body = re.search(r'private enum class ' + name + r'\s*\{([^}]+)\}', source).group(1)
            self.assertEqual({word.lower() for word in re.findall(r'\b[A-Z][A-Z_]+\b', body)}, expected)

    def test_keeps_all_real_statuses(self):
        for code, expected in [(0, None), (-1, 'error'), (-2, 'failure'), (-3, 'skipped'), (-4, 'skipped')]:
            with self.subTest(code=code):
                suite = parse_run(START + PASS + SECOND + event('secondCase', 2, code) + END)
                self.assertEqual([case.get('name') for case in suite], ['firstCase', 'secondCase'])
                self.assertEqual([node.tag for node in suite[1]], [expected] if expected else [])

    def test_runner_interruption_reports_progress_and_only_checked_in_names(self):
        stopped = 'INSTRUMENTATION_RESULT: shortMsg=Process crashed.'
        with self.assertRaisesRegex(ValueError, r'process_crashed; completed=1/2$'):
            parse_run(START + PASS + SECOND + stopped)
        active = START.replace('ExampleTest', 'AdminOperationRouteTest').replace(
            'firstCase', 'explicitNativeSearchKeepsPrefixAcrossPagesAndForgetsItOnForegroundLoss')
        with self.assertRaises(ValueError) as error:
            parse_run(active + 'INSTRUMENTATION_RESULT: shortMsg=private synthetic detail')
        self.assertIn('runner_stopped; completed=0/2; active=io.syn443.android.AdminOperationRouteTest.', str(error.exception))
        self.assertNotIn('private synthetic detail', str(error.exception))

    def test_deadline_reports_completed_tests_and_last_checked_in_method_without_raw_output(self):
        name = 'explicitNativeSearchKeepsPrefixAcrossPagesAndForgetsItOnForegroundLoss'
        active = SECOND.replace('ExampleTest', 'AdminOperationRouteTest').replace('secondCase', name)
        failure = deadline_failure((START + PASS + active + 'untrusted final fragment').encode())
        self.assertEqual(str(failure), 'Android instrumentation deadline; completed=1/2; active=io.syn443.android.AdminOperationRouteTest.' + name)
        for raw in [None, b'INSTRUMENTATION_STATUS_CODE: secret\n', b'x' * (8 * 1024 * 1024 + 1)]:
            self.assertEqual(str(deadline_failure(raw)), 'Android instrumentation deadline; completed=0/0')
        complete = (START + PASS + SECOND + event('secondCase', 2, 0) + END).encode()
        self.assertEqual(str(deadline_failure(complete)), 'Android instrumentation deadline; completed=2/2')

    def test_incomplete_reordered_duplicate_and_foreign_results_fail(self):
        last = event('secondCase', 2, 0)
        for output in [END, START + END, PASS + SECOND + last + END, START + PASS + END,
                       START + PASS + SECOND + last, START + PASS + SECOND + last + END + END,
                       START + PASS + SECOND + event('otherCase', 2, 0) + END,
                       START + PASS + event('firstCase', 2, 1) + event('firstCase', 2, 0) + END,
                       START + PASS + SECOND + last + 'INSTRUMENTATION_RESULT: shortMsg=Process crashed.\n' + END,
                       START.replace('numtests=2', 'numtests=1') + PASS + SECOND + last + END,
                       START.replace('io.syn443.', 'other.') + PASS + SECOND + last + END]:
            with self.subTest(output=output), self.assertRaises(ValueError):
                parse_run(output)

    def test_artifacts_must_match_both_files_and_the_producing_run(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            records = {}
            for path, package in APKS:
                apk = root / path
                apk.parent.mkdir(parents=True)
                apk.write_bytes(package.encode())
                metadata = {'applicationId': package, 'elements': [
                    {'outputFile': path.name, 'versionCode': 1, 'versionName': 'test'}]}
                apk.with_name('output-metadata.json').write_text(json.dumps(metadata))
                records[path.as_posix()] = apk_record(root, path, package)
            manifest = dict(schemaVersion=1, sourceCommit='a'*40, actionsRun=12, actionsAttempt=1, artifacts=records)
            verify_apks(root, manifest, 'a'*40, 12, 2)
            for field, value in [('sourceCommit', 'b'*40), ('actionsRun', 11), ('actionsAttempt', 3)]:
                wrong = dict(manifest, **{field: value})
                with self.subTest(field=field), self.assertRaises(ValueError):
                    verify_apks(root, wrong, 'a'*40, 12, 2)
            for path, _ in APKS:
                wrong = copy.deepcopy(manifest)
                wrong['artifacts'][path.as_posix()]['sha256'] = '0'*64
                with self.subTest(path=path), self.assertRaises(ValueError):
                    verify_apks(root, wrong, 'a'*40, 12, 2)
