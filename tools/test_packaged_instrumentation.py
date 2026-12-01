import copy
from contextlib import redirect_stdout
import io
from itertools import product
from pathlib import Path
import tempfile
import unittest
import json
import re
import xml.etree.ElementTree as ET

from build_manifest import APKS, apk_record
from run_packaged_instrumentation import (
    LARGE_TEXT_CLASS, LARGE_TEXT_CODES, LARGE_TEXT_METHODS, LARGE_TEXT_STAGES,
    deadline_failure, parse_run, verify_apks,
)
from run_packaged_instrumentation import instrumentation_command, write_group_report, PORTAL_STAGES
from captive_portal_settings import ANNOTATION, CASE, PORTAL_INSTRUMENTATION_SECONDS, PORTAL_OUTER_SECONDS


def event(name, position, code):
    fields = {'class': 'io.syn443.android.ExampleTest', 'test': name, 'current': position,
              'numtests': 2, 'id': 'AndroidJUnitRunner'}
    return ''.join(f'INSTRUMENTATION_STATUS: {key}={value}\n' for key, value in fields.items()) + f'INSTRUMENTATION_STATUS_CODE: {code}\n'


START = event('firstCase', 1, 1)
PASS = event('firstCase', 1, 0)
SECOND = event('secondCase', 2, 1)
END = 'INSTRUMENTATION_CODE: -1\n'


class PackagedInstrumentationTest(unittest.TestCase):
    def test_normal_portal_failure_preserves_constructor_stage_after_cleanup(self):
        begin = event(CASE[1], 1, 1).replace('io.syn443.android.ExampleTest', CASE[0]).replace('numtests=2', 'numtests=1')
        def marker(stage):
            return (f'INSTRUMENTATION_STATUS: class={CASE[0]}\nINSTRUMENTATION_STATUS: test={CASE[1]}\n'
                    f'INSTRUMENTATION_STATUS: syn443CaptiveStage={stage}\nINSTRUMENTATION_STATUS_CODE: 2\n')
        for stage, code in product(sorted(PORTAL_STAGES - {'restore_settings', 'restore_wifi', 'teardown'}), (-1, -2)):
            end = event(CASE[1], 1, code).replace('io.syn443.android.ExampleTest', CASE[0]).replace('numtests=2', 'numtests=1')
            stack = ('INSTRUMENTATION_STATUS: stack=java.lang.IllegalStateException: private original setting\n'
                     f'    at {CASE[0]}.{CASE[1]}(VpnLifecycleTest.kt:500)\n')
            output = io.StringIO()
            with redirect_stdout(output):
                suite = parse_run(begin + marker(stage) + marker('restore_settings') + marker('teardown') + stack + end + END)
            self.assertIn(f'Captive portal checkpoint: stage=teardown, reached={stage}', output.getvalue())
            self.assertIn('Test source line: 500', output.getvalue())
            self.assertNotIn('private', output.getvalue())
            self.assertEqual(suite[0][0].get('message'), 'AndroidJUnitRunner status ' + str(code))

    def test_normal_portal_failure_never_invents_an_unobserved_body_stage(self):
        begin = event(CASE[1], 1, 1).replace('io.syn443.android.ExampleTest', CASE[0]).replace('numtests=2', 'numtests=1')
        end = event(CASE[1], 1, -2).replace('io.syn443.android.ExampleTest', CASE[0]).replace('numtests=2', 'numtests=1')
        cleanup = (f'INSTRUMENTATION_STATUS: class={CASE[0]}\nINSTRUMENTATION_STATUS: test={CASE[1]}\n'
                   'INSTRUMENTATION_STATUS: syn443CaptiveStage=teardown\nINSTRUMENTATION_STATUS_CODE: 2\n')
        for marker in ('', cleanup):
            output = io.StringIO()
            with redirect_stdout(output):
                parse_run(begin + marker + end + END)
            self.assertNotIn('reached=', output.getvalue())
            self.assertEqual('Captive portal checkpoint: stage=teardown' in output.getvalue(), bool(marker))

    def test_normal_portal_failure_filters_foreign_and_unknown_checkpoint_payloads(self):
        begin = event(CASE[1], 1, 1).replace('io.syn443.android.ExampleTest', CASE[0]).replace('numtests=2', 'numtests=1')
        end = event(CASE[1], 1, -2).replace('io.syn443.android.ExampleTest', CASE[0]).replace('numtests=2', 'numtests=1')
        marker = (f'INSTRUMENTATION_STATUS: class={CASE[0]}\nINSTRUMENTATION_STATUS: test={CASE[1]}\n'
                  'INSTRUMENTATION_STATUS: syn443CaptiveStage=settings_snapshot\nINSTRUMENTATION_STATUS_CODE: 2\n')
        for changed in (marker.replace('=settings_snapshot', '=private_setting'),
                        marker.replace('=settings_snapshot', '=settings_snapshot private'),
                        marker.replace(CASE[0], 'io.syn443.android.OtherTest'),
                        marker.replace(CASE[1], 'privateCase')):
            output = io.StringIO()
            with redirect_stdout(output), self.assertRaises(ValueError):
                parse_run(begin + changed + end + END)
            self.assertEqual(output.getvalue(), '')

    def test_successful_portal_checkpoint_does_not_annotate_another_failed_case(self):
        begin = event(CASE[1], 1, 1).replace('io.syn443.android.ExampleTest', CASE[0])
        end = event(CASE[1], 1, 0).replace('io.syn443.android.ExampleTest', CASE[0])
        marker = (f'INSTRUMENTATION_STATUS: class={CASE[0]}\nINSTRUMENTATION_STATUS: test={CASE[1]}\n'
                  'INSTRUMENTATION_STATUS: syn443CaptiveStage=stop_hint\nINSTRUMENTATION_STATUS_CODE: 2\n')
        output = io.StringIO()
        with redirect_stdout(output):
            parse_run(begin + marker + end + SECOND + event('secondCase', 2, -2) + END)
        self.assertEqual(output.getvalue().splitlines(), ['failure: io.syn443.android.ExampleTest.secondCase'])

    def test_portal_checkpoint_cannot_complete_a_case_or_hide_a_deadline(self):
        begin = event(CASE[1], 1, 1).replace('io.syn443.android.ExampleTest', CASE[0]).replace('numtests=2', 'numtests=1')
        end = event(CASE[1], 1, 0).replace('io.syn443.android.ExampleTest', CASE[0]).replace('numtests=2', 'numtests=1')
        for stage in sorted(PORTAL_STAGES):
            marker = (f'INSTRUMENTATION_STATUS: class={CASE[0]}\nINSTRUMENTATION_STATUS: test={CASE[1]}\n'
                      f'INSTRUMENTATION_STATUS: syn443CaptiveStage={stage}\nINSTRUMENTATION_STATUS_CODE: 2\n')
            with self.subTest(stage=stage):
                failure = deadline_failure((begin + marker).encode())
                self.assertTrue(str(failure).endswith('; captive_stage=' + stage))
                self.assertIn('completed=0/1', str(failure))
                with self.assertRaises(ValueError):
                    parse_run(begin + marker + END)
                suite = parse_run(begin + marker + end + END)
                self.assertEqual([(c.get('classname'), c.get('name')) for c in suite], [CASE])
                self.assertEqual(list(suite[0]), [])

    def test_portal_checkpoint_rejects_foreign_context_extra_keys_and_unbounded_values(self):
        begin = event(CASE[1], 1, 1).replace('io.syn443.android.ExampleTest', CASE[0]).replace('numtests=2', 'numtests=1')
        marker = (f'INSTRUMENTATION_STATUS: class={CASE[0]}\nINSTRUMENTATION_STATUS: test={CASE[1]}\n'
                  'INSTRUMENTATION_STATUS: syn443CaptiveStage=login\nINSTRUMENTATION_STATUS_CODE: 2\n')
        corrupt = [marker.replace('=login', '=private_stage'), marker.replace('=login', '=login private'),
                   marker.replace(CASE[0], 'io.syn443.android.ExampleTest'), marker.replace(CASE[1], 'privateTest'),
                   marker.replace('INSTRUMENTATION_STATUS_CODE:', 'INSTRUMENTATION_STATUS: private=private\nINSTRUMENTATION_STATUS_CODE:'),
                   marker.replace('INSTRUMENTATION_STATUS_CODE:', 'INSTRUMENTATION_STATUS: class=' + CASE[0] + '\nINSTRUMENTATION_STATUS_CODE:')]
        for value in corrupt:
            with self.subTest(marker=value), self.assertRaises(ValueError):
                parse_run(begin + value)
            self.assertNotIn('private', str(deadline_failure((begin + value).encode())))
        with self.assertRaises(ValueError):
            parse_run(START + marker)

    def test_portal_stage_vocabulary_and_explicit_budget_match_owned_source(self):
        root = Path(__file__).resolve().parents[1]
        kotlin = (root / 'app/src/androidTest/kotlin/io/syn443/android/Api35CaptivePortalAcceptance.kt').read_text(encoding='utf-8')
        body = re.search(r'enum class CaptivePortalStage\s*\{([^}]+)\}', kotlin).group(1)
        self.assertEqual({name.lower() for name in re.findall(r'\b[A-Z][A-Z_]+\b', body)}, PORTAL_STAGES)
        self.assertEqual(PORTAL_INSTRUMENTATION_SECONDS, 80 + 100 + 85 + 15 + 20)
        self.assertEqual(PORTAL_OUTER_SECONDS, PORTAL_INSTRUMENTATION_SECONDS + 120)
        script = (root / 'tools/run_emulator_tests.sh').read_text(encoding='utf-8')
        self.assertIn(f'--group captive-portal --timeout-seconds {PORTAL_INSTRUMENTATION_SECONDS}', script)
        self.assertIn(f'--kill-after=20s {PORTAL_OUTER_SECONDS}s', script)

    def test_captive_portal_group_is_distinct_and_never_overwrites_the_ordinary_report(self):
        ordinary = instrumentation_command(['adb', '-e'], False)
        portal = instrumentation_command(['adb', '-e'], True)
        self.assertIn('notAnnotation', ordinary)
        self.assertIn('annotation', portal)
        self.assertEqual(ordinary.count(ANNOTATION), 1)
        self.assertEqual(portal.count(ANNOTATION), 1)
        self.assertNotIn('syn443CiAvd', ordinary)
        self.assertIn('syn443CiAvd', portal)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            suite = ET.Element('testsuite', tests='1')
            ET.SubElement(suite, 'testcase', classname=CASE[0], name=CASE[1])
            write_group_report(root, ET.Element('testsuite', tests='0'), False)
            original = (root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml').read_bytes()
            write_group_report(root, suite, True)
            self.assertEqual(original, (root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml').read_bytes())
            actual = ET.parse(root / 'app/build/outputs/androidTest-results/connected/TEST-captive-portal.xml').getroot()
            self.assertEqual(actual.get('syn443ApiLevel'), '35')
            self.assertEqual(actual.get('syn443Fixture'), 'captive-portal-localhost-v1')
            for owner, name in [(CASE[0], 'unrelated'), ('foreign.Owner', CASE[1])]:
                wrong = ET.Element('testsuite', tests='1')
                ET.SubElement(wrong, 'testcase', classname=owner, name=name)
                with self.assertRaises(ValueError):
                    write_group_report(root, wrong, True)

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
