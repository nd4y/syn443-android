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
import subprocess
import xml.etree.ElementTree as ET

from build_manifest import APKS, apk_record
from instrumentation_timing import HostReceiptTiming
from run_packaged_instrumentation import (
    LIFECYCLE_COUNT,
    LARGE_TEXT_CLASS, LARGE_TEXT_CODES, LARGE_TEXT_METHODS, LARGE_TEXT_STAGES,
    SUBSCRIPTION_UI_IDENTITY, SUBSCRIPTION_UI_STAGES,
    RESOURCE_UI_IDENTITY, resource_ui_checkpoint, VIDEO_UI_IDENTITY, VIDEO_UI_STAGES,
    VPN_LIFECYCLE_CLASS, VPN_PHASES, VPN_REASONS, vpn_lifecycle_snapshot,
    AC21_IDENTITY, ac21_checkpoint,
    HANDOVER_IDENTITY, handover_checkpoint,
    AC15_IDENTITY, dns_checkpoint,
    deadline_failure, parse_run, verify_apks, run_phase, InstrumentationInterrupted,
    main, run_lockdown_probe,
)


def event(name, position, code):
    fields = {'class': 'io.syn443.android.ExampleTest', 'test': name, 'current': position,
              'numtests': 2, 'id': 'AndroidJUnitRunner'}
    return ''.join(f'INSTRUMENTATION_STATUS: {key}={value}\n' for key, value in fields.items()) + f'INSTRUMENTATION_STATUS_CODE: {code}\n'


START = event('firstCase', 1, 1)
PASS = event('firstCase', 1, 0)
SECOND = event('secondCase', 2, 1)
END = 'INSTRUMENTATION_CODE: -1\n'


def fixture_manifest(root):
    records = {}
    for path, package in APKS:
        apk = root / path
        apk.parent.mkdir(parents=True)
        apk.write_bytes(package.encode())
        metadata = {'applicationId': package, 'elements': [
            {'outputFile': path.name, 'versionCode': 1, 'versionName': 'test'}]}
        apk.with_name('output-metadata.json').write_text(json.dumps(metadata))
        records[path.as_posix()] = apk_record(root, path, package)
    return dict(schemaVersion=1, sourceCommit='a'*40, actionsRun=12, actionsAttempt=1, artifacts=records)


class LockdownProbeTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / 'build-manifest.json').write_text(json.dumps(fixture_manifest(self.root)))
        self.aggregate = self.root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml'
        self.aggregate.parent.mkdir(parents=True)
        self.aggregate.write_bytes(b'ordinary aggregate')
        source = self.root / 'app/src/androidTest/kotlin/io/syn443/android'
        source.mkdir(parents=True)
        self.lifecycle = source / 'VpnLifecycleTest.kt'
        methods = [AC21_IDENTITY[1]] + ['case' + str(i) for i in range(LIFECYCLE_COUNT - 1)]
        self.lifecycle.write_text('package io.syn443.android\nclass VpnLifecycleTest {\n' +
                                  '\n'.join('@Test fun ' + method + '() {}' for method in methods) + '\n}\n')
        (source / 'ExampleTest.kt').write_text('package io.syn443.android\nclass ExampleTest { @Test fun ordinary() {} }')
        self.enterContext(mock.patch.dict('os.environ', dict(
            RUNNER_TEMP=str(self.root), GITHUB_ACTIONS='true', SYN443_CI_AVD='syn443-ci',
            GITHUB_RUN_ID='12', GITHUB_RUN_ATTEMPT='1'), clear=True))
        self.read = self.enterContext(mock.patch('run_packaged_instrumentation.subprocess.check_output'))
        self.dispatch = self.enterContext(mock.patch('run_packaged_instrumentation.collect_instrumentation'))

    def invoke(self, output, serial=b'emulator-5554\n', avd=b'syn443-ci\nOK\n'):
        self.read.side_effect = ['a' * 40, serial, avd]
        self.dispatch.reset_mock()
        self.dispatch.side_effect = None
        if isinstance(output, Exception):
            self.dispatch.side_effect = output
        else:
            self.dispatch.return_value = subprocess.CompletedProcess([], 0, stdout=output)
        with redirect_stdout(io.StringIO()):
            return run_lockdown_probe(self.root)

    @staticmethod
    def stream(code=0):
        owner, method = AC21_IDENTITY
        raw = event(method, 1, 1) + event(method, 1, code) + END
        return raw.replace('io.syn443.android.ExampleTest', owner).replace('numtests=2', 'numtests=1').encode()

    def test_lockdown_probe_runs_one_exact_method_and_preserves_ordinary_aggregate(self):
        self.assertIsNone(self.invoke(self.stream()))
        self.dispatch.assert_called_once_with([
            'adb', '-e', 'shell', 'am', 'instrument', '-w', '-r', '-e', 'listener',
            'io.syn443.android.NetBirdTestProgress,io.syn443.android.DiagnosticBundleTestProgress',
            '-e', 'syn443CiFixtureWifi', 'api29-open', '-e', 'syn443RequireLockdown', 'true',
            '-e', 'class', '#'.join(AC21_IDENTITY), 'io.syn443.android.test/io.syn443.android.EnrollmentDriver',
        ], timeout=180, timing=mock.ANY)
        self.assertEqual(self.aggregate.read_bytes(), b'ordinary aggregate')

    def test_lockdown_probe_rejects_wrong_runner_build_and_source_before_dispatch(self):
        for override, serial, avd in (
                ({'GITHUB_ACTIONS': 'false'}, b'emulator-5554', b'syn443-ci\nOK'),
                ({'SYN443_CI_AVD': 'other'}, b'emulator-5554', b'syn443-ci\nOK'),
                ({}, b'physical', b'syn443-ci\nOK'), ({}, b'emulator-5554', b'other\nOK'),
                ({'GITHUB_RUN_ID': '13'}, b'emulator-5554', b'syn443-ci\nOK')):
            with self.subTest(override=override, serial=serial, avd=avd), mock.patch.dict('os.environ', override):
                with self.assertRaises(ValueError):
                    self.invoke(self.stream(), serial, avd)
                self.dispatch.assert_not_called()
        for path, package in APKS:
            (self.root / path).write_bytes(b'changed')
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'Downloaded APK'):
                self.invoke(self.stream())
            self.dispatch.assert_not_called()
            (self.root / path).write_bytes(package.encode())
        self.lifecycle.write_text(self.lifecycle.read_text().replace(AC21_IDENTITY[1], 'differentCase'))
        with self.assertRaisesRegex(ValueError, 'Missing retained TUN'):
            self.invoke(self.stream())
        self.dispatch.assert_not_called()

    def test_lockdown_probe_rejects_missing_wrong_or_nonpassing_result_without_replay(self):
        raw = self.stream()
        for output, failure in (
                (raw.replace(AC21_IDENTITY[1].encode(), b'case0'), ValueError),
                (raw.replace(b'numtests=1', b'numtests=2'), ValueError), (raw.removesuffix(END.encode()), ValueError),
                (subprocess.TimeoutExpired('synthetic', 180, output=raw), InstrumentationInterrupted),
                *((self.stream(code), SystemExit) for code in (-1, -2, -3, -4))):
            with self.subTest(failure=failure), self.assertRaises(failure):
                self.invoke(output)
            self.dispatch.assert_called_once()
            self.assertEqual(self.aggregate.read_bytes(), b'ordinary aggregate')


class NonLifecycleReceiptTest(unittest.TestCase):
    expected = frozenset(('io.syn443.android.ExampleTest', name) for name in ('firstCase', 'secondCase'))

    def setUp(self):
        self.inventory = self.enterContext(mock.patch('run_packaged_instrumentation.source_inventory',
                                                       return_value=self.expected))

    def test_main_deadline_reports_active_and_top_three_completed_class_totals_only(self):
        plan = [('io.syn443.android.' + name + 'Test', 'case' + str(index))
                for index, name in enumerate(('A', 'B', 'A', 'C', 'D', 'E'), 1)]
        self.inventory.return_value = frozenset(plan)

        def collect(command, *, timeout, timing):
            self.assertEqual(timeout, 1500)
            timing.begin(0)
            raw = b''
            for index, ms in enumerate((1, 3, 4, 11, 12, 18, 20, 27, 28, 33, 40)):
                owner, method = plan[index // 2]
                row = event(method, index // 2 + 1, 1 - index % 2)
                chunk = row.replace('io.syn443.android.ExampleTest', owner).replace('numtests=2', 'numtests=6').encode()
                raw += chunk
                timing.feed(chunk, ms * 1_000_000)
            # The unfinished fragment must neither close the active test nor be printed.
            tail = b'INSTRUMENTATION_STATUS: stack=private-fragment'
            timing.feed(tail, 50_000_000)
            timing.stopped(1_500_000_000_000)
            raise subprocess.TimeoutExpired(command, timeout, output=raw + tail)

        with tempfile.TemporaryDirectory() as temp, redirect_stdout(io.StringIO()) as log, \
                mock.patch.object(HostReceiptTiming, 'from_source', return_value=HostReceiptTiming([], 1500)), \
                mock.patch('run_packaged_instrumentation.collect_instrumentation', side_effect=collect) as run:
            with self.assertRaises(InstrumentationInterrupted) as caught:
                run_phase(Path(temp), ['synthetic'], 1500, frozenset(plan))
            run.assert_called_once()
            self.assertIn('deadline; completed=5/6', str(caught.exception))
            self.assertIn('; active=io.syn443.android.ETest.case6; previous=io.syn443.android.DTest.case5; '
                          'previous_result=pass', str(caught.exception))
            self.assertNotIn('private', str(caught.exception))
            self.assertEqual(log.getvalue().splitlines(), [
                'Non-lifecycle host receipts completed=5/6 elapsed_ms=1500000 '
                'active=io.syn443.android.ETest.case6 active_observed_ms=1499960 '
                'slowest_completed_ms=io.syn443.android.ATest=8,io.syn443.android.BTest=7,io.syn443.android.CTest=7',
                'Instrumentation host receipt timing: state=unavailable; lifecycle_cases=0; active_observed_ms=unavailable',
            ])
            files = list(Path(temp).rglob('*.*'))
            self.assertEqual([file.name for file in files], ['instrumentation-timing.json'])
            self.assertEqual(json.loads(files[0].read_text()), {
                'schemaVersion': 1, 'clock': 'host_monotonic_receipt', 'reason': 'deadline',
                'budgetMs': 1_500_000, 'state': 'unavailable', 'observedElapsedMs': 1_500_000,
                'class': 'io.syn443.android.VpnLifecycleTest', 'cases': [],
            })

    def test_failed_or_interrupted_main_does_not_turn_zero_length_receipts_into_success(self):
        for ending in ('INSTRUMENTATION_FAILED: private-input\n', event('secondCase', 2, -2) + END,
                       event('secondCase', 2, 0) + END):
            raw = START + PASS + SECOND + ending
            timing = HostReceiptTiming([], 1200)
            timing.begin(0)
            timing.feed(raw.encode(), 5_000_000)
            timing.stopped(5_000_000)
            with self.subTest(ending=ending[:30]), redirect_stdout(io.StringIO()) as log:
                if ending.startswith('INSTRUMENTATION_FAILED'):
                    with self.assertRaises(InstrumentationInterrupted) as caught:
                        parse_run(raw, timing=timing, expected=self.expected)
                    self.assertNotIn('private', str(caught.exception))
                    self.assertIn('active=io.syn443.android.ExampleTest.secondCase active_observed_ms=0', log.getvalue())
                else:
                    suite = parse_run(raw, timing=timing, expected=self.expected)
                    if '-2' in ending:
                        self.assertIsNotNone(suite.find('.//failure'))
                        self.assertIn('active=none active_observed_ms=none slowest_completed_ms=io.syn443.android.ExampleTest=0',
                                      log.getvalue())
                    else:
                        self.assertIsNone(suite.find('.//failure'))
                        self.assertEqual(log.getvalue(), '')
                self.assertNotIn('private', log.getvalue())

    def test_unplanned_or_malformed_main_identity_is_never_printed_or_accepted(self):
        raw = START + PASS + SECOND + event('secondCase', 2, -2) + END
        for bad in (raw.replace('ExampleTest', 'PrivateTest'), raw.replace('secondCase', 'privateMethod'),
                    raw.replace('numtests=2', 'numtests=3'), raw.replace('current=2', 'current=private'),
                    raw.replace('CODE: -2', 'CODE: private')):
            for timeout in (False, True):
                timing = HostReceiptTiming([], 1200)
                timing.begin(0)
                timing.feed(bad.encode(), 1_000_000)
                timing.stopped(9_000_000)
                with self.subTest(timeout=timeout), redirect_stdout(io.StringIO()) as log:
                    if timeout:
                        error = deadline_failure(bad.encode(), timing=timing, expected=self.expected)
                        self.assertIsInstance(error, InstrumentationInterrupted)
                    else:
                        with self.assertRaises(ValueError) as caught:
                            parse_run(bad, timing=timing, expected=self.expected)
                        error = caught.exception
                    self.assertEqual('', log.getvalue())
                    self.assertNotIn('private', str(error).lower())

    def test_deadline_with_inconsistent_clocks_or_receipts_never_invents_main_durations(self):
        raw = (START + PASS + SECOND).encode()
        for received, stop in ((raw, 0), (raw, 3_600_001), (b'', 1), (raw + PASS.encode(), 1),
                               (raw.replace(b'CODE: 0', b'CODE: -2'), 1)):
            timing = HostReceiptTiming([], 1500)
            timing.begin(0)
            timing.feed(received, 1_000_000)
            timing.stopped(stop * 1_000_000)
            with self.subTest(stop=stop), redirect_stdout(io.StringIO()) as log:
                error = deadline_failure(raw, timing=timing, expected=self.expected)
                self.assertIn('deadline; completed=1/2', str(error))
                self.assertEqual('', log.getvalue())

    def test_first_active_is_bounded_and_lifecycle_or_absent_plan_never_logs_main_receipts(self):
        for owner, size, planned, report in (
            ('ExampleTest', 200, True, True),
            ('ExampleTest', 201, True, False),
            ('ExampleTest', 10, False, False),
            ('VpnLifecycleTest', 10, True, False),
        ):
            method = 'a' * size
            expected = frozenset(('io.syn443.android.' + owner, test) for test in (method, 'secondCase'))
            self.inventory.return_value = expected
            raw = event(method, 1, 1).replace('ExampleTest', owner).encode()
            timing = HostReceiptTiming([method], 1500)
            timing.begin(0)
            timing.feed(raw, 1_000_000)
            timing.stopped(3_600_000_000_000)
            with self.subTest(owner=owner, size=size, planned=planned), redirect_stdout(io.StringIO()) as log:
                error = deadline_failure(raw, timing=timing, expected=expected if planned else None)
                self.assertIn('deadline; completed=0/2', str(error))
                self.assertEqual(log.getvalue(), (
                    'Non-lifecycle host receipts completed=0/2 elapsed_ms=3600000 '
                    f'active=io.syn443.android.ExampleTest.{method} active_observed_ms=3599999 '
                    'slowest_completed_ms=none\n'
                ) if report else '')

    def test_unknown_pair_or_unreadable_source_hides_names_in_stop_and_receipts(self):
        # Class and method both exist, but the pair does not.
        self.inventory.return_value = frozenset({
            ('io.syn443.android.ExampleTest', 'secondCase'), ('io.syn443.android.OtherTest', 'firstCase'),
        })
        raw = START + PASS + SECOND + 'INSTRUMENTATION_RESULT: shortMsg=Process crashed.\n'
        for error in (None, OSError('private-path'), ValueError('private-inventory')):
            self.inventory.side_effect = error
            timing = HostReceiptTiming([], 1200)
            timing.begin(0)
            timing.feed(raw.encode(), 1_000_000)
            timing.stopped(2_000_000)
            with self.subTest(error=type(error)), redirect_stdout(io.StringIO()) as log:
                with self.assertRaises(InstrumentationInterrupted) as stopped:
                    parse_run(raw, expected=self.expected, timing=timing)
                self.assertEqual(str(stopped.exception), 'Android instrumentation process_crashed; completed=1/2')
                self.assertEqual(log.getvalue(), '')


class InterruptedPhaseTest(unittest.TestCase):
    phase = (AC21_IDENTITY, HANDOVER_IDENTITY, AC15_IDENTITY)

    def status(self, index, code):
        owner, method = self.phase[index]
        return event(method, index + 1, code).replace('io.syn443.android.ExampleTest', owner).replace(
            'numtests=2', 'numtests=3')

    def test_crash_between_tests_reports_only_last_complete_case_and_closed_result(self):
        first = self.status(0, 1) + self.status(0, 0)
        partial = self.status(2, 1).partition('INSTRUMENTATION_STATUS_CODE:')[0]
        for code, result in ((0, 'pass'), (-1, 'error'), (-2, 'failed'), (-3, 'skipped'), (-4, 'skipped')):
            raw = first + self.status(1, 1) + 'INSTRUMENTATION_STATUS: stream=private-text\n' + self.status(1, code)
            for tail in ('', partial):
                with self.subTest(code=code, partial=bool(tail)), self.assertRaises(InstrumentationInterrupted) as stop:
                    parse_run(raw + tail + 'INSTRUMENTATION_RESULT: shortMsg=Process crashed.', expected=set(self.phase))
                self.assertEqual(str(stop.exception), 'Android instrumentation process_crashed; completed=2/3; previous='
                                 + '.'.join(self.phase[1]) + '; previous_result=' + result
                                 + ('; previous_failure=unknown' if code == -2 else ''))

    def test_stop_and_deadline_keep_active_and_previous_distinct(self):
        raw = self.status(0, 1) + self.status(0, -2) + self.status(1, 1)
        with self.assertRaises(InstrumentationInterrupted) as stop:
            parse_run(raw + 'INSTRUMENTATION_FAILED: private-message', expected=set(self.phase))
        # The unterminated terminal code is not an outcome.
        timeout = deadline_failure((raw + self.status(1, 0).rstrip('\n')).encode(), expected=set(self.phase))
        for reason, error in (('runner_stopped', stop.exception), ('deadline', timeout)):
            self.assertEqual(str(error), f'Android instrumentation {reason}; completed=1/3; active='
                             + '.'.join(self.phase[1]) + '; previous=' + '.'.join(self.phase[0])
                             + '; previous_result=failed; previous_failure=unknown')

    def test_interruption_reports_only_closed_first_failure_codes_for_the_last_paired_failure(self):
        prefix = self.status(0, 1) + self.status(0, 0) + self.status(1, 1)
        stop = 'INSTRUMENTATION_RESULT: shortMsg=Process crashed.'
        for error, frame, category in (
                ('java.lang.ArrayIndexOutOfBoundsException',
                 'androidx.compose.runtime.composer.gapbuffer.SlotWriter.moveSlotGapTo', 'slot_table'),
                ('java.lang.IndexOutOfBoundsException', 'androidx.compose.runtime.SlotTable.clear', 'slot_table'),
                ('java.lang.IllegalStateException', 'androidx.compose.runtime.changelist.Operation$RemoveCurrentGroup.execute',
                 'compose_change'),
                ('androidx.compose.runtime.ComposeRuntimeError', 'androidx.compose.runtime.CompositionImpl.applyChangesInLocked',
                 'compose_change'),
                ('java.lang.AssertionError', 'androidx.compose.ui.test.SemanticsNodeInteraction.fetchOneOrThrow',
                 'compose_assertion'),
                ('androidx.compose.ui.test.ComposeTimeoutException', 'androidx.lifecycle.LifecycleRegistry.addObserver',
                 'compose_timeout'),
                ('java.lang.IllegalStateException', 'androidx.test.core.app.ActivityScenario.recreate', 'lifecycle'),
                ('org.junit.ComparisonFailure', 'org.junit.Assert.assertEquals', 'assertion'),
                ('java.lang.IllegalStateException', 'private.androidx.lifecycle.Custom.fail', 'invalid_state'),
                ('java.lang.ArrayIndexOutOfBoundsException', 'private.slot_table.Example.fail', 'index_error'),
                ('private.CustomException', 'androidx.compose.runtime.SlotTable.clear', 'unknown')):
            stack = (f'INSTRUMENTATION_STATUS: stack={error}: content://private/989654\n'
                     '  private message with slot_table and ComposeTimeoutException\n'
                     f'\tat {frame}(PrivateName.kt:989654)\n'
                     '\tat androidx.compose.runtime.SlotTable.clear(PrivateName.kt:989654)\n')
            raw = prefix + stack + self.status(1, -2)
            trace = {
                'androidx.compose.runtime.composer.gapbuffer.SlotWriter.moveSlotGapTo': 'move_slot_gap,clear_table',
                'androidx.compose.runtime.SlotTable.clear': 'clear_table,clear_table',
                'androidx.compose.runtime.changelist.Operation$RemoveCurrentGroup.execute': 'change_remove,clear_table',
                'androidx.compose.runtime.CompositionImpl.applyChangesInLocked': 'apply_locked,clear_table',
            }.get(frame) if category in ('slot_table', 'compose_change') else None
            with self.subTest(category=category), redirect_stdout(io.StringIO()) as log:
                with self.assertRaises(InstrumentationInterrupted) as crash:
                    parse_run(raw + stop, expected=set(self.phase))
                deadline = deadline_failure(raw.encode(), expected=set(self.phase))
                self.assertEqual(log.getvalue(), '')
                for reason, error_result in (('process_crashed', crash.exception), ('deadline', deadline)):
                    self.assertEqual(str(error_result), f'Android instrumentation {reason}; completed=2/3; previous='
                                     + '.'.join(self.phase[1]) + '; previous_result=failed; previous_failure=' + category
                                     + ('; previous_frames=' + trace if trace else ''))

    def test_compose_measure_requires_a_direct_known_layout_frame(self):
        prefix = self.status(0, 1)
        stop = 'INSTRUMENTATION_RESULT: shortMsg=Process crashed.'
        header = 'INSTRUMENTATION_STATUS: stack=java.lang.IllegalArgumentException: private\n'
        helper = '\tat androidx.compose.ui.internal.InlineClassHelperKt.throwIllegalArgumentException(Private.kt:36)\n'
        delegate = '\tat androidx.compose.ui.node.MeasureAndLayoutDelegate.measureAndLayout(Private.kt:923)\n'
        view = '\tat androidx.compose.ui.platform.AndroidComposeView.measureAndLayout(Private.kt:999)\n'
        draw = '\tat androidx.compose.ui.platform.AndroidComposeView.dispatchDraw(Private.kt:345)\n'
        self.enterContext(mock.patch('run_packaged_instrumentation.source_inventory', return_value=set(self.phase)))
        for stack, expected in (
                (header + delegate + view + draw, 'compose_measure; previous_frames=measure_delegate,measure_view,dispatch_draw'),
                (header + helper + delegate + view + draw, 'compose_measure; previous_frames=measure_delegate,measure_view,dispatch_draw'),
                (header + helper + helper + delegate, 'unknown'),
                (header + helper + draw + delegate, 'unknown'),
                (header + helper.replace('Kt.', 'KtExtra.') + delegate, 'unknown'),
                (header + helper + 'Caused by: private failure\n' + delegate, 'unknown'),
                (header.replace('IllegalArgumentException', 'RuntimeException') + helper + delegate, 'unknown'),
                (header + view + 'Caused by: private failure\n' + delegate, 'compose_measure; previous_frames=measure_view'),
                (header + delegate.replace('LayoutDelegate.', 'LayoutDelegateOther.'), 'unknown'),
                (header + view.replace('measureAndLayout', 'measureAndLayoutExtra'), 'unknown'),
                (header + draw + delegate, 'unknown'),
                (header + 'Caused by: private failure\n' + delegate, 'unknown'),
                (header + '\tSuppressed: private failure\n' + view, 'unknown'),
                (header + delegate + header + delegate, 'unknown'),
                (header.replace('IllegalArgumentException', 'RuntimeException') + delegate, 'unknown')):
            with self.subTest(expected=expected), redirect_stdout(io.StringIO()) as log:
                raw = prefix + stack + self.status(0, -2)
                with self.assertRaises(InstrumentationInterrupted) as crash:
                    parse_run(raw + stop, expected=set(self.phase))
                deadline = deadline_failure(raw.encode(), expected=set(self.phase))
                for reason, error in (('process_crashed', crash.exception), ('deadline', deadline)):
                    self.assertEqual(str(error), f'Android instrumentation {reason}; completed=1/3; previous='
                                     + '.'.join(self.phase[0]) + '; previous_result=failed; previous_failure=' + expected)
                self.assertEqual(log.getvalue(), '')

    def test_interruption_reports_only_verified_last_owner_checkpoint(self):
        account = ('io.syn443.android.AccountLifecycleTest', 'recreatedAccountIgnoresLatePortalGrantUntilANewGrantArrives')
        picker = ('io.syn443.android.LocalRouteReceiverTest', 'pickerCancellationPreservesRecipientAndRetiredResultsStayWithTheirOwner')
        expected = {account, picker}
        inventory = self.enterContext(mock.patch('run_packaged_instrumentation.source_inventory', return_value=expected))
        stop = 'INSTRUMENTATION_RESULT: shortMsg=Process crashed.'
        tag = 'INSTRUMENTATION_STATUS: stack=java.lang.AssertionError: SYN443_OWNER_STAGE '
        first = tag + 'REPLACEMENT argument measure\n'
        second = tag + 'CURRENT_PICK assertion app\n'

        def status(identity, code):
            return event(identity[1], 1 if identity == account else 2, code).replace('io.syn443.android.ExampleTest', identity[0])

        start = status(account, 1)
        failed = start + first + 'Caused by: private details\n' + status(account, -2)
        active = failed + status(picker, 1)
        for raw, owner in (
                (failed, 'REPLACEMENT,argument,measure'),
                (start + tag + 'RECREATE layout_thread app\n' + status(account, -2), 'RECREATE,layout_thread,app'),
                (start + tag + 'NEW_GRANT layout_thread app\n' + status(account, -2), 'NEW_GRANT,layout_thread,app'),
                (start + tag + 'NEW_GRANT layout_thread measure\n' + status(account, -2), None),
                (start + tag + 'START layout_thread app\n' + status(account, -2), None),
                (active + tag + 'CURRENT_PICK layout_thread app\n' + status(picker, -2), None),
                (active + second, 'REPLACEMENT,argument,measure'),
                (active + second + status(picker, -2), 'CURRENT_PICK,assertion,app'),
                (active + status(picker, -2), None),
                (active + first + status(picker, -2), None),
                (start + first + first + status(account, -2), None),
                (start + first.replace('measure', 'private') + status(account, -2), None),
                (start + first.replace('stack=', 'stream=') + status(account, -2), None),
                (start + first, None),
                *((active + second + status(picker, code), None) for code in (0, -1, -3, -4))):
            with self.subTest(owner=owner), redirect_stdout(io.StringIO()) as log:
                with self.assertRaises(InstrumentationInterrupted) as crash:
                    parse_run(raw + stop, expected=expected)
                deadline = deadline_failure(raw.encode(), expected=expected)
                for error in (crash.exception, deadline):
                    self.assertNotIn('private', str(error))
                    self.assertEqual(str(error).split('; previous_owner=')[1:], [owner] if owner else [])
                self.assertEqual(log.getvalue(), '')
        inventory.return_value = {picker}
        for scope in (None, expected):
            with self.assertRaises(InstrumentationInterrupted) as crash:
                parse_run(failed + stop, expected=scope)
            self.assertNotIn('previous_owner=', str(crash.exception))

    def test_interruption_limits_compose_labels_to_the_first_eight_direct_frames(self):
        prefix = self.status(0, 1) + 'INSTRUMENTATION_STATUS: stack=java.lang.ArrayIndexOutOfBoundsException: private\n'
        stop = self.status(0, -2) + 'INSTRUMENTATION_RESULT: shortMsg=Process crashed.'
        expected = ('Android instrumentation process_crashed; completed=1/3; previous=' + '.'.join(self.phase[0])
                    + '; previous_result=failed; previous_failure=slot_table; previous_frames=')
        frames = ('composer.gapbuffer.SlotWriter.moveSlotGapTo', 'SlotWriter.removeSlots', 'SlotWriter.removeGroup',
                  'ComposerKt.removeCurrentGroup', 'SlotTable.clear', 'CompositionImpl.dispose',
                  'CompositionImpl.applyChanges', 'CompositionImpl.applyLateChanges', 'SlotWriter.update')
        lines = [f'\tat androidx.compose.runtime.{name}(Private.kt:989654)\n' for name in frames]
        for middle, labels in (
                (''.join(lines), 'move_slot_gap,remove_slots,remove_group,remove_current_group,clear_table,'
                                 'dispose,apply_changes,apply_late'),
                (lines[0] + '\tat java.net.Socket.connect(Private.kt:989654)\n' * 7 + lines[1], 'move_slot_gap'),
                (lines[0] + '\tat androidx.compose.runtime.SlotWriter.removeGroupPrivate(Private.kt:989654)\n'
                 + lines[4], 'move_slot_gap,clear_table'),
                (lines[0] + 'Caused by: private\n' + lines[1], 'move_slot_gap'),
                (lines[0] + '\tSuppressed: private\n' + lines[1], 'move_slot_gap'),
                (lines[0] + '\tat private(content://private/989654)\n' + lines[1], 'move_slot_gap')):
            with self.subTest(labels=labels), redirect_stdout(io.StringIO()) as log:
                with self.assertRaises(InstrumentationInterrupted) as crash:
                    parse_run(prefix + middle + stop, expected=set(self.phase))
                self.assertEqual(str(crash.exception), expected + labels)
                self.assertEqual(log.getvalue(), '')

    def test_interruption_compose_labels_require_verified_owner_and_do_not_cross_cases(self):
        stack = ('INSTRUMENTATION_STATUS: stack=java.lang.IllegalStateException: private\n'
                 '\tat androidx.compose.runtime.SlotWriter.removeSlots(Private.kt:989654)\n')
        first = self.status(0, 1) + stack + self.status(0, -2)
        second = self.status(1, 1) + stack.replace('removeSlots', 'removeGroup')
        stop = 'INSTRUMENTATION_ABORTED: private'
        with mock.patch('run_packaged_instrumentation.source_inventory', return_value=set()):
            with self.assertRaises(InstrumentationInterrupted) as missing:
                parse_run(first + stop, expected=set(self.phase))
            self.assertEqual(str(missing.exception), 'Android instrumentation runner_stopped; completed=1/3')
        for tail, suffix in ((second, 'slot_table; previous_frames=remove_slots'),
                             (second + self.status(1, -2), 'slot_table; previous_frames=remove_group'),
                             (second + stack + self.status(1, -2), 'unknown'),
                             (self.status(1, 1) + self.status(1, -2), 'unknown')):
            with self.subTest(suffix=suffix), self.assertRaises(InstrumentationInterrupted) as crash:
                parse_run(first + tail + stop, expected=set(self.phase))
            self.assertEqual(str(crash.exception).partition('; previous_failure=')[2], suffix)

    def test_interruption_does_not_borrow_a_hint_from_stream_duplicate_headers_or_unfinished_tests(self):
        first = self.status(0, 1) + 'INSTRUMENTATION_STATUS: stack=java.lang.AssertionError: private\n'
        slot = '\tat androidx.compose.runtime.SlotWriter.removeGroup(Private.kt:989654)\n'
        timeout = 'INSTRUMENTATION_STATUS: stack=androidx.compose.ui.test.ComposeTimeoutException: private\n'
        stopped = 'INSTRUMENTATION_ABORTED: private'
        for detail, category in (
                ('INSTRUMENTATION_STATUS: stream=private\n' + slot, 'assertion'),
                ('Caused by: java.lang.IndexOutOfBoundsException: private\n' + slot, 'assertion'),
                ('\tSuppressed: java.lang.IllegalStateException\n' + slot, 'assertion'),
                ('\tat private.frame(Private.kt:989654)\n' + slot, 'assertion'),
                (slot + timeout, 'unknown')):
            raw = first + detail + self.status(0, -2) + self.status(1, 1) + timeout
            with self.subTest(category=category), self.assertRaises(InstrumentationInterrupted) as failure:
                parse_run(raw + stopped, expected=set(self.phase))
            self.assertEqual(str(failure.exception), 'Android instrumentation runner_stopped; completed=1/3; active='
                             + '.'.join(self.phase[1]) + '; previous=' + '.'.join(self.phase[0])
                             + '; previous_result=failed; previous_failure=' + category)
        for code in (0, -1, -3, -4):
            raw = first + slot + self.status(0, -2) + self.status(1, 1) + timeout + self.status(1, code)
            with self.subTest(code=code), self.assertRaises(InstrumentationInterrupted) as failure:
                parse_run(raw + stopped, expected=set(self.phase))
            self.assertNotIn('previous_failure=', str(failure.exception))
            self.assertNotIn('previous_frames=', str(failure.exception))
        with self.assertRaises(InstrumentationInterrupted) as unplanned:
            parse_run(first + slot + self.status(0, -2) + stopped)
        self.assertEqual(str(unplanned.exception), 'Android instrumentation runner_stopped; completed=1/3')

    def test_previous_requires_current_phase_and_rejects_cross_phase_results(self):
        raw = self.status(0, 1) + self.status(0, 0) + self.status(1, 1)
        stopped = 'INSTRUMENTATION_RESULT: shortMsg=Process crashed'
        with self.assertRaises(InstrumentationInterrupted) as stop:
            parse_run(raw + stopped)
        self.assertEqual(str(stop.exception), 'Android instrumentation process_crashed; completed=1/3; active='
                         + '.'.join(self.phase[1]))
        wrong = {RESOURCE_UI_IDENTITY, self.phase[1], self.phase[2]}
        with self.assertRaisesRegex(ValueError, '^Instrumentation phase identity inventory mismatch$'):
            parse_run(raw + stopped, expected=wrong)

    def test_previous_name_bound_does_not_fall_back_to_an_earlier_case(self):
        for length in (200, 201):
            name = 'x' * length
            expected = {('io.syn443.android.ExampleTest', method) for method in ('firstCase', name)}
            raw = START + PASS + event(name, 2, 1) + event(name, 2, 0)
            with mock.patch('run_packaged_instrumentation.source_inventory', return_value=frozenset(expected)):
                error = deadline_failure(raw.encode(), expected=expected)
            suffix = '; previous=io.syn443.android.ExampleTest.' + name + '; previous_result=pass'
            self.assertEqual(str(error), 'Android instrumentation deadline; completed=2/2'
                             + (suffix if length == 200 else ''))


class PackagedInstrumentationTest(unittest.TestCase):
    def _subscription_lines(self, stack, *, identity=SUBSCRIPTION_UI_IDENTITY, status=-2, known=True):
        owner, name = identity
        def emit(code):
            return event(name, 2, code).replace('io.syn443.android.ExampleTest', owner)
        raw = START + PASS + emit(1) + 'INSTRUMENTATION_STATUS: stack=' + stack + '\n' + emit(status) + END
        inventory = {('io.syn443.android.ExampleTest', 'firstCase'), identity} if known else None
        with redirect_stdout(io.StringIO()) as log:
            suite = parse_run(raw, expected=inventory)
        self.assertNotIn('private-data', log.getvalue())
        self.assertNotIn('private-data', ET.tostring(suite, encoding='unicode'))
        if status == -2:
            self.assertEqual('failure', suite[1][0].tag)
        return [s for s in log.getvalue().splitlines() if s.startswith('Subscription UI checkpoint:')]

    def test_subscription_ui_reports_only_seven_named_stages_of_the_expected_failure(self):
        names = ('INITIAL_READ', 'VISIBLE_SIGNAL', 'VISIBLE_RESULT', 'HIDDEN_SIGNAL',
                 'HIDDEN_IDLE', 'RESUME_READ', 'RESUME_IDLE')
        self.assertEqual(set(names), SUBSCRIPTION_UI_STAGES)
        for stage in names:
            stack = 'java.lang.AssertionError: SYN443_SUBSCRIPTION_STAGE ' + stage + '\nCaused by: private-data'
            self.assertEqual(['Subscription UI checkpoint: ' + stage], self._subscription_lines(stack))

    def test_subscription_ui_rejects_foreign_ambiguous_nonassertion_and_inexact_receipts(self):
        owner, name = SUBSCRIPTION_UI_IDENTITY
        header = 'java.lang.AssertionError: SYN443_SUBSCRIPTION_STAGE VISIBLE_RESULT'
        for value in (header + ' private-data', 'VISIBLE_RESULT', header.lower(),
                      header.replace('AssertionError', 'Exception'), header + '\nINSTRUMENTATION_STATUS: stack=' + header,
                      'private-data\nINSTRUMENTATION_STATUS: stack=' + header):
            self.assertEqual([], self._subscription_lines(value))
        for identity in ((owner, 'otherCase'), ('io.syn443.android.OtherTest', name)):
            self.assertEqual([], self._subscription_lines(header, identity=identity))
        self.assertEqual([], self._subscription_lines(header, known=False))
        for status in (0, -1, -3, -4):
            self.assertEqual([], self._subscription_lines(header, status=status))

    def test_only_exact_video_cancel_checkpoint_is_printed(self):
        owner, name = VIDEO_UI_IDENTITY
        tag = "java.lang.AssertionError: SYN443_VIDEO_STAGE "
        for who, message, expected in (
            *((owner, tag + stage, stage) for stage in VIDEO_UI_STAGES),
            (owner, tag + "private-data", None), (owner, tag + "blocked private-data", None),
            (owner, "blocked", None), ("io.syn443.android.OtherTest", tag + "blocked", None),
            (owner, tag + "blocked\nINSTRUMENTATION_STATUS: stack=" + tag + "setup", None),
        ):
            prefix = SECOND.replace("io.syn443.android.ExampleTest", who).replace("secondCase", name)
            failure = event("secondCase", 2, -2).replace("io.syn443.android.ExampleTest", who).replace("secondCase", name)
            log = io.StringIO()
            with redirect_stdout(log):
                suite = parse_run(START + PASS + prefix + "INSTRUMENTATION_STATUS: stack=" +
                                  message + "\n" + failure + END)
            self.assertEqual("failure", suite[1][0].tag)
            printed = log.getvalue()
            self.assertNotIn("private-data", printed)
            self.assertEqual([line for line in printed.splitlines() if line.startswith("Video cancellation stage:")],
                             ["Video cancellation stage: " + expected] if expected else [])

    def _ac21_report(self, stack, identity=AC21_IDENTITY, code=-2):
        owner, method = identity
        def record(status):
            return event(method, 2, status).replace('io.syn443.android.ExampleTest', owner)
        log = io.StringIO()
        with redirect_stdout(log):
            suite = parse_run(START + PASS + record(1) + 'INSTRUMENTATION_STATUS: stack=' +
                              stack + '\n' + record(code) + END)
        if code:
            self.assertEqual(f'AndroidJUnitRunner status {code}', suite[1][0].get('message'))
        return log.getvalue().splitlines()

    def test_split_dns_and_changed_checkpoint_accept_only_their_own_closed_failure(self):
        for identity, body, want in (
            (AC15_IDENTITY, 'SYN443_AC15_V1 stage=dns_a_timeout receipts=0101110 same=10111',
             'AC15 DNS checkpoint: stage=dns_a_timeout, receipts=0101110, same=10111'),
            (HANDOVER_IDENTITY, 'SYN443_HANDOVER_CHANGED_V1 result=timeout udp=021 same=10111',
             'Handover changed: result=timeout, received/matched/sent=021, same-owner/generation/epoch/tunnel/online=10111'),
        ):
            head = 'java.lang.AssertionError: ' + body
            other = AC15_IDENTITY if identity == HANDOVER_IDENTITY else HANDOVER_IDENTITY
            owner, name = identity
            stack = f'{head}\n    at {owner}.{name}(VpnLifecycleTest.kt:1234)\nCaused by: private-value'
            for code in (-2, -1):
                printed = self._ac21_report(stack, identity, code)
                self.assertEqual(printed[-1], want)
                self.assertIn('Test source line: 1234', printed)
                self.assertNotIn('private-value', str(printed))
            for invalid in (head + ' private-value', head + '\n', head.replace('timeout', 'forged'),
                            head.replace('10111', '10121'), head.replace(' same=', '1 same=')):
                self.assertIsNone(dns_checkpoint(identity, invalid))
            self.assertIsNone(dns_checkpoint(other, head))
            self.assertNotIn(want, self._ac21_report(stack, other))
            self.assertNotIn(want, self._ac21_report(stack, identity, 0))
            for first, second in ((head, head), ('private-value', head), (head, 'private-value')):
                self.assertNotIn(want, self._ac21_report(first + '\nINSTRUMENTATION_STATUS: stack=' + second, identity))

    def test_udp_checkpoints_distinguish_same_name_receipt_reply_and_local_socket_reuse(self):
        head = 'java.lang.AssertionError: '
        for identity, body, want in (
            (AC15_IDENTITY, 'SYN443_AC15_V2 stage=public_aaaa_timeout receipts=1111000 same=11111 '
             'named=110 sent=110 sockets=nnnnr overlay=dt',
             'AC15 DNS checkpoint: stage=public_aaaa_timeout, receipts=1111000, same=11111, '
             'named=110, sent=110, sockets=nnnnr, overlay=dt'),
            (AC15_IDENTITY, 'SYN443_AC15_V2 stage=dns_a_timeout receipts=0000000 same=11111 '
             'named=000 sent=000 sockets=nxxxx overlay=xx',
             'AC15 DNS checkpoint: stage=dns_a_timeout, receipts=0000000, same=11111, '
             'named=000, sent=000, sockets=nxxxx, overlay=xx'),
            (AC15_IDENTITY, 'SYN443_AC15_V3 stage=dns_a_timeout receipts=1000000 same=11111 '
             'named=000 sent=000 sockets=nxxxx overlay=xx sender=no_dns bgBefore=10 bgAfter=01',
             'AC15 DNS checkpoint: stage=dns_a_timeout, receipts=1000000, same=11111, '
             'named=000, sent=000, sockets=nxxxx, overlay=xx, sender=no_dns, bgBefore=10, bgAfter=01'),
            (AC21_IDENTITY, 'SYN443_AC21_V3 phase=restored step=provider result=ok_timeout_ok receipts=111 '
             'apply=stable a=sent aaaa=pending named=11 sockets=nn',
             'AC21 checkpoint: phase=restored, step=provider, result=ok_timeout_ok, receipts=111, '
             'apply=stable, a=sent, aaaa=pending, named=11, sockets=nn'),
            (AC21_IDENTITY, 'SYN443_AC21_V4 phase=restored step=provider result=timeout_ok_ok receipts=011 '
             'apply=unavailable a=missing aaaa=sent named=01 sockets=nn sender=stable bgBefore=01 bgAfter=10',
             'AC21 checkpoint: phase=restored, step=provider, result=timeout_ok_ok, receipts=011, '
             'apply=unavailable, a=missing, aaaa=sent, named=01, sockets=nn, sender=stable, bgBefore=01, bgAfter=10'),
            (HANDOVER_IDENTITY, 'SYN443_HANDOVER_V2 phase=baseline result=repeat_timeout udp=211 same=11111 '
             'named=1 sockets=nr',
             'Handover baseline: result=repeat_timeout, received/matched/sent=211, '
             'same-owner/generation/epoch/tunnel/online=11111, named=1, sockets=nr'),
            (HANDOVER_IDENTITY, 'SYN443_HANDOVER_CHANGED_V2 result=timeout udp=100 same=unknown named=1 sockets=n',
             'Handover changed: result=timeout, received/matched/sent=100, '
             'same-owner/generation/epoch/tunnel/online=unknown, named=1, sockets=n'),
        ):
            stack = head + body
            for code in (-1, -2):
                report = self._ac21_report(stack + '\nCaused by: private-value', identity, code)
                self.assertEqual(want, report[-1])
                self.assertNotIn('private-value', str(report))
            other = AC15_IDENTITY if identity != AC15_IDENTITY else AC21_IDENTITY
            for invalid, case, status in (
                (stack, other, -2), (stack, identity, 0), (stack, identity, -3), (stack, identity, -4),
                (stack + ' private-value', identity, -2), (stack.replace('sockets=', 'sockets=private-value'), identity, -2),
                (stack.partition(' named=')[0], identity, -2),
                (stack + '\nINSTRUMENTATION_STATUS: stack=' + stack, identity, -2),
                ('private-value\nINSTRUMENTATION_STATUS: stack=' + stack, identity, -2),
            ):
                report = self._ac21_report(invalid, case, status)
                self.assertFalse(any('sockets=' in line or 'private-value' in line for line in report))

    def test_split_dns_sender_and_background_are_closed_and_only_extend_version_three(self):
        head = ('java.lang.AssertionError: SYN443_AC15_V3 stage=dns_a_timeout receipts=1000000 same=11111 '
                'named=000 sent=000 sockets=nxxxx overlay=xx')
        for sender in ('stable', 'changed', 'no_vpn', 'no_dns', 'no_routes', 'unknown'):
            with self.subTest(sender=sender):
                row = head + f' sender={sender} bgBefore=01 bgAfter=11'
                self.assertEqual(dns_checkpoint(AC15_IDENTITY, row),
                                 ('dns_a_timeout', '1000000', '11111', '000', '000', 'nxxxx', 'xx',
                                  sender, '01', '11'))
        row = head + ' sender=stable bgBefore=10 bgAfter=00'
        early = row.replace('dns_a_timeout', 'before').replace('nxxxx', 'xxxxx')
        self.assertIsNotNone(dns_checkpoint(AC15_IDENTITY, early.replace('stable', 'unknown')))
        none = row.replace('1000000', '0000000').replace('bgBefore=10', 'bgBefore=00')
        self.assertIsNotNone(dns_checkpoint(AC15_IDENTITY, none))
        for bad in (
            head, early, early.replace('stage=before', 'stage=uid'), row.replace('V3', 'V2'),
            row.replace('V3', 'V1'), row.replace('V3', 'V4'), row.replace('stable', 'private-value'),
            row.replace('bgBefore=10', 'bgBefore=2'), row.replace('bgAfter=00', 'bgAfter=000'),
            row.replace('bgBefore=10', 'bgBefore=private-value'), row.partition(' bgAfter=')[0],
            row.replace(' sender=stable', ''), row.replace(' bgBefore=10', ''),
            row.replace(' named=000 sent=000 sockets=nxxxx overlay=xx', ''),
            row + ' sender=changed', row + ' bgAfter=00', row.replace('nxxxx', 'nnxxx'),
            none.replace('bgBefore=00', 'bgBefore=01'), none.replace('bgAfter=00', 'bgAfter=10'),
            none.replace('named=000', 'named=100'), none.replace('0000000', '0000010'),
        ):
            self.assertIsNone(dns_checkpoint(AC15_IDENTITY, bad))
            self.assertFalse(any('sender=' in line or 'private-value' in line
                                 for line in self._ac21_report(bad, AC15_IDENTITY)))

    def test_udp_checkpoints_reject_mixed_versions_and_impossible_receipts(self):
        head = 'java.lang.AssertionError: '
        split = (head + 'SYN443_AC15_V2 stage=public_aaaa_timeout receipts=1111000 same=11111 '
                 'named=111 sent=110 sockets=nnnnn overlay=tt')
        self.assertIsNotNone(dns_checkpoint(AC15_IDENTITY, split))
        for bad in (split.replace('V2', 'V1'), split.replace('sent=110', 'sent=111'), split.replace('named=111', 'named=101'),
                    split.replace('nnnnn', 'rnnnn'), split.replace('nnnnn', 'nxnnn'), split.replace('nnnnn', 'nnnnx'),
                    split.replace('nnnnn', 'nnnnnn'), split.replace('tt', 'xt'), split.replace('tt', 'dx'),
                    split.replace('tt', 'private-value'), split.replace('named=111', 'named=1111')):
            self.assertIsNone(dns_checkpoint(AC15_IDENTITY, bad))
        ac21 = (head + 'SYN443_AC21_V3 phase=no_reader step=provider result=timeout_timeout_timeout '
                'receipts=000 apply=no_reader a=missing aaaa=missing named=00 sockets=nr')
        self.assertIsNotNone(ac21_checkpoint(ac21))
        self.assertIsNotNone(ac21_checkpoint(ac21.replace('nr', 'unknown')))
        self.assertIsNotNone(ac21_checkpoint(ac21.replace('timeout_timeout_timeout', 'dns_aaaa').replace('nr', 'nx')))
        for bad in (ac21.replace('V3', 'V2'), ac21.replace('nr', 'rx'), ac21.replace('nr', 'nx'),
                    ac21.replace('apply=no_reader', 'apply=stable'), ac21.replace('named=00', 'named=02'),
                    ac21.replace('000', '100').replace(' a=missing', ' a=sent')):
            self.assertIsNone(ac21_checkpoint(bad))
        baseline = head + 'SYN443_HANDOVER_V2 phase=baseline result=repeat_timeout udp=211 same=11111 named=1 sockets=nn'
        for bad in (baseline.replace('V2', 'V1'), baseline.replace('named=1', 'named=0'),
                    baseline.replace('211', '212'), baseline.replace('nn', 'nx'), baseline.replace('nn', 'rn')):
            self.assertIsNone(handover_checkpoint(bad))
        changed = head + 'SYN443_HANDOVER_CHANGED_V2 result=timeout udp=111 same=11111 named=1 sockets=n'
        for bad in (changed.replace('V2', 'V1'), changed.replace('named=1', 'named=2'),
                    changed.replace('sockets=n', 'sockets=nn'), changed.replace('sockets=n', 'sockets=r')):
            self.assertIsNone(dns_checkpoint(HANDOVER_IDENTITY, bad))

    def test_ac21_timeout_sender_and_earlier_questions_are_closed_and_only_extend_version_four(self):
        head = ('java.lang.AssertionError: SYN443_AC21_V4 phase=restored step=provider result=timeout_ok_ok '
                'receipts=011 apply=unavailable a=missing aaaa=sent named=01 sockets=nn')
        for sender in ('stable', 'changed', 'no_vpn', 'no_dns', 'no_routes', 'unknown'):
            for outcome in ('timeout_ok_ok', 'ok_timeout_ok', 'timeout_timeout_timeout', 'dns_aaaa', 'ipv6', 'after'):
                row = head.replace('timeout_ok_ok', outcome) + f' sender={sender} bgBefore=01 bgAfter=11'
                self.assertEqual(ac21_checkpoint(row)[-3:], (sender, '01', '11'))
        row = head + ' sender=stable bgBefore=01 bgAfter=10'
        self.assertIsNotNone(ac21_checkpoint(row.replace('restored', 'baseline').replace('bgBefore=01', 'bgBefore=00')))
        self.assertIsNotNone(ac21_checkpoint(row.replace('stable', 'unknown').replace('timeout_ok_ok', 'ok_ok_timeout')))
        for bad in (head, row.replace('V4', 'V3'), row.replace('V4', 'V5'), row.replace('stable', 'private-value'),
                    row.replace('restored', 'baseline'), row.replace('provider', 'window_before'),
                    row.replace('timeout_ok_ok', 'ok_ok_timeout'), row.replace('timeout_ok_ok', 'dns_a'),
                    row.replace('timeout_ok_ok', 'dns_aaaa').replace('sockets=nn', 'sockets=xx'),
                    row.replace(' sender=stable', ''), row.replace('bgBefore=01', 'bgBefore=2'),
                    row.replace('bgAfter=10', 'bgAfter=100'), row.replace(' named=01 sockets=nn', ''),
                    row + ' sender=changed', row + ' bgAfter=00', row.partition(' bgAfter=')[0]):
            self.assertIsNone(ac21_checkpoint(bad))
            self.assertFalse(any('AC21 checkpoint' in line or 'private-value' in line for line in self._ac21_report(bad)))

    def test_udp_checkpoints_keep_the_original_single_send_and_timeout(self):
        root = Path(__file__).resolve().parent.parent / 'app/src/androidTest'
        traffic = (root / 'java/io/syn443/android/acceptance/TunnelTrafficProvider.java').read_text(encoding='utf-8')
        self.assertIn('private static final int TIMEOUT_MS = 1250;', traffic)
        dns = traffic.split('private static String dns(', 1)[1].split('private static void assignedHttp(', 1)[0]
        self.assertEqual(1, dns.count('new DatagramSocket()'))
        self.assertEqual(1, dns.count('socket.setSoTimeout(TIMEOUT_MS)'))
        self.assertEqual(2, dns.count('socket.setSoTimeout('))
        self.assertIn('if (sample == Sample.SSH) socket.setSoTimeout(5000);\n'
                      '            else socket.setSoTimeout(TIMEOUT_MS);', dns)
        self.assertIn('sshDenied ? Sample.SSH_DENIED : sshDns ? Sample.SSH : Sample.XHTTP', traffic)
        self.assertEqual(1, dns.count('socket.send('))
        self.assertEqual(1, dns.count('socket.receive('))
        self.assertLess(dns.index('socket.send('), dns.index('trace.sent(socket.getLocalPort())'))
        self.assertNotRegex(dns, r'\b(?:for|while)\s*\(')
        trace = traffic.split('private static final class DnsTrace', 1)[1].split('private enum Sample', 1)[0]
        self.assertEqual(['udpSockets', 'udpOverlay'], re.findall(r'reply\.putString\("(\w+)"', trace))
        self.assertNotRegex(trace, r'\bstatic\s+(?:final\s+)?int\[\]|\.putInt|\.putLong|\.toString\(')
        tests = (root / 'kotlin/io/syn443/android/VpnLifecycleTest.kt').read_text(encoding='utf-8')
        for marker in ('SYN443_AC21_V4', 'SYN443_AC15_V3', 'SYN443_HANDOVER_V2', 'SYN443_HANDOVER_CHANGED_V2'):
            self.assertEqual(1, tests.count(marker))
        self.assertEqual(1, tests.count('shell("$command splitDns --arg $token")'))
        self.assertIn('assertEquals("Only the first lookup may reach the upstream", 1, receipts.get())', tests)

    def test_dns_owner_is_observed_only_after_failure_without_a_probe(self):
        root = Path(__file__).resolve().parent.parent / 'app/src/androidTest'
        source = (root / 'java/io/syn443/android/acceptance/TunnelTrafficProvider.java').read_text(encoding='utf-8')
        self.assertEqual(3, source.count('failureLink(connectivity, vpn)'))
        sample = source.split('String a = dns(arg, 1, Sample.NORMAL, trace);', 1)[1].split('stage = "ipv6";', 1)[0]
        self.assertIn('if ("timeout".equals(a)) result.putString("udpOwner", failureLink(connectivity, vpn));', sample)
        self.assertLess(sample.index('failureLink('), sample.index('String aaaa = dns('))
        self.assertIn('if ("timeout".equals(aaaa) && !result.containsKey("udpOwner"))', sample)
        self.assertEqual(1, sample.count('dns('))
        refusal = source.split('result.putString("result", "invalid_" + stage);', 1)[1].split('} finally {', 1)[0]
        self.assertIn('if (split && vpn != null) result.putString("udpOwner", failureLink(connectivity, vpn));',
                      refusal)
        observation = source.split('private static String failureLink(', 1)[1].split('\n    }', 1)[0]
        for read in ('getActiveNetwork()', 'getNetworkCapabilities(active)', 'getLinkProperties(active)'):
            self.assertEqual(1, observation.count('connectivity.' + read))
        self.assertIn('catch (RuntimeException unavailable)', observation)
        self.assertEqual({'stable', 'changed', 'no_vpn', 'no_dns', 'no_routes', 'unknown'},
                         set(re.findall(r'"([a-z_]+)"', observation)))
        self.assertNotRegex(observation, r'\b(?:dns|send|connect|receive|sleep|while|for)\s*\(|new .*Socket')
        fixture = (root / 'kotlin/io/syn443/android/VpnLifecycleTest.kt').read_text(encoding='utf-8')
        self.assertEqual(1, fixture.count('shell("$command sample --arg $token")'))
        self.assertLess(fixture.index('window.set(during)'), fixture.index('shell("$command sample --arg $token")'))
        self.assertLess(fixture.index('shell("$command sample --arg $token")'), fixture.index('window.set(DnsWindow('))
        self.assertIn('current.earlier.any { TunnelTrafficProvider.fixtureQuestion(packet, it) != 0 }', fixture)
        self.assertEqual(1, fixture.count('splitStarted.set(true)'))
        self.assertLess(fixture.index('splitStarted.set(true)'), fixture.index('shell("$command splitDns --arg $token")'))
        self.assertIn('val afterDispatch = splitStarted.get()', fixture)
        self.assertIn('background.add("$zone-$afterDispatch")', fixture)

    def test_handover_baseline_reports_only_bounded_outcomes_and_original_line(self):
        owner, method = HANDOVER_IDENTITY
        self.assertEqual(('io.syn443.android.VpnLifecycleTest',
                          'nativeNetworkAcknowledgementRestoresTrafficWithoutDiagnosticConsent'), HANDOVER_IDENTITY)
        for result in ('ready', 'ok', 'timeout', 'repeat_timeout', 'stale', 'invalid', 'invalid_uid',
                       'invalid_before', 'invalid_dns_a', 'invalid_between', 'invalid_repeat', 'invalid_after'):
            head = f'java.lang.AssertionError: SYN443_HANDOVER_V1 phase=baseline result={result} udp=210 same=10111'
            self.assertEqual((result, '210', '10111'), handover_checkpoint(head))
            self.assertEqual((result, '000', 'unknown'), handover_checkpoint(
                head.replace('210', '000').replace('10111', 'unknown')))
        head = 'java.lang.AssertionError: SYN443_HANDOVER_V1 phase=baseline result=timeout udp=000 same=11111'
        stack = f'{head}\n    at {owner}.{method}(VpnLifecycleTest.kt:1032)\nCaused by: private-token'
        for code, category in ((-2, 'failure'), (-1, 'error')):
            self.assertEqual(self._ac21_report(stack, HANDOVER_IDENTITY, code), [
                f'{category}: {owner}.{method}', 'Test failure category: assertion', 'Test source line: 1032',
                'Handover baseline: result=timeout, received/matched/sent=000, same-owner/generation/epoch/tunnel/online=11111',
            ])

    def test_handover_baseline_rejects_injected_duplicate_foreign_and_nonfailure_evidence(self):
        owner, method = HANDOVER_IDENTITY
        head = 'java.lang.AssertionError: SYN443_HANDOVER_V1 phase=baseline result=timeout udp=000 same=11111'
        for invalid in (head + ' private-token', 'private-token ' + head, head + '\n', head + ' ',
                        head.replace('baseline', 'changed'), head.replace('timeout', 'invalid_private-token'),
                        head.replace('000', '003'), head.replace('000', '0000'), head.replace('11111', '1012'),
                        head.replace('11111', 'private-token')):
            self.assertIsNone(handover_checkpoint(invalid))
        for stack, identity, code in (
            (head + ' private-token', HANDOVER_IDENTITY, -2),
            ('private-token\n    Suppressed: ' + head, HANDOVER_IDENTITY, -2),
            (head + '\nINSTRUMENTATION_STATUS: stack=' + head, HANDOVER_IDENTITY, -2),
            ('private-token\nINSTRUMENTATION_STATUS: stack=' + head, HANDOVER_IDENTITY, -2),
            (head + '\nINSTRUMENTATION_STATUS: stack=private-token', HANDOVER_IDENTITY, -2),
            (head, (owner, 'secondCase'), -2), (head, ('io.syn443.android.ExampleTest', method), -2),
            (head, AC21_IDENTITY, -2), (head, HANDOVER_IDENTITY, 0),
            (head, HANDOVER_IDENTITY, -3), (head, HANDOVER_IDENTITY, -4),
        ):
            lines = self._ac21_report(stack, identity, code)
            self.assertFalse(any('Handover baseline:' in line or 'private-token' in line for line in lines))

    def test_ac21_exact_outcomes_and_local_frames(self):
        owner, method = AC21_IDENTITY
        self.assertEqual(('io.syn443.android.VpnLifecycleTest',
                          'retainedTunStopsAndRestoresDnsAndIpv6ForAnotherUid'), AC21_IDENTITY)
        results = ['none', 'uid', 'before', 'dns_a', 'dns_aaaa', 'ipv6', 'after', 'unknown']
        results.extend('_'.join(row) for row in product(('ok', 'timeout'), repeat=3))
        for phase, step, result in product(('baseline', 'no_reader', 'restored'),
                                           ('window_before', 'provider', 'window_after', 'receipts'), results):
            head = f'java.lang.AssertionError: SYN443_AC21_V1 phase={phase} step={step} result={result} receipts=101'
            self.assertEqual((phase, step, result, '101'), ac21_checkpoint(head))
        for helper, result in (('$sample', 'dns_aaaa'), ('$assertWindow', 'none'), ('$sample', 'timeout_ok_timeout')):
            head = f'java.lang.AssertionError: SYN443_AC21_V1 phase=baseline step=window_before result={result} receipts=000'
            stack = (f'{head}\n    at {owner}.{method}{helper}(VpnLifecycleTest.kt:461)\n'
                     f'    at {owner}.{method}(VpnLifecycleTest.kt:479)\n    at private.owner.secret(Private.kt:11)')
            self.assertEqual(self._ac21_report(stack), [
                f'failure: {owner}.{method}', 'Test failure category: assertion', 'Test source line: 461',
                f'AC21 checkpoint: phase=baseline, step=window_before, result={result}, receipts=000',
            ])

    def test_ac21_apply_boundary_and_dns_completion_are_closed_failure_categories(self):
        states = ('missing', 'pending', 'sent')
        for phase in ('baseline', 'restored', 'no_reader'):
            boundaries = ('no_reader',) if phase == 'no_reader' else (
                'unchecked', 'stable', 'unavailable', 'changed', 'incomplete')
            for boundary, a, aaaa in product(boundaries, states, states):
                receipts = f'{int(a != "missing")}{int(aaaa != "missing")}1'
                head = (f'java.lang.AssertionError: SYN443_AC21_V2 phase={phase} step=provider '
                        f'result=timeout_ok_ok receipts={receipts} apply={boundary} a={a} aaaa={aaaa}')
                self.assertEqual((phase, 'provider', 'timeout_ok_ok', receipts, boundary, a, aaaa),
                                 ac21_checkpoint(head))
        head = ('java.lang.AssertionError: SYN443_AC21_V2 phase=restored step=provider '
                'result=timeout_ok_ok receipts=011 apply=stable a=missing aaaa=sent')
        for code in (-1, -2):
            self.assertEqual(self._ac21_report(head + '\nCaused by: private-token', AC21_IDENTITY, code), [
                'failure: ' + '.'.join(AC21_IDENTITY) if code == -2 else 'error: ' + '.'.join(AC21_IDENTITY),
                'Test failure category: assertion',
                'AC21 checkpoint: phase=restored, step=provider, result=timeout_ok_ok, receipts=011, '
                'apply=stable, a=missing, aaaa=sent',
            ])

    def test_ac21_apply_boundary_disallows_untrusted_and_conflicting_receipts(self):
        head = ('java.lang.AssertionError: SYN443_AC21_V2 phase=restored step=window_after '
                'result=timeout_ok_ok receipts=111 apply=changed a=pending aaaa=sent')
        for invalid in (
            head.replace('V2', 'V1'), head.replace('V2', 'V3'), head.partition(' apply=')[0],
            head.replace('changed', 'no_reader'), head.replace('restored', 'no_reader'),
            head.replace('changed', 'private-token'), head.replace('sent', 'private-token'),
            head.replace('pending', 'private-token'), head + ' private-token',
            head.replace('111', '011'), head.replace('111', '101'), head.replace('pending', 'missing'),
            head.replace('sent', 'missing'), head + ' aaaa=sent', head + '\n',
        ):
            self.assertIsNone(ac21_checkpoint(invalid))
        for stack, identity, code in (
            (head, HANDOVER_IDENTITY, -2), (head, AC15_IDENTITY, -2),
            (head, AC21_IDENTITY, 0), (head, AC21_IDENTITY, -3), (head, AC21_IDENTITY, -4),
            (head + '\nINSTRUMENTATION_STATUS: stack=' + head, AC21_IDENTITY, -2),
            ('private-token\nINSTRUMENTATION_STATUS: stack=' + head, AC21_IDENTITY, -2),
        ):
            lines = self._ac21_report(stack, identity, code)
            self.assertFalse(any('AC21 checkpoint' in line or 'private-token' in line for line in lines))

    def test_ac21_rejects_injected_duplicate_foreign_and_nonfailure_evidence(self):
        owner, method = AC21_IDENTITY
        head = 'java.lang.AssertionError: SYN443_AC21_V1 phase=restored step=provider result=ok_ok_ok receipts=111'
        for invalid in (head + ' private-token', 'private-token ' + head, head + ' ', head + '\n',
                        head.replace('restored', 'private-token'), head.replace('provider', 'private-token'),
                        head.replace('ok_ok_ok', 'dns_aaaaa'), head.replace('ok_ok_ok', 'ok_error_timeout'),
                        head.replace('ok_ok_ok', 'private-token_ok_ok_ok'), head[:-1], head + '0',
                        head[:-1] + '2', head.replace('AssertionError', 'RuntimeException')):
            self.assertIsNone(ac21_checkpoint(invalid))
        for stack, identity, code in (
            (head + ' private-token', AC21_IDENTITY, -2),
            ('private-token\n    Suppressed: ' + head, AC21_IDENTITY, -2),
            (head + '\nINSTRUMENTATION_STATUS: stack=' + head, AC21_IDENTITY, -2),
            (head, (owner, 'secondCase'), -2), (head, ('io.syn443.android.ExampleTest', method), -2),
            (head, AC21_IDENTITY, 0), (head, AC21_IDENTITY, -3), (head, AC21_IDENTITY, -4),
        ):
            lines = self._ac21_report(stack, identity, code)
            self.assertFalse(any('AC21' in line or 'private-token' in line for line in lines))

    def test_ac21_local_frames_must_match_owner_method_helper_filename_and_line(self):
        owner, method = AC21_IDENTITY
        for identity in (AC21_IDENTITY, (owner, 'secondCase'), ('io.syn443.android.ExampleTest', method)):
            classname, test = identity
            filename = classname.rsplit('.', 1)[1]
            frame = f'    at {classname}.{test}$sample({filename}.kt:83)'
            candidates = [frame.replace('$sample', replacement)
                          for replacement in ('$sampleMore', '$sample$1', '$assertWindow$lambda-1', '$private')]
            candidates += [frame.replace('.kt:', 'Other.kt:'), frame.replace(':83', ':10000'),
                           frame.replace(':83', ':0'), frame + ' private-token']
            if identity != AC21_IDENTITY:
                candidates += [frame, frame.replace('$sample', '$assertWindow')]
            lines = self._ac21_report('private-token\n' + '\n'.join(candidates), identity)
            self.assertEqual([f'failure: {classname}.{test}'], lines)

    def test_invitation_timeout_reports_only_the_first_owned_helper(self):
        returned = ('io.syn443.android.AdminInvitationReturnTest', 'recentInvitationCannotCrossGenerationOrExpiry')
        ui = ('io.syn443.android.AdminInvitationUiTest', 'staleOrReplacedRecipientReviewCannotIssueAnInvitation')
        head = ('androidx.compose.ui.test.ComposeTimeoutException: private-data\n'
                '\tat androidx.compose.ui.test.AndroidComposeUiTestEnvironment$AndroidComposeUiTestImpl.'
                'waitUntil(ComposeUiTest.android.kt:901)\n'
                '\tat androidx.compose.ui.test.junit4.AndroidComposeTestRule.waitUntil(AndroidComposeTestRule.android.kt:512)\n')
        for case, owner, helper, stage in (
            (returned, 'AdminInvitationReturnTest', 'install', 'install'),
            (returned, 'AdminInvitationReturnTest', 'enter', 'enter'),
            (returned, 'AdminInvitationReturnTest', 'issue', 'issue'),
            (returned, 'AdminInvitationReturnTest', 'await', 'await'),
            (returned, 'AdminInvitationReturnTest', 'returnToForm', 'return_to_form'),
            (returned, 'AdminInvitationUiTestKt', 'invitationField', 'focus'),
            (ui, 'AdminInvitationUiTestKt', 'clickInvitationButton', 'touch'),
            (ui, 'AdminInvitationUiTestKt', 'activateInvitationButton', 'semantic_action'),
            (ui, 'AdminInvitationUiTestKt', 'enterInvitationText', 'input'),
            (ui, 'AdminInvitationUiTest', 'waitForVersion', 'await_version'),
            (ui, 'AdminInvitationUiTest', 'waitFor', 'await'),
        ):
            name, method = case
            file = name.rsplit('.', 1)[1] + '.kt'
            stack = (head + f'\tat io.syn443.android.{owner}.{helper}({owner.removesuffix("Kt")}.kt:142)\n'
                     f'\tat {name}.click({file}:143)\n\tat {name}.{method}({file}:412)')
            with self.subTest(helper=helper):
                self.assertEqual(self._ac21_report(stack, case), [
                    f'failure: {name}.{method}', 'Test failure category: compose_timeout',
                    'Test source line: 412', 'Invitation UI checkpoint: ' + stage,
                ])

    def test_invitation_timeout_rejects_foreign_ambiguous_and_inexact_frames(self):
        case = ('io.syn443.android.AdminInvitationReturnTest', 'recentInvitationCannotCrossGenerationOrExpiry')
        head = 'androidx.compose.ui.test.ComposeTimeoutException: private-data\n'
        frame = '\tat io.syn443.android.AdminInvitationReturnTest.issue(AdminInvitationReturnTest.kt:171)'
        for invalid in (
            'private-data' + frame, frame + ' private-data', frame.replace('171', '0'), frame.replace('171', '12345'),
            frame.replace('.issue(', '.issueLater('), frame.replace('.issue(', '.issue$default('),
            frame.replace('ReturnTest.kt', 'UiTest.kt'), frame.replace('ReturnTest.issue', 'UiTestKt.issue'),
            frame.replace('io.syn443.', 'io.other.'), frame.replace('ReturnTest', 'UiTest').replace('issue', 'open'),
            '\tat androidx.compose.ui.test.Other.waitUntil(Other.kt:16)',
            'Caused by: private-data', '    Suppressed: private-data', frame + '\nINSTRUMENTATION_STATUS: stack=' + head.rstrip(),
        ):
            lines = self._ac21_report(head + invalid + '\n' + frame, case)
            self.assertFalse(any('Invitation UI checkpoint:' in line or 'private-data' in line for line in lines))
        for identity, stack, code in (
            (('io.syn443.android.ExampleTest', case[1]), head + frame, -2),
            ((case[0], 'anotherCase'), head + frame, -2),
            ((case[0], 'staleOrReplacedRecipientReviewCannotIssueAnInvitation'), head + frame, -2),
            (case, 'java.lang.AssertionError: private-data\n' + frame, -2),
            (case, head + frame, 0), (case, head + frame, -1), (case, head + frame, -3),
        ):
            lines = self._ac21_report(stack, identity, code)
            self.assertFalse(any('Invitation UI checkpoint:' in line or 'private-data' in line for line in lines))

    def test_resource_checkpoint_keeps_original_timeout_and_prints_only_closed_owned_fields(self):
        for fields in (
            'button=disabled result=absent error=absent lifecycle=RESUMED',
            'button=enabled result=absent error=present lifecycle=STARTED',
            'button=absent result=absent error=absent lifecycle=CREATED',
            'button=multiple result=multiple error=absent lifecycle=DESTROYED',
            'button=unavailable result=unavailable error=unavailable lifecycle=UNKNOWN',
        ):
            classname, method = RESOURCE_UI_IDENTITY
            pending = SECOND.replace('io.syn443.android.ExampleTest', classname).replace('secondCase', method)
            failure = event('secondCase', 2, -2).replace('io.syn443.android.ExampleTest', classname).replace('secondCase', method)
            stack = ('INSTRUMENTATION_STATUS: stack=androidx.compose.ui.test.ComposeTimeoutException: private timeout\n'
                     f'    at {classname}.{method}(PrototypeTest.kt:30)\n'
                     f'    Suppressed: java.lang.AssertionError: SYN443_RESOURCE_UI_V1 {fields}\n'
                     '        at private.owner.secret(Private.kt:99)\n')
            output = io.StringIO()
            with redirect_stdout(output):
                suite = parse_run(START + PASS + pending + stack + failure + END)
            self.assertEqual('failure', suite[1][0].tag)
            self.assertEqual('AndroidJUnitRunner status -2', suite[1][0].get('message'))
            self.assertEqual(output.getvalue().splitlines(), [
                f'failure: {classname}.{method}', 'Test failure category: compose_timeout', 'Test source line: 30',
                'Resource UI checkpoint: ' + fields.replace(' ', ', '),
            ])

    def test_resource_checkpoint_rejects_foreign_raw_duplicate_and_success_markers(self):
        marker = ('    Suppressed: java.lang.AssertionError: SYN443_RESOURCE_UI_V1 '
                  'button=enabled result=absent error=present lifecycle=RESUMED')
        for invalid in (marker + ' private', marker.replace('enabled', 'secret'), marker.replace('RESUMED', 'private'),
                        marker.replace('absent', '17'), marker.replace('AssertionError', 'RuntimeException'),
                        marker.replace('Suppressed: ', ''), marker + '\nprivate'):
            self.assertIsNone(resource_ui_checkpoint(invalid))
        for owner, method, markers, outcome in (
            ('io.syn443.android.ExampleTest', RESOURCE_UI_IDENTITY[1], marker, -2),
            (RESOURCE_UI_IDENTITY[0], 'secondCase', marker, -2),
            (*RESOURCE_UI_IDENTITY, marker + '\n' + marker, -2),
            (*RESOURCE_UI_IDENTITY, marker, 0),
        ):
            pending = SECOND.replace('io.syn443.android.ExampleTest', owner).replace('secondCase', method)
            finish = event('secondCase', 2, outcome).replace('io.syn443.android.ExampleTest', owner).replace('secondCase', method)
            stack = 'INSTRUMENTATION_STATUS: stack=androidx.compose.ui.test.ComposeTimeoutException: private\n' + markers + '\n'
            output = io.StringIO()
            with redirect_stdout(output):
                suite = parse_run(START + PASS + pending + stack + finish + END)
            self.assertNotIn('Resource UI checkpoint:', output.getvalue())
            self.assertNotIn('private', output.getvalue())
            self.assertEqual(bool(outcome), bool(list(suite[1])))
        pending = SECOND.replace('io.syn443.android.ExampleTest', RESOURCE_UI_IDENTITY[0]).replace('secondCase', RESOURCE_UI_IDENTITY[1])
        failure = event('secondCase', 2, -2).replace('io.syn443.android.ExampleTest', RESOURCE_UI_IDENTITY[0]).replace('secondCase', RESOURCE_UI_IDENTITY[1])
        output = io.StringIO()
        with redirect_stdout(output):
            parse_run(START + PASS + pending + 'INSTRUMENTATION_STATUS: stack=java.lang.AssertionError: private\n' + marker + '\n' + failure + END)
        self.assertNotIn('Resource UI checkpoint:', output.getvalue())

    def test_home_disclosure_waits_for_both_receipts_and_reveals_without_scrolling_to_the_heading(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'app/src/androidTest/kotlin/io/syn443/android/PrototypeTest.kt').read_text(encoding='utf-8')
        home = source.split('@Test fun homeShowsVpnBeforeAccountAndKeepsToolsCollapsed() {', 1)[1].split('    @Test', 1)[0]
        before, opened, closed = home.split('onNodeWithTag("vpn-details").performScrollTo().performClick()')
        self.assertIn('awaitHomeContents()', before.split('val action', 1)[0])
        self.assertIn('top < account', before)
        self.assertIn('StateDescription, "Раскрыто"', opened)
        self.assertIn('compose.waitUntil(8_000) { heading.isDisplayed() }', opened)
        self.assertIn('heading.assertIsDisplayed()', opened)
        self.assertNotIn('performScrollTo', opened)
        self.assertNotIn('performSemanticsAction', home)
        self.assertNotIn('Thread.sleep', home)
        first, second = closed.split('compose.activityRule.scenario.recreate()')
        self.assertIn('heading.assertDoesNotExist()', first)
        self.assertIn('awaitHomeContents()', second.split('heading.assertDoesNotExist()', 1)[0])
        self.assertEqual(1, second.count('heading.assertDoesNotExist()'))

    def test_exit_history_waits_for_reveal_and_profile_before_one_physical_request(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'app/src/androidTest/kotlin/io/syn443/android/ResourceDiagnosticsTest.kt').read_text(encoding='utf-8')
        opening = source.split('private fun openDiagnostics() {', 1)[1].split('    @Test', 1)[0]
        before, opened = opening.split('toggle.performScrollTo().assertIsDisplayed().performClick()')
        for marker in ('home.hasWindowFocus()', 'hasTestTag("auth-setup")', 'hasTestTag("vpn-intent")',
                       'StateDescription, "Свёрнуто"'):
            self.assertIn(marker, before)
        for marker in ('StateDescription, "Раскрыто"', 'heading.isDisplayed()', 'heading.assertIsDisplayed()',
                       'onAllNodesWithTag("local-routes-receive")', 'onAllNodesWithTag("policy-status")'):
            self.assertIn(marker, opened)
        self.assertNotIn('performScrollTo', opened)
        body = source.split('fun engineExitHistoryHasVisibleOnDemandControls() {', 1)[1].split('    @Test', 1)[0]
        start, result = body.split('refresh.performScrollTo().performClick()')
        self.assertIn('openDiagnostics()', start)
        self.assertIn('onNodeWithTag("exit-status").assertDoesNotExist()', start)
        self.assertIn('assertIsDisplayed().assertIsEnabled().assertHasClickAction()', start)
        self.assertIn('compose.waitUntil(10_000) { compose.onAllNodesWithTag("exit-status")', result)
        self.assertIn('Эта версия Android не предоставляет историю завершений', result)
        self.assertEqual(1, body.count('performClick()'))
        for bypass in ('performSemanticsAction', 'Thread.sleep', 'contentResolver', 'repeat('):
            self.assertNotIn(bypass, opening + body)

    def test_resource_fixture_keeps_one_request_and_ten_second_assertion_before_failure_only_observation(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'app/src/androidTest/kotlin/io/syn443/android/PrototypeTest.kt').read_text(encoding='utf-8')
        body = source.split('    @Test fun resourceSnapshotIsExplicitAndVisible() {', 1)[1].split('    private fun resourceTimeoutCheckpoint()', 1)[0]
        # First expand, collapse, reopen. Only one measurement is requested.
        toggle = 'onNodeWithTag("vpn-details").performScrollTo().performClick()'
        self.assertEqual(3, body.count(toggle))
        self.assertIn('awaitHomeContents()', body.split(toggle)[0])
        stable = source.split('private fun awaitHomeContents() {', 1)[1].split('    @Test', 1)[0]
        for marker in ('home.hasWindowFocus()', 'hasTestTag("vpn-intent")', 'hasTestTag("auth-setup")',
                       'hasTestTag("auth-start")', 'hasTestTag("auth-title")', 'StateDescription, "Свёрнуто"'):
            self.assertIn(marker, stable)
        for forbidden in ('performClick', 'performSemanticsAction', 'Thread.sleep', 'contentResolver'):
            self.assertNotIn(forbidden, stable)
        opened = body.split(toggle)[1]
        trigger = 'onNodeWithTag("resource-refresh").performScrollTo().performClick()'
        self.assertIn(trigger, opened)
        before_click = opened.split(trigger, 1)[0]
        self.assertIn('val heading = compose.onNodeWithTag("routes-title")', before_click)
        self.assertIn('compose.waitUntil(8_000) { heading.isDisplayed() }', before_click)
        self.assertIn('heading.assertIsDisplayed()', before_click)
        self.assertIn('StateDescription, "Раскрыто"', before_click)
        self.assertIn('onAllNodesWithTag("local-routes-receive").fetchSemanticsNodes().size == 1', before_click)
        self.assertIn('onNodeWithTag("resource-refresh").performScrollTo().assertIsDisplayed()', before_click)
        self.assertIn('onNodeWithTag("resource-refresh").assertIsEnabled().assertHasClickAction()', before_click)
        self.assertIn('onNodeWithTag("resource-status").assertDoesNotExist()', body.split(toggle)[2])
        self.assertEqual(1, body.count('onNodeWithTag("resource-refresh").performScrollTo().performClick()'))
        original = 'compose.waitUntil(10_000) { compose.onAllNodesWithTag("resource-status").fetchSemanticsNodes().isNotEmpty() }'
        self.assertEqual(1, body.count(original))
        self.assertIn('catch (failure: ComposeTimeoutException)', body)
        self.assertEqual(1, body.count('failure.addSuppressed(AssertionError(resourceTimeoutCheckpoint()))'))
        self.assertIn('throw failure', body)
        self.assertIn('assertTextContains("без фонового сбора", substring = true)', body)
        helper = source.split('    private fun resourceTimeoutCheckpoint()', 1)[1].split('    @Test', 1)[0]
        for forbidden in ('contentResolver', 'performClick', 'waitUntil', 'waitForIdle', 'IdlingPolicies',
                          'Thread.sleep', 'printToString', 'toString()', 'compose.activity.lifecycle'):
            self.assertNotIn(forbidden, helper)
        for bound in ('roots.size in 1..8', 'depth <= 32', 'visited.size < 512', 'pending.size <= 512'):
            self.assertIn(bound, helper)
        self.assertEqual(1, helper.count('fetchSemanticsNodes('))
        self.assertIn('compose.activityRule.scenario.state.name', helper)
        runner = (root / 'tools/run_packaged_instrumentation.py').read_text(encoding='utf-8')
        self.assertIn("choices=(1200, 1500), default=1200", runner)
        self.assertIn('collect_instrumentation(command, timeout=seconds, timing=timing)', runner)
        self.assertIn('args.timeout_seconds, ordinary)', runner)
        self.assertIn('STATE_UI_SECONDS, state_ui)', runner)
        self.assertIn('INVITATION_SECONDS, invitation)', runner)
        self.assertIn('LOCAL_ROUTE_SECONDS, local_routes)', runner)
        self.assertIn('EDITOR_UI_SECONDS, editor_ui)', runner)
        self.assertIn('ADMIN_LOGIN_SECONDS, admin_login)', runner)
        self.assertIn('TRIAL_HOST_SECONDS, trial_host)', runner)
        self.assertIn('LIFECYCLE_SECONDS, lifecycle)', runner)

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

    def test_owner_stage_requires_a_single_verified_matching_failed_case_with_fixed_labels(self):
        account = ('io.syn443.android.AccountLifecycleTest', 'recreatedAccountIgnoresLatePortalGrantUntilANewGrantArrives')
        picker = ('io.syn443.android.LocalRouteReceiverTest', 'pickerCancellationPreservesRecipientAndRetiredResultsStayWithTheirOwner')
        tag = 'INSTRUMENTATION_STATUS: stack=java.lang.AssertionError: SYN443_OWNER_STAGE '
        paging = ('io.syn443.android.NetBirdPagingUiTest', 'peerAndDiagnosticPagingControlsRespectBoundsAndOutstandingRequests')
        held = 'HELD_READ assertion app'
        cancelled = 'CURRENT_PICK compose_timeout semantics'
        for identity, caption, status, inventory, accepted in (
            (account, held, -2, True, True), (picker, cancelled, -2, True, True),
            (paging, 'CANCEL_QUEUE assertion app', -2, True, True),
            (paging, 'PEERS_ACK compose_timeout semantics', -2, True, True),
            (paging, 'CANCEL_QUEUE assertion app', 0, True, False),
            (paging, held, -2, True, False), (picker, 'PEERS_ACK state slots', -2, True, False),
            (paging, 'PAGES_OPEN layout_thread app', -2, True, False),
            (account, 'RECREATE layout_thread app', -2, True, True),
            (account, 'RECREATE layout_thread app', 0, True, False),
            (account, 'RECREATE layout_thread private', -2, True, False),
            (account, 'FIRST_GRANT layout_thread app', -2, True, False),
            (picker, 'DISPOSE index slots', -2, True, True),
            (picker, held, -2, True, False), (account, cancelled, -2, True, False),
            (('io.syn443.android.ExampleTest', picker[1]), cancelled, -2, True, False),
            ((picker[0], 'anotherCase'), cancelled, -2, True, False),
            (account, held, -2, False, False), (account, held, 0, True, False),
            (account, held, -1, True, False), (account, held, -3, True, False),
            (account, 'HELD_READ private app', -2, True, False),
            (account, 'HELD_READ assertion private', -2, True, False),
            (account, held + ' private', -2, True, False),
            (account, held + '\n' + tag + held, -2, True, False),
            (account, held + '\nINSTRUMENTATION_STATUS: stack=private', -2, True, False),
            (account, 'Q' * 180 + ' assertion other', -2, True, False),
        ):
            with self.subTest(identity=identity, caption=caption, status=status), redirect_stdout(io.StringIO()) as log:
                stack = tag + caption + '\nCaused by: private failure details\n'
                row = SECOND + stack + event('secondCase', 2, status)
                row = row.replace('io.syn443.android.ExampleTest', identity[0]).replace('secondCase', identity[1])
                expected = {('io.syn443.android.ExampleTest', 'firstCase'), identity} if inventory else None
                result = parse_run(START + PASS + row + END, expected=expected)
                labels = [line for line in log.getvalue().splitlines() if line.startswith('UI owner evidence:')]
                self.assertEqual(labels, ['UI owner evidence: ' + caption] if accepted else [])
                self.assertNotIn('private', log.getvalue())
                if status:
                    self.assertEqual(result[1][0].get('message'), 'AndroidJUnitRunner status ' + str(status))

    def test_completed_phase_pairs_compose_frames_only_with_the_verified_failed_case(self):
        stack = ('INSTRUMENTATION_STATUS: stack=java.lang.ArrayIndexOutOfBoundsException: hidden\n'
                 '\tat androidx.compose.runtime.SlotWriter.removeGroup(Private.kt:71)\n'
                 '\tat custom.package.Main.untrusted(Private.kt:87)\n'
                 '\tat androidx.compose.runtime.CompositionImpl.applyChanges(Private.kt:90)\n')
        rows = START + stack + event('firstCase', 1, -2) + SECOND + event('secondCase', 2, -2) + END
        for expected in (None, {('io.syn443.android.ExampleTest', name) for name in ('firstCase', 'secondCase')}):
            with self.subTest(known=bool(expected)), redirect_stdout(io.StringIO()) as log:
                result = parse_run(rows, expected=expected)
                lines = ['failure: io.syn443.android.ExampleTest.firstCase']
                if expected:
                    lines.append('Compose failure: slot_table; frames=remove_group,apply_changes')
                self.assertEqual(log.getvalue().splitlines(), lines + ['failure: io.syn443.android.ExampleTest.secondCase'])
                for case in result:
                    self.assertEqual(case[0].get('message'), 'AndroidJUnitRunner status -2')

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

    def test_vpn_deadline_distinguishes_stop_and_start_with_no_process_identifier(self):
        identity = VPN_LIFECYCLE_CLASS, 'closingActivityDoesNotStopVpn'
        for stage, phase, reason, flags in (
            ('setup_stop', 'Off', 'user_stop', 'false true false false false false'),
            ('connect', 'Recovering', 'awaiting_identity_release', 'true false unknown true false false'),
            ('scenario', 'Recovering', 'native_binding_timeout', 'true unknown unknown unknown unknown false'),
            ('teardown_stop', 'Off', 'native_disconnected', 'false false unknown true false true'),
            ('wifi', 'NoNetwork', 'network_unavailable', 'true true false false false true'),
        ):
            with self.subTest(stage=stage):
                fields = ['desiredOn', 'engineStateKnown', 'engineActive', 'processPresent', 'resetReady', 'tunnelSeen']
                tail = f'stage={stage}, ' + ', '.join(f'{k}={v}' for k, v in zip(fields, flags.split(), strict=True))
                header = f'phase={phase}, reason={reason}, wifi=unknown'
                marker = ', fixtureWifi=unavailable_after_enable' if stage == 'wifi' else ''
                stack = f'java.lang.AssertionError: VPN lifecycle deadline exceeded: {header}, {tail}{marker}'
                for code in (-1, -2):
                    lines = self._ac21_report(stack + '\nCaused by: private-identifier', identity, code)
                    self.assertIn('VPN lifecycle snapshot: ' + header, lines)
                    self.assertIn('VPN lifecycle deadline: ' + tail, lines)
                    self.assertEqual(stage == 'wifi', 'VPN fixture Wi-Fi: unavailable_after_enable' in lines)
                    self.assertNotIn('private-', str(lines))
        legacy = ('java.lang.AssertionError: VPN lifecycle deadline exceeded: phase=Off, reason=user_stop, '
                  'wifi=true, desiredOn=false, native=459123, tunnels=0')
        self.assertNotIn('459123', str(self._ac21_report(legacy, identity)))

    def test_vpn_deadline_rejects_ambiguous_malformed_and_unowned_state(self):
        identity = VPN_LIFECYCLE_CLASS, 'closingActivityDoesNotStopVpn'
        head = ('java.lang.AssertionError: VPN lifecycle deadline exceeded: phase=Recovering, reason=native_died, '
                'wifi=true, stage=connect, desiredOn=true, engineStateKnown=false, engineActive=unknown, '
                'processPresent=true, resetReady=false, tunnelSeen=false')
        for bad in (head + ', private-marker', head + ', fixtureWifi=private-marker',
                    head.replace('stage=connect', 'stage=private-marker'), head.replace('processPresent=true', 'processPresent=459123'),
                    head.replace('resetReady=false', 'resetReady=private-marker'), head.replace('engineActive=unknown', 'engineActive=1'),
                    head.replace('engineStateKnown=false, ', ''), head[:-1], head + '\n'):
            self.assertIsNone(vpn_lifecycle_snapshot(bad))
        for first, second in ((head, head), (head, 'private-marker'), ('private-marker', head)):
            lines = self._ac21_report(first + '\nINSTRUMENTATION_STATUS: stack=' + second, identity)
            self.assertFalse(any(line.startswith('VPN ') for line in lines))
        for other, code in ((identity, 0), (identity, -3), (identity, -4), (('io.syn443.android.ExampleTest', 'secondCase'), -2)):
            self.assertFalse(any(line.startswith('VPN ') for line in self._ac21_report(head, other, code)))
        lines = self._ac21_report(head.replace('native_died', 'private-marker'), identity)
        self.assertIn('VPN lifecycle snapshot: phase=Recovering, reason=other, wifi=true', lines)
        self.assertNotIn('private-', str(lines))

    def test_lifecycle_deadline_vocabulary_and_cleanup_barrier_match_instrumentation(self):
        path = Path(__file__).resolve().parents[1] / 'app/src/androidTest/kotlin/io/syn443/android/VpnLifecycleTest.kt'
        source = path.read_text(encoding='utf-8')
        deadline = source.split('private fun failDeadline(', 1)[1].split('@Before fun setup()', 1)[0]
        for name, allowed in (('phase', VPN_PHASES), ('reason', VPN_REASONS)):
            fields = deadline.split(f'val {name} = ', 1)[1].split('setOf(', 1)[1].split(')', 1)[0]
            self.assertEqual(allowed, set(re.findall(r'"([a-zA-Z_]+)"', fields)))
        self.assertNotIn('pid()', deadline)
        self.assertIn('await(stage = "setup_stop") { stoppedForFixture() }', source)
        self.assertIn('await(stage = "connect")', source)
        cleanup = source.split('@After fun cleanup()', 1)[1].split('@Test fun ', 1)[0]
        order = [cleanup.index(token) for token in ('if (fixtureReady)', 'call("disconnect")',
                 'await(stage = "teardown_stop") { stoppedForFixture() }', 'serving = false',
                 'server.close()', 'workers.shutdownNow()', 'call("test-health", "production-https")', 'scenario.close()')]
        self.assertEqual(sorted(order), order)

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
                        mock.patch('run_packaged_instrumentation.collect_instrumentation',
                                   side_effect=RuntimeError('synthetic dispatch captured')) as dispatch:
                    with self.assertRaises(RuntimeError if admitted else ValueError):
                        main()
                    if admitted:
                        command = dispatch.call_args.args[0]
                        self.assertNotIn('syn443CiTrialHost', command)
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

    def test_phase_timeout_keeps_only_finished_sanitized_vpn_faults_from_the_expected_phase(self):
        names = ('realTunTrafficAndExplicitStop', 'closingActivityDoesNotStopVpn')
        expected = {(VPN_LIFECYCLE_CLASS, name) for name in names}

        def status(i, code):
            return event(names[i], i + 1, code).replace('io.syn443.android.ExampleTest', VPN_LIFECYCLE_CLASS)

        header = ('INSTRUMENTATION_STATUS: stack=java.lang.AssertionError: VPN lifecycle deadline exceeded: '
                  'phase=Off, reason=user_stop, wifi=true, stage=setup_stop, desiredOn=false, '
                  'engineStateKnown=true, engineActive=false, processPresent=true, resetReady=false, '
                  'tunnelSeen=false\nCaused by: private-marker\n')
        start = status(0, 1) + header
        complete = start + status(0, -2)
        for raw, inventory, visible in (
                (complete + status(1, 1) + header, expected, True),
                (complete + status(1, 1) + header + status(1, -2), expected, True),
                (start, expected, False), (complete, None, False),
                (start + status(0, 0), expected, False),
                (start + header + status(0, -2), expected, False),
                (complete, {(VPN_LIFECYCLE_CLASS, 'other')}, False)):
            with self.subTest(visible=visible), redirect_stdout(io.StringIO()) as log:
                err = deadline_failure(raw.encode(), expected=inventory)
                self.assertIsInstance(err, InstrumentationInterrupted)
                self.assertNotIn('private-marker', log.getvalue() + str(err))
                self.assertEqual(int(visible), log.getvalue().count('VPN lifecycle deadline: stage=setup_stop'))
                self.assertEqual(int(visible), log.getvalue().count('phase timeout: case=1'))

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
            manifest = fixture_manifest(root)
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
