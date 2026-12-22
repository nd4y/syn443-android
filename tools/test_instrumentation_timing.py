from contextlib import contextmanager, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from instrumentation_timing import HostReceiptTiming, LIFECYCLE_CLASS, MAX_OUTPUT, collect_instrumentation
from run_packaged_instrumentation import ADMIN_LOGIN_CLASSES, InstrumentationInterrupted, deadline_failure, main, parse_run


METHOD = 'staleSelectedUnderlayWaitsForNetworkObservationBeforeAndAfterBind'


def event(code, *, method=METHOD, classname=LIFECYCLE_CLASS, current=1, total=1):
    fields = {'class': classname, 'test': method, 'current': current, 'numtests': total, 'id': 'AndroidJUnitRunner'}
    return ''.join(f'INSTRUMENTATION_STATUS: {key}={value}\n' for key, value in fields.items()) + f'INSTRUMENTATION_STATUS_CODE: {code}\n'


@contextmanager
def owned_children():
    original = subprocess.Popen
    children = []
    def launch(*args, **kwargs):
        child = original(*args, **kwargs)
        children.append(child)
        return child
    with mock.patch('instrumentation_timing.subprocess.Popen', side_effect=launch):
        try:
            yield children
        finally:
            # A broken helper must not leave a synthetic sleeping child behind.
            for child in children:
                if child.poll() is None:
                    child.kill()
                    child.wait()


class InstrumentationTimingTest(unittest.TestCase):
    def test_source_allowlist_and_validated_offsets_are_closed_and_fully_normalized(self):
        root = Path(__file__).resolve().parents[1]
        timing = HostReceiptTiming.from_source(root, 1200)
        self.assertIn(METHOD, timing.methods)
        timing.begin(100000000)
        timing.feed(event(1).encode(), 109000000)
        timing.feed(event(0).encode() + b'INSTRUMENTATION_CODE: -1\n', 117000000)
        timing.stopped(120000000)
        parse_run(event(1) + event(0) + 'INSTRUMENTATION_CODE: -1\n', timing=timing)
        expected = {'schemaVersion': 1, 'clock': 'host_monotonic_receipt', 'reason': 'case_failure',
                    'budgetMs': 1200000, 'state': 'available', 'observedElapsedMs': 20,
                    'class': LIFECYCLE_CLASS, 'cases': [{'method': METHOD, 'startedAtMs': 9,
                    'state': 'finished', 'finishedAtMs': 17, 'observedDurationMs': 8}]}
        self.assertEqual(expected, timing.document('case_failure'))
        with tempfile.TemporaryDirectory() as temp, redirect_stdout(io.StringIO()) as output:
            timing.write_failure(Path(temp), 'case_failure')
            self.assertEqual(expected, json.loads((Path(temp) / 'public-evidence/emulator/instrumentation-timing.json').read_text()))
            self.assertNotIn('INSTRUMENTATION_STATUS', output.getvalue())

    def test_foreign_or_unknown_status_fields_never_become_public_timing_or_private_text(self):
        for classname, method in [('io.syn443.android.ExampleTest', 'private_synthetic_method'),
                                  (LIFECYCLE_CLASS, 'private_synthetic_method')]:
            timing = HostReceiptTiming({METHOD}, 1200)
            timing.begin(0)
            raw = event(1, method=method, classname=classname) + 'private synthetic payload\n' + event(0, method=method, classname=classname) + 'INSTRUMENTATION_CODE: -1\n'
            timing.feed(raw.encode(), 1000000)
            parse_run(raw, timing=timing)
            doc = timing.document('invalid_stream')
            self.assertEqual('unavailable', doc['state'])
            self.assertEqual([], doc['cases'])
            self.assertNotIn('private', json.dumps(doc))
        with self.assertRaises(ValueError):
            timing.document('private synthetic reason')

    def test_missing_mismatched_or_backwards_receipts_never_fabricate_time_or_reject_valid_outcomes(self):
        raw = event(1) + event(0) + 'INSTRUMENTATION_CODE: -1\n'
        for mode in ('missing', 'mismatched', 'backwards'):
            timing = HostReceiptTiming({METHOD}, 1200)
            timing.begin(100000000)
            if mode == 'mismatched':
                timing.feed(event(0).encode(), 101000000)
            elif mode == 'backwards':
                timing.feed(raw.encode(), 99000000)
            self.assertEqual(1, len(parse_run(raw, timing=timing)))
            self.assertEqual('unavailable', timing.document('invalid_stream')['state'])
            self.assertEqual([], timing.document('invalid_stream')['cases'])

    def test_actual_pipe_eof_accepts_long_valid_stream_and_retains_only_validated_host_offsets(self):
        start, finish = event(1), event(0) + 'INSTRUMENTATION_CODE: -1\n'
        script = f'import sys;sys.stdout.buffer.write({start.encode()!r}+b"x"*70000+b"\\n"+{finish.encode()!r});sys.stdout.buffer.flush()'
        timing = HostReceiptTiming({METHOD}, 5)
        with owned_children() as children:
            result = collect_instrumentation([sys.executable, '-u', '-c', script], timeout=5, timing=timing)
            self.assertEqual(1, len(parse_run(result.stdout.decode(), timing=timing)))
            row, = timing.document('case_failure')['cases']
            self.assertEqual('finished', row['state'])
            self.assertLessEqual(0, row['startedAtMs'])
            self.assertLessEqual(row['startedAtMs'], row['finishedAtMs'])
            self.assertEqual(row['finishedAtMs'] - row['startedAtMs'], row['observedDurationMs'])
            self.assertIsNotNone(children[0].returncode)
            self.assertTrue(children[0].stdout.closed)

    def test_chunked_utf8_and_all_existing_splitline_forms_preserve_valid_stream_without_private_text(self):
        raw = (event(1).replace('\n', '\r\n') + 'private synthetic \u2028 text\n' + event(0) + 'INSTRUMENTATION_CODE: -1\n').encode()
        timing = HostReceiptTiming({METHOD}, 1200)
        timing.begin(0)
        for offset, value in enumerate(raw):
            timing.feed(bytes([value]), offset * 1000000)
        timing.stopped(len(raw) * 1000000)
        self.assertEqual(1, len(parse_run(raw.decode(), timing=timing)))
        self.assertEqual('available', timing.document('case_failure')['state'])
        self.assertNotIn('private', json.dumps(timing.document('case_failure')))

    def test_actual_pipe_late_wakeup_cannot_admit_bytes_after_original_deadline(self):
        clock = [0, 0, 2000000000, 2000000000]
        with owned_children() as children, mock.patch('instrumentation_timing.time.monotonic_ns', side_effect=clock):
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                collect_instrumentation([sys.executable, '-u', '-c', 'import time;print("ready",flush=True);time.sleep(60)'],
                                        timeout=1, timing=HostReceiptTiming({METHOD}, 1))
            self.assertEqual(b'', caught.exception.stdout)
            self.assertIsNotNone(children[0].returncode)
            self.assertTrue(children[0].stdout.closed)

    def test_actual_pipe_timeout_drops_partial_final_event_preserves_deadline_and_reaps_child(self):
        partial = event(1) + event(0).rstrip('\n')
        script = f'import sys,time;sys.stdout.buffer.write({partial.encode()!r});sys.stdout.buffer.flush();time.sleep(60)'
        timing = HostReceiptTiming({METHOD}, 3)
        with owned_children() as children:
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                collect_instrumentation([sys.executable, '-u', '-c', script], timeout=3, timing=timing)
            error = deadline_failure(caught.exception.stdout, timing=timing)
            self.assertIsInstance(error, InstrumentationInterrupted)
            self.assertIn('completed=0/1', str(error))
            row, = timing.document('deadline')['cases']
            self.assertEqual('active', row['state'])
            self.assertNotIn('finishedAtMs', row)
            self.assertGreater(row['observedDurationMs'], 0)
            self.assertIsNotNone(children[0].returncode)
            self.assertTrue(children[0].stdout.closed)

    def test_actual_pipe_eof_before_process_exit_still_obeys_total_timeout_and_reaps(self):
        timing = HostReceiptTiming({METHOD}, 0.5)
        with owned_children() as children:
            with self.assertRaises(subprocess.TimeoutExpired):
                collect_instrumentation([sys.executable, '-u', '-c', 'import os,time;os.close(1);time.sleep(60)'], timeout=0.5, timing=timing)
            self.assertIsNotNone(children[0].returncode)
            self.assertTrue(children[0].stdout.closed)

    def test_actual_pipe_preserves_exact_eight_mib_bound_and_kills_only_its_over_limit_child(self):
        for count in (MAX_OUTPUT, MAX_OUTPUT + 1):
            timing = HostReceiptTiming({METHOD}, 10)
            command = [sys.executable, '-u', '-c', f'import sys;sys.stdout.buffer.write(b"x"*{count});sys.stdout.buffer.flush()']
            with owned_children() as children:
                if count == MAX_OUTPUT:
                    self.assertEqual(count, len(collect_instrumentation(command, timeout=10, timing=timing).stdout))
                else:
                    with self.assertRaisesRegex(ValueError, 'output limit'):
                        collect_instrumentation(command, timeout=10, timing=timing)
                self.assertIsNotNone(children[0].returncode)
                self.assertTrue(children[0].stdout.closed)

    def test_actual_pipe_cancellation_and_nonzero_exit_never_leave_child_or_reader_behind(self):
        with owned_children() as children, mock.patch('instrumentation_timing._read_pipe', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                collect_instrumentation([sys.executable, '-u', '-c', 'import sys,time;print("ready",flush=True);time.sleep(60)'],
                                        timeout=5, timing=HostReceiptTiming({METHOD}, 5))
            self.assertIsNotNone(children[0].returncode)
            self.assertTrue(children[0].stdout.closed)
        with owned_children() as children:
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                collect_instrumentation([sys.executable, '-u', '-c', 'raise SystemExit(7)'], timeout=5,
                                        timing=HostReceiptTiming({METHOD}, 5))
            self.assertEqual(7, caught.exception.returncode)
            self.assertIsNotNone(children[0].returncode)
            self.assertTrue(children[0].stdout.closed)

    def test_closed_log_fallback_survives_unavailable_artifact_storage_without_echoing_error(self):
        timing = HostReceiptTiming({METHOD}, 1200)
        timing.begin(0)
        timing.feed(event(1).encode(), 1000000)
        timing.stopped(5000000)
        deadline_failure(event(1).encode(), timing=timing)
        with tempfile.TemporaryDirectory() as temp, mock.patch('pathlib.Path.write_text', side_effect=OSError('private synthetic storage')), redirect_stdout(io.StringIO()) as output:
            timing.write_failure(Path(temp), 'deadline')
        self.assertEqual([
            'Instrumentation host receipt timing: state=available; lifecycle_cases=1; active_observed_ms=4',
            'Instrumentation host receipt artifact: unavailable',
        ], output.getvalue().splitlines())
        self.assertNotIn('private', output.getvalue())

    def test_existing_main_guards_publish_only_failure_timings_and_never_turn_partial_status_into_outcome(self):
        for fails in (False, True):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = root / 'app/src/androidTest/kotlin/io/syn443/android/VpnLifecycleTest.kt'
                source.parent.mkdir(parents=True)
                source.write_text('@Test fun ' + METHOD + '() {}')
                (root / 'build-manifest.json').write_text('{}')
                raw = (event(1) + ('' if fails else event(0) + 'INSTRUMENTATION_CODE: -1\n')).encode()
                isolated = ''.join(event(code, method='adminCase', classname=owner, current=position,
                                         total=len(ADMIN_LOGIN_CLASSES))
                                   for position, owner in enumerate(ADMIN_LOGIN_CLASSES, 1) for code in (1, 0))
                def collect(command, *, timeout, timing):
                    lifecycle = command[-2] == LIFECYCLE_CLASS
                    self.assertEqual(600 if 'class' in command else 1200, timeout)
                    self.assertIn('api29-open', command)
                    if lifecycle:
                        observed = raw
                    elif 'class' in command:
                        observed = (isolated + 'INSTRUMENTATION_CODE: -1\n').encode()
                    else:
                        observed = (event(1) + event(0) + 'INSTRUMENTATION_CODE: -1\n').replace(
                            LIFECYCLE_CLASS, 'io.syn443.android.ExampleTest').replace(METHOD, 'firstCase').encode()
                    timing.begin(0)
                    timing.feed(observed, 1000000)
                    timing.stopped(5000000)
                    if fails and lifecycle:
                        raise subprocess.TimeoutExpired(command, timeout, output=observed)
                    return subprocess.CompletedProcess(command, 0, stdout=observed)
                with mock.patch.dict('os.environ', {'GITHUB_ACTIONS': 'true', 'SYN443_CI_AVD': 'syn443-ci',
                         'GITHUB_RUN_ID': '12', 'GITHUB_RUN_ATTEMPT': '1', 'RUNNER_TEMP': temp}, clear=True), \
                        mock.patch('sys.argv', ['run_packaged_instrumentation.py', 'run']), \
                        mock.patch('run_packaged_instrumentation.__file__', str(root / 'tools/run_packaged_instrumentation.py')), \
                        mock.patch('run_packaged_instrumentation.verify_apks'), \
                        mock.patch('run_packaged_instrumentation.source_inventory', return_value=frozenset({
                            (LIFECYCLE_CLASS, METHOD), ('io.syn443.android.ExampleTest', 'firstCase'),
                            *((owner, 'adminCase') for owner in ADMIN_LOGIN_CLASSES)})), \
                        mock.patch('run_packaged_instrumentation.subprocess.check_output', side_effect=['a' * 40, b'emulator-5554\n', b'syn443-ci\nOK\n']), \
                        mock.patch('run_packaged_instrumentation.collect_instrumentation', side_effect=collect), \
                        redirect_stdout(io.StringIO()) as output:
                    if fails:
                        with self.assertRaises(InstrumentationInterrupted):
                            main()
                    else:
                        main()
                diagnostic = root / 'public-evidence/emulator/instrumentation-timing.json'
                junit = root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml'
                self.assertEqual(fails, diagnostic.exists())
                self.assertEqual(not fails, junit.exists())
                if fails:
                    self.assertEqual('active', json.loads(diagnostic.read_text())['cases'][0]['state'])
                else:
                    self.assertEqual('', output.getvalue())
if __name__ == '__main__':
    unittest.main()
