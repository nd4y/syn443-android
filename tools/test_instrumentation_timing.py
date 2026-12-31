from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
import base64
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

from local_route_fixture import example, instrumentation_arguments
from prepare_local_routes import prepare
from instrumentation_timing import HostReceiptTiming, LIFECYCLE_CLASS, MAX_OUTPUT, MAX_RECEIPT_MS, collect_instrumentation
from run_packaged_instrumentation import (
    AC21_IDENTITY, ADMIN_LOGIN_CLASSES, ADMIN_UI_CLASSES, ADMIN_UI_COUNT, ADMIN_UI_SECONDS,
    CHAT_STORAGE_CLASS, CHAT_STORAGE_SECONDS, INVITATION_CLASSES, INVITATION_COUNT, INVITATION_SECONDS,
    EDITOR_UI_CLASSES, EDITOR_UI_COUNTS, EDITOR_UI_SECONDS,
    LOCAL_ROUTE_CLASSES, LOCAL_ROUTE_SECONDS, STATE_UI_CLASSES, STATE_UI_SECONDS, InstrumentationInterrupted,
    TRIAL_HOST_CLASS, TRIAL_HOST_SECONDS,
    deadline_failure, main, parse_run, phase_inventory, run_phase, source_inventory,
)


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

    def test_external_lockdown_receipt_is_not_a_packaged_phase(self):
        owner, method = AC21_IDENTITY
        raw = (event(1, classname=owner, method=method) + event(0, classname=owner, method=method)
               + 'INSTRUMENTATION_CODE: -1\n').encode()
        timing = HostReceiptTiming({method}, 180)
        timing.begin(0)
        timing.feed(raw, 1000000)
        timing.stopped(5000000)
        with tempfile.TemporaryDirectory() as temp, \
                mock.patch('run_packaged_instrumentation.HostReceiptTiming.from_source', return_value=timing), \
                mock.patch('run_packaged_instrumentation.collect_instrumentation',
                           return_value=subprocess.CompletedProcess([], 0, stdout=raw)), \
                redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as progress:
            suite = run_phase(Path(temp), [], 180, {AC21_IDENTITY})
            self.assertEqual(1, len(suite))
            self.assertEqual('', output.getvalue())
            self.assertEqual('', progress.getvalue())
            self.assertFalse((Path(temp) / 'public-evidence').exists())

    def test_local_route_transport_is_bounded_and_never_appears_in_runner_failures(self):
        args = instrumentation_arguments()
        self.assertEqual(args, instrumentation_arguments())
        for size in (0, 8193):
            with mock.patch('local_route_fixture.prepare', return_value=(bytes(size), {})):
                with self.assertRaisesRegex(ValueError, 'synthetic route size'):
                    instrumentation_arguments()
        with tempfile.TemporaryDirectory() as temp, \
                mock.patch('run_packaged_instrumentation.HostReceiptTiming.from_source') as timing, \
                mock.patch('run_packaged_instrumentation.collect_instrumentation',
                           side_effect=subprocess.CalledProcessError(1, args)):
            with self.assertRaisesRegex(ValueError, '^Local route instrumentation did not complete$') as stopped:
                run_phase(Path(temp), args, 360, frozenset())
            self.assertTrue(stopped.exception.__suppress_context__)
            timing.return_value.write_failure.assert_called_once_with(Path(temp), 'runner_stopped')

    def test_existing_main_guards_publish_only_failure_timings_and_never_turn_partial_status_into_outcome(self):
        self.assertEqual(18, len(set(LOCAL_ROUTE_CLASSES)))
        self.assertIn('io.syn443.android.LocalMeshAttemptTest', LOCAL_ROUTE_CLASSES)
        self.assertIn('io.syn443.android.LocalRouteActivityTest', LOCAL_ROUTE_CLASSES)
        self.assertEqual(360, LOCAL_ROUTE_SECONDS)
        self.assertEqual('io.syn443.android.ChatStorageTest', CHAT_STORAGE_CLASS)
        self.assertEqual(240, CHAT_STORAGE_SECONDS)
        self.assertEqual(10, len(set(ADMIN_UI_CLASSES)))
        self.assertEqual(51, ADMIN_UI_COUNT)
        self.assertEqual(360, ADMIN_UI_SECONDS)
        editor_classes = tuple('io.syn443.android.' + name for name in (
            'AdminEditorUiTest', 'AdminTrialUiTest', 'AdminTrialRouteTest', 'AdminTrialConsentTest',
        ))
        self.assertEqual(editor_classes, EDITOR_UI_CLASSES)
        self.assertEqual(dict(zip(editor_classes, (18, 3, 16, 4), strict=True)), EDITOR_UI_COUNTS)
        self.assertEqual(300, EDITOR_UI_SECONDS)
        state_classes = tuple('io.syn443.android.' + name for name in (
            'AccountNavigationTest', 'NetBirdProfileStateTest', 'PackagedSharedIngressTest', 'AdminEditorRouteTest',
        ))
        self.assertEqual(state_classes, STATE_UI_CLASSES)
        self.assertEqual(300, STATE_UI_SECONDS)
        invitation_classes = tuple('io.syn443.android.' + name for name in (
            'AdminInvitationIpcTest', 'AdminInvitationLinkTest', 'AdminInvitationReturnTest', 'AdminInvitationUiTest',
        ))
        self.assertEqual(invitation_classes, INVITATION_CLASSES)
        self.assertEqual(24, INVITATION_COUNT)
        self.assertEqual(420, INVITATION_SECONDS)
        observed = source_inventory(Path(__file__).resolve().parents[1])
        state_ui = {identity for identity in observed if identity[0] in state_classes}
        self.assertEqual(33, len(state_ui))
        self.assertEqual(state_ui, phase_inventory(observed)[1])
        invitation = {identity for identity in observed if identity[0] in invitation_classes}
        self.assertEqual(INVITATION_COUNT, len(invitation))
        self.assertEqual(set(invitation_classes), {owner for owner, _ in invitation})
        self.assertEqual(invitation, phase_inventory(observed)[3])
        editor_ui = {identity for identity in observed if identity[0] in editor_classes}
        self.assertEqual(sum(EDITOR_UI_COUNTS.values()), len(editor_ui))
        self.assertEqual(editor_ui, phase_inventory(observed)[6])
        self.assertEqual('io.syn443.android.TrialEngineHostTest', TRIAL_HOST_CLASS)
        self.assertEqual(90, TRIAL_HOST_SECONDS)
        trial_host = {identity for identity in observed if identity[0] == TRIAL_HOST_CLASS}
        self.assertEqual(3, len(trial_host))
        self.assertEqual(trial_host, phase_inventory(observed)[-2])
        excluded = (LIFECYCLE_CLASS, *ADMIN_LOGIN_CLASSES, *LOCAL_ROUTE_CLASSES, CHAT_STORAGE_CLASS,
                    *ADMIN_UI_CLASSES, *invitation_classes, *state_classes, *editor_classes, TRIAL_HOST_CLASS)
        # Report in reverse filter order. Neither receipts nor XML depend on set iteration.
        phases = (
            ('ordinary', 'notClass', ','.join(excluded), (('io.syn443.android.ExampleTest', 'firstCase'),)),
            ('state_ui', 'class', ','.join(state_classes), tuple(sorted(state_ui, reverse=True))),
            ('admin_ui', 'class', ','.join(ADMIN_UI_CLASSES),
             tuple((ADMIN_UI_CLASSES[i % len(ADMIN_UI_CLASSES)], f'adminUiCase{i}') for i in reversed(range(ADMIN_UI_COUNT)))),
            ('invitation', 'class', ','.join(invitation_classes), tuple(sorted(invitation, reverse=True))),
            ('chat_storage', 'class', CHAT_STORAGE_CLASS,
             tuple((CHAT_STORAGE_CLASS, f'chatCase{i}') for i in reversed(range(24)))),
            ('local_routes', 'class', ','.join(LOCAL_ROUTE_CLASSES),
             tuple((owner, 'localCase') for owner in reversed(LOCAL_ROUTE_CLASSES))),
            ('editor_ui', 'class', ','.join(editor_classes), tuple(sorted(editor_ui, reverse=True))),
            ('admin_login', 'class', ','.join(ADMIN_LOGIN_CLASSES),
             tuple((owner, 'adminCase') for owner in reversed(ADMIN_LOGIN_CLASSES))),
            ('trial_host', 'class', TRIAL_HOST_CLASS, tuple(sorted(trial_host, reverse=True))),
            ('lifecycle', 'class', LIFECYCLE_CLASS, ((LIFECYCLE_CLASS, METHOD),)),
        )
        inventory = frozenset(identity for _, _, _, cases in phases for identity in cases)
        self.assertEqual(sum(len(cases) for _, _, _, cases in phases), len(inventory))
        self.assertEqual(tuple(set(cases) for _, _, _, cases in phases), phase_inventory(inventory))
        scenarios = [(1200, None, False), (1500, None, False), (1200, None, True)]
        scenarios.extend((1500, index, False) for index in range(len(phases)))
        for seconds, stop, invalid in scenarios:
            with self.subTest(seconds=seconds, stop=stop, invalid=invalid), tempfile.TemporaryDirectory() as temp:
                budgets = (seconds, 300, 360, 420, 240, 360, 300, 600, 90, 600)
                argv = ['run_packaged_instrumentation.py', 'run']
                if seconds != 1200:
                    argv.extend(['--timeout-seconds', str(seconds)])
                root = Path(temp)
                source = root / 'app/src/androidTest/kotlin/io/syn443/android/VpnLifecycleTest.kt'
                source.parent.mkdir(parents=True)
                source.write_text('@Test fun ' + METHOD + '() {}')
                (root / 'build-manifest.json').write_text('{}')
                calls = []
                synthetic_ssh = ['-e', 'tunSshPort', '12345', '-e', 'tunSshHost', 'host', '-e', 'tunSshOther', 'other']

                def collect(command, *, timeout, timing):
                    index = len(calls)
                    name, flag, selection, cases = phases[index]
                    calls.append(name)
                    self.assertEqual(['-e', flag, selection], command[-4:-1])
                    self.assertEqual(1, command.count('class') + command.count('notClass'))
                    self.assertEqual(budgets[index], timeout)
                    self.assertEqual(timeout * 1000, timing.budget_ms)
                    self.assertEqual(1, command.count('syn443CiFixtureWifi'))
                    wifi = command.index('syn443CiFixtureWifi')
                    self.assertEqual(['-e', 'syn443CiFixtureWifi', 'api29-open'], command[wifi - 1:wifi + 2])
                    if name == 'editor_ui':
                        self.assertEqual(['-e', 'class', selection, 'io.syn443.android.test/io.syn443.android.EnrollmentDriver'],
                                         command[wifi + 2:])
                    self.assertEqual(int(name == 'trial_host'), command.count('syn443CiTrialHost'))
                    if name == 'trial_host':
                        self.assertEqual(['-e', 'syn443CiFixtureWifi', 'api29-open',
                                          '-e', 'syn443CiTrialHost', 'disposable'], command[-10:-4])
                    for key in ('tunSshPort', 'tunSshHost', 'tunSshOther'):
                        self.assertEqual(int(name == 'lifecycle'), command.count(key))
                    if name == 'lifecycle':
                        self.assertEqual(synthetic_ssh, command[-13:-4])
                    names = ('syn443PreparedRoute', 'syn443PreparedRouteDigest')
                    for key in names:
                        self.assertEqual(command.count(key), int(name == 'local_routes'))
                    if name == 'local_routes':
                        start = command.index(names[0]) - 1
                        args = command[start:start + 6]
                        self.assertEqual(['-e', names[0], '-e', names[1]], args[:2] + args[3:5])
                        self.assertRegex(args[2], r'^[A-Za-z0-9_-]+$')
                        raw, _ = prepare(**example())
                        self.assertTrue(raw == base64.urlsafe_b64decode(args[2] + '=' * (-len(args[2]) % 4)))
                        self.assertTrue(hashlib.sha256(raw).hexdigest() == args[5])
                    raw = 'private synthetic payload\n'
                    for position, (owner, method) in enumerate(cases, 1):
                        raw += event(1, method=method, classname=owner, current=position, total=len(cases))
                        if index == stop:
                            break
                        raw += event(0, method=method, classname=owner, current=position, total=len(cases))
                    else:
                        raw += 'INSTRUMENTATION_CODE: -1\n'
                    observed = raw.encode()
                    timing.begin(0)
                    timing.feed(observed, 1000000)
                    timing.stopped(5000000)
                    if invalid:
                        # A valid suite can outlive an unusable diagnostic clock.
                        timing.valid = index != 0
                        timing.elapsed_ms = (5, 5.0, '5', None, True, False, -1, -0.5,
                                             MAX_RECEIPT_MS + 1, 2 ** 63)[index]
                    if index == stop:
                        raise subprocess.TimeoutExpired(command, timeout, output=observed)
                    return subprocess.CompletedProcess(command, 0, stdout=observed)

                with mock.patch.dict('os.environ', {'GITHUB_ACTIONS': 'true', 'SYN443_CI_AVD': 'syn443-ci',
                         'GITHUB_RUN_ID': '12', 'GITHUB_RUN_ATTEMPT': '1', 'RUNNER_TEMP': temp}, clear=True), \
                        mock.patch('sys.argv', argv), \
                        mock.patch('run_packaged_instrumentation.__file__', str(root / 'tools/run_packaged_instrumentation.py')), \
                        mock.patch('run_packaged_instrumentation.verify_apks'), \
                        mock.patch('run_packaged_instrumentation.source_inventory', return_value=inventory), \
                        mock.patch('run_packaged_instrumentation.tun_peer', return_value=nullcontext(synthetic_ssh)), \
                        mock.patch('run_packaged_instrumentation.subprocess.check_output', side_effect=['a' * 40, b'emulator-5554\n', b'syn443-ci\nOK\n']), \
                        mock.patch('run_packaged_instrumentation.collect_instrumentation', side_effect=collect), \
                        redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as progress:
                    if stop is not None:
                        with self.assertRaises(InstrumentationInterrupted) as interrupted:
                            main()
                    else:
                        main()
                completed = len(phases) if stop is None else stop
                self.assertEqual([phase[0] for phase in phases[:completed + int(stop is not None)]], calls)
                self.assertEqual([] if invalid else [
                    f'SYN443 phase={name} completed={len(cases)} elapsed_ms=5 budget_s={budgets[index]}'
                    for index, (name, _, _, cases) in enumerate(phases[:completed])
                ], progress.getvalue().splitlines())
                diagnostic = root / 'public-evidence/emulator/instrumentation-timing.json'
                junit = root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml'
                self.assertCountEqual([] if stop is None else [diagnostic],
                                      [path for path in (root / 'public-evidence').rglob('*') if path.is_file()])
                self.assertEqual(stop is None, junit.exists())
                if stop is None:
                    self.assertEqual('', output.getvalue())
                    self.assertNotIn('private', junit.read_text(encoding='utf-8'))
                    outcomes = [(case.get('classname'), case.get('name')) for case in ET.parse(junit).getroot()]
                    self.assertCountEqual(inventory, outcomes)
                    self.assertEqual([case for _, _, _, cases in phases for case in cases], outcomes)
                    continue
                name, _, _, cases = phases[stop]
                active = '.'.join(cases[0])
                self.assertEqual(f'Android instrumentation deadline; completed=0/{len(cases)}; active={active}',
                                 str(interrupted.exception))
                lifecycle = name == 'lifecycle'
                rows = [{'method': METHOD, 'startedAtMs': 1, 'state': 'active', 'observedDurationMs': 4}] if lifecycle else []
                state = 'available' if lifecycle else 'unavailable'
                self.assertEqual({
                    'schemaVersion': 1, 'clock': 'host_monotonic_receipt', 'reason': 'deadline',
                    'budgetMs': budgets[stop] * 1000, 'state': state, 'observedElapsedMs': 5,
                    'class': LIFECYCLE_CLASS, 'cases': rows,
                }, json.loads(diagnostic.read_text()))
                lines = [] if lifecycle else [
                    f'Non-lifecycle host receipts completed=0/{len(cases)} elapsed_ms=5 '
                    f'active={active} active_observed_ms=4 slowest_completed_ms=none'
                ]
                duration = '4' if lifecycle else 'unavailable'
                lines.append(f'Instrumentation host receipt timing: state={state}; lifecycle_cases={len(rows)}; '
                             f'active_observed_ms={duration}')
                self.assertEqual(lines, output.getvalue().splitlines())


if __name__ == '__main__':
    unittest.main()
