import contextlib
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from native_start_diagnostics import MAX_BYTES, MAX_LINES, classify, collect, main, report

NOW = 1_800_000_000_000


def line(at, pid, priority, tag, message):
    # Android formats the epoch seconds as a right-aligned 19-column field.
    return f'{at // 1000:19d}.{at % 1000:03d} {pid:5d} {77:5d} {priority} {tag:8s}: {message}\n'.encode()


def crash(owner=42, at=NOW - 1000, package='io.syn443.android:engine', thread='native-engine', parent=True):
    return b''.join((
        line(at, owner, 'F', 'libc', f'Fatal signal 6 (SIGABRT), code -6 (SI_TKILL) in tid 77 ({thread}), pid {owner} (.android:engine)'),
        line(at + 100, 900, 'F', 'DEBUG', '*** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***'),
        line(at + 100, 900, 'F', 'DEBUG', 'Cmdline: ' + package),
        line(at + 100, 900, 'F', 'DEBUG', f'pid: {owner}, ' + ('ppid: 1, ' if parent else '') + f'tid: 77, name: {thread}  >>> {package} <<<'),
        line(at + 100, 900, 'F', 'DEBUG', 'signal 6 (SIGABRT), code -6 (SI_TKILL), fault addr --------'),
    ))


class NativeStartDiagnosticsTest(unittest.TestCase):
    def test_exact_engine_abort_correlates_both_android_owner_formats(self):
        for parent in (True, False):
            result = classify(crash(parent=parent), line(NOW - 1001, 42, 'E', 'Go', 'fatal error: newosproc'), NOW)
            self.assertEqual(report('correlated', 'runtime_fatal', 'threads', thread='native_engine'), result)

    def test_known_go_families_and_cgo_use_only_fixed_categories(self):
        cases = [('panic: private-synthetic-value', 'panic', 'panic'),
                 ('fatal error: out of memory', 'runtime_fatal', 'memory'),
                 ('fatal error: found bad pointer in Go heap', 'runtime_fatal', 'gc'),
                 ('fatal error: stack overflow', 'runtime_fatal', 'stack'),
                 ('fatal error: unexpected signal during runtime execution', 'runtime_fatal', 'signal'),
                 ('fatal error: concurrent map writes', 'runtime_fatal', 'concurrency'),
                 ('fatal error: synthetic unknown reason', 'runtime_fatal', 'other')]
        for message, kind, cause in cases:
            self.assertEqual(report('correlated', kind, cause, thread='native_engine'),
                             classify(crash(), line(NOW - 1001, 42, 'E', 'Go', message), NOW))
        self.assertEqual(report('correlated', 'cgo_fatal', 'cgo', thread='native_engine'),
                         classify(crash(), line(NOW - 1001, 42, 'F', 'runtime/cgo', 'private-synthetic-value'), NOW))

    def test_prior_foreign_future_and_unmatched_abort_records_are_not_current(self):
        for raw in (crash(at=NOW - 121_000), crash(at=NOW + 1000), crash(package='another.application:engine'),
                    crash().replace(b'signal 6 (SIGABRT), code', b'signal 11 (SIGSEGV), code'), b''):
            self.assertEqual(report('none'), classify(raw, b'', NOW))

    def test_precursor_requires_exact_owner_tag_priority_and_prior_time(self):
        for raw in (line(NOW - 1001, 420, 'E', 'Go', 'fatal error: newosproc'),
                    line(NOW - 7000, 42, 'E', 'Go', 'fatal error: newosproc'),
                    line(NOW - 900, 42, 'E', 'Go', 'fatal error: newosproc'),
                    line(NOW - 1001, 42, 'I', 'Go', 'fatal error: newosproc'),
                    line(NOW - 1001, 42, 'E', 'GoLog', 'fatal error: newosproc'),
                    line(NOW - 1001, 42, 'E', 'Go', 'arbitrary text mentions fatal error: newosproc')):
            self.assertEqual(report('correlated', thread='native_engine'), classify(crash(), raw, NOW))

    def test_intentional_synthetic_abort_is_distinct_from_the_later_startup_abort(self):
        synthetic = line(NOW - 2001, 7, 'E', 'Go', 'panic: SYN443 synthetic native failure')
        prior = crash(owner=7, at=NOW - 2000, thread='Thread-3')
        self.assertEqual(report('correlated', 'panic', 'panic', 'synthetic', 'other'), classify(prior, synthetic, NOW))
        current = line(NOW - 1001, 42, 'E', 'Go', 'fatal error: found pointer to free object')
        self.assertEqual(report('correlated', 'runtime_fatal', 'gc', thread='native_engine'),
                         classify(prior + crash(), synthetic + current, NOW))

    def test_multiple_unclassified_owners_or_conflicting_headers_remain_ambiguous(self):
        self.assertEqual(report('ambiguous'), classify(crash(7, NOW - 2000) + crash(), b'', NOW))
        main = line(NOW - 1001, 42, 'E', 'Go', 'panic: synthetic-private') + \
            line(NOW - 1001, 42, 'E', 'Go', 'fatal error: newosproc')
        self.assertEqual(report('correlated', 'ambiguous', thread='native_engine'), classify(crash(), main, NOW))

    def test_partial_or_interleaved_tombstones_cannot_borrow_a_foreign_signal(self):
        partial = b'\n'.join(row for row in crash().splitlines() if b'*** ***' not in row) + b'\n'
        self.assertEqual(report('none'), classify(partial, b'', NOW))
        signal = 'signal 6 (SIGABRT), code -6 (SI_TKILL), fault addr --------'
        exact = crash()
        foreign_reporter = exact.replace(line(NOW - 900, 900, 'F', 'DEBUG', signal),
                                         line(NOW - 900, 901, 'F', 'DEBUG', signal))
        self.assertNotEqual(exact, foreign_reporter)
        self.assertEqual(report('none'), classify(foreign_reporter, b'', NOW))

    def test_malformed_or_truncated_buffers_never_fabricate_an_observation(self):
        for raw in (b'<xml/>', b'\xff', None, line(NOW, 0, 'F', 'DEBUG', 'invalid owner')):
            self.assertEqual('invalid', classify(raw, b'', NOW)['status'])
        for raw in (b'x' * (MAX_BYTES + 1), b'\n' * (MAX_LINES + 1), b'x' * 8193):
            self.assertEqual('truncated', classify(raw, b'', NOW)['status'])
        for now in (None, True, 0, -1, 10 ** 20):
            self.assertEqual(report('invalid'), classify(b'', b'', now))

    def test_output_never_contains_private_payloads_owner_times_or_raw_frame_data(self):
        secret = 'synthetic-credential https://private.example.invalid/path'
        raw = line(NOW - 1001, 42, 'E', 'Go', 'panic: ' + secret)
        result = classify(crash(), raw, NOW)
        encoded = json.dumps(result)
        self.assertEqual({'schemaVersion', 'status', 'precursor', 'cause', 'intent', 'thread'}, set(result))
        for forbidden in (secret, 'credential', 'https', 'example', str(NOW), 'pid', '42', 'io.syn443', 'SIGABRT'):
            self.assertNotIn(forbidden, encoded)
        with self.assertRaises(AssertionError):
            report('private-synthetic')

    def test_collection_is_blocked_outside_actions_and_on_a_physical_phone(self):
        run = Mock()
        self.assertEqual(report('unsupported'), collect({}, run))
        run.assert_not_called()
        run.side_effect = [SimpleNamespace(returncode=0, stdout=b'physical\n'), SimpleNamespace(returncode=0, stdout=b'0\n')]
        self.assertEqual(report('unsupported'), collect({'GITHUB_ACTIONS': 'true'}, run))
        self.assertEqual(2, run.call_count)

    def test_collection_reads_only_the_emulator_and_allowlisted_main_tags(self):
        values = [b'ranchu\n', b'1\n', crash(), line(NOW - 1001, 42, 'E', 'Go', 'panic: synthetic-private'), str(NOW // 1000).encode()]
        run = Mock(side_effect=lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=values.pop(0)))
        self.assertEqual(report('correlated', 'panic', 'panic', thread='native_engine'), collect({'GITHUB_ACTIONS': 'true'}, run))
        self.assertEqual(5, run.call_count)
        for call in run.call_args_list:
            self.assertEqual(['adb', '-e'], call.args[0][:2])
            self.assertEqual(5, call.kwargs['timeout'])
            self.assertFalse(call.kwargs['check'])
        main_args = run.call_args_list[3].args[0]
        self.assertEqual(['Go:E', 'runtime/cgo:F', '*:S'], main_args[-3:])
        self.assertIn('1000', main_args)

    def test_collection_errors_are_closed_and_do_not_print_exception_or_adb_output(self):
        for value in (SimpleNamespace(returncode=1, stdout=b'synthetic-private'),
                      SimpleNamespace(returncode=0, stdout=b'x' * (MAX_BYTES + 1))):
            run = Mock(return_value=value)
            self.assertEqual(report('unavailable'), collect({'GITHUB_ACTIONS': 'true'}, run))
        run = Mock(side_effect=OSError('synthetic-private'))
        self.assertEqual(report('unavailable'), collect({'GITHUB_ACTIONS': 'true'}, run))
        with patch('native_start_diagnostics.collect', return_value=report('unavailable')):
            stream = io.StringIO()
            with contextlib.redirect_stdout(stream):
                main()
            self.assertEqual('Native startup diagnosis: ' + json.dumps(report('unavailable'), sort_keys=True, separators=(',', ':')) + '\n', stream.getvalue())

    def test_failure_hook_retains_exit_status_and_never_dumps_raw_crash_logs(self):
        source = (Path(__file__).resolve().parent / 'run_emulator_tests.sh').read_text()
        self.assertIn('if [ "$result" -ne 0 ]; then\n    timeout 30s python3 tools/native_start_diagnostics.py || true\n  fi', source)
        self.assertNotIn('adb -e logcat -b crash -d', source)
        self.assertIn('exit "$result"', source)
