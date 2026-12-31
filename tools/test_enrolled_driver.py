import base64
import copy
import hashlib
import io
import json
import os
import subprocess
import xml.etree.ElementTree as ET
from contextlib import ExitStack, nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import run_enrolled_vpn as driver
from run_enrolled_vpn import stopped_rollback_recovered, failure_summary, logout, committed_online, enrolled_management_outage, prepare_emulator_wifi, operator_mode_candidates
from run_vpn_process_faults import ControlUnavailable
from run_enrolled_vpn import PACKAGE, tap_connect_once, tap_diagnostics_once, verify_outage_queue


class ManagedWriteLockTest(unittest.TestCase):
    def setUp(self):
        self.config = {'outbounds': [{'type': 'direct', 'tag': 'original'}], 'route': {'final': 'original'}}
        self.base = hashlib.sha256(json.dumps(self.config, separators=(',', ':')).encode()).hexdigest()
        self.state = dict(phase='Off', generation=5, desiredOn=False, engineActive=False,
                          engineStateKnown=True, configRevision=self.base,
                          policy=dict(source='account', managed=True, phase='committed',
                                      activeRevision=1, activationGeneration=4))
        self.fingerprint = b'c' * 64
        self.writes = []
        self.staged = {}
        self.removed = []
        self.keep_file = False
        self.keep_legacy = False
        self.last_reply = b'Result: Bundle[{error=managed_policy_locked, ok=false}]\n'
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(driver, 'call', return_value=self.state))
        stack.enter_context(patch.object(driver, 'adb', side_effect=self.adb))
        stack.enter_context(patch.object(driver.subprocess, 'run', side_effect=self.stage))

    def stage(self, command, *, input, capture_output, check, timeout):
        self.assertEqual(['adb', '-e', 'shell', '-T', 'run-as', PACKAGE, 'dd'], command[:-1])
        self.assertRegex(command[-1], r'^of=no_backup/operator-(?:local-config-[0-9a-f]{32}|import)\.json$')
        self.assertTrue(capture_output and check and timeout > 0)
        self.staged[command[-1][3:]] = input

    def adb(self, *args):
        if args[:3] == ('shell', 'run-as', PACKAGE):
            if args[3:] == ('sha256sum', 'no_backup/vpn-config.enc'):
                return self.fingerprint + b'  no_backup/vpn-config.enc\n'
            if args[3:] == ('sha256sum', 'no_backup/operator-import.json'):
                return hashlib.sha256(self.staged[args[4]]).hexdigest().encode() + b'  ' + args[4].encode() + b'\n'
            if args[3:] == ('ls', '-1', 'no_backup'):
                return b'vpn-config.enc\n' + b''.join(k.split('/')[1].encode() + b'\n' for k in self.staged)
            self.assertEqual(('rm', '-f'), args[3:5])
            self.removed.append(args[5])
            self.staged.pop(args[5], None)
            return b''
        self.assertEqual(('shell', 'content', 'call', '--uri', driver.URI, '--method'), args[:6])
        method = args[6]
        self.writes.append(method)
        if method == 'import-file':
            self.assertEqual(7, len(args))
            path = 'no_backup/operator-import.json'
            self.assertEqual('local-only', json.loads(self.staged[path])['route']['final'])
            if not self.keep_legacy:
                del self.staged[path]
            return b'Result: Bundle[{ok=false, error=command_rejected}]\n'
        self.assertEqual('--arg', args[7])
        arg = args[8]
        if method == 'import':
            self.raw = base64.b64decode(arg, validate=True)
            if self.raw == b'{}':
                return b'Result: Bundle[{error=command_rejected, ok=false}]\n'
            self.assertEqual('local-only', json.loads(self.raw)['route']['final'])
            return b'Result: Bundle[{ok=false, error=managed_policy_locked}]\n'
        self.assertEqual('config-apply-file', method)
        base, digest, nonce = arg.split(':')
        self.assertEqual(self.base, base)
        path = 'no_backup/operator-local-config-' + nonce + '.json'
        self.assertEqual(self.raw, self.staged[path])
        if not self.keep_file:
            del self.staged[path]
        if digest == base:
            return b'Result: Bundle[{ok=false, error=command_rejected}]\n'
        self.assertEqual(hashlib.sha256(self.raw).hexdigest(), digest)
        return self.last_reply

    def test_confirms_distinct_valid_candidate_and_rejects_invalid_input_separately(self):
        driver.verify_enrolled_write_lock(self.config)
        self.assertEqual(['import-file', 'import', 'import', 'config-apply-file', 'config-apply-file'], self.writes)
        self.assertEqual(3, len(set(self.removed)))
        self.assertEqual('original', self.config['route']['final'])

    def test_active_vpn_requires_a_real_engine_and_calls_only_legacy_import(self):
        self.state.update(desiredOn=True, phase='Online')
        with self.assertRaisesRegex(AssertionError, 'Active signed assignment'):
            driver.verify_enrolled_write_lock(self.config, active=True)
        self.assertFalse(self.writes)
        self.state.update(engineActive=True)
        driver.verify_enrolled_write_lock(self.config, active=True)
        self.assertEqual(['import-file'], self.writes)
        self.assertEqual(['no_backup/operator-import.json'], self.removed)

    def test_legacy_import_cleanup_is_required_online_and_off_before_driver_cleanup(self):
        self.keep_legacy = True
        for active in (True, False):
            self.state.update(desiredOn=active, engineActive=active, phase='Online' if active else 'Off')
            with self.subTest(active=active), self.assertRaisesRegex(AssertionError, 'staging cleanup'):
                driver.verify_enrolled_write_lock(self.config, active=active)
            self.assertFalse(self.staged)
        self.assertEqual(['import-file', 'import-file'], self.writes)

    def test_claimed_legacy_file_blocks_staging_without_touching_the_existing_file(self):
        path = 'no_backup/operator-import-existing.json'
        self.staged[path] = b'fixture'
        with self.assertRaisesRegex(AssertionError, 'staging cleanup'):
            driver.verify_enrolled_write_lock(self.config)
        self.assertEqual({path: b'fixture'}, self.staged)
        self.assertFalse(self.writes or self.removed)

    def test_never_confuses_generic_errors_mixed_replies_or_success_with_a_lock(self):
        for raw in (b'', b'PRIVATE', b'Result: Bundle[{ok=false, error=command_rejected}]',
                    b'Result: Bundle[{ok=true, error=managed_policy_locked}]',
                    b'Result: Bundle[{ok=false, error=managed_policy_locked, json=PRIVATE}]',
                    self.last_reply * 2, self.last_reply + b'PRIVATE'):
            with self.subTest(), patch.object(driver, 'adb', return_value=raw):
                with self.assertRaisesRegex(AssertionError, '^Unexpected managed write receipt for import$'):
                    driver._expect_write_refusal('import', 'PRIVATE', b'managed_policy_locked')
        with patch.object(driver, 'adb', side_effect=subprocess.TimeoutExpired('PRIVATE', 1)):
            with self.assertRaisesRegex(AssertionError, '^Managed write transport failed$'):
                driver._expect_write_refusal('import', 'PRIVATE', b'managed_policy_locked')

    def test_file_rejection_requires_exact_code_and_no_retry(self):
        self.last_reply = b'Result: Bundle[{ok=false, error=command_rejected}]'
        with self.assertRaisesRegex(AssertionError, 'Unexpected managed write receipt for config-apply-file'):
            driver.verify_enrolled_write_lock(self.config)
        self.assertEqual(2, self.writes.count('config-apply-file'))
        self.assertEqual(3, len(self.removed))

    def test_driver_cleanup_cannot_mask_a_provider_leak(self):
        self.keep_file = True
        with self.assertRaisesRegex(AssertionError, 'staging cleanup'):
            driver.verify_enrolled_write_lock(self.config)
        self.assertFalse(self.staged)
        self.assertEqual(2, len(self.removed))

    def test_stamp_rejects_wrong_assignment_or_fallback_changed_behind_managed_status(self):
        for change in (dict(activeRevision=True), dict(activeRevision=2), dict(phase='prepared'),
                       dict(managed=False), dict(source='legacy')):
            with self.subTest(change=change), patch.dict(self.state['policy'], change):
                with self.assertRaisesRegex(AssertionError, 'Stopped signed assignment'):
                    driver.verify_enrolled_write_lock(self.config)
        with patch.dict(self.state, configRevision='d' * 64):
            with self.assertRaisesRegex(AssertionError, 'Stopped signed assignment'):
                driver.verify_enrolled_write_lock(self.config)
        self.assertFalse(self.writes)
        original = self.adb
        def changed(*args):
            if 'config-apply-file' in args:
                self.fingerprint = b'd' * 64
            return original(*args)
        with patch.object(driver, 'adb', side_effect=changed):
            with self.assertRaisesRegex(AssertionError, 'Managed refusal changed'):
                driver.verify_enrolled_write_lock(self.config)


class LegacyImportTest(unittest.TestCase):
    def exercise(self, fault=None):
        config = {'outbounds': [{'type': 'direct', 'tag': 'original'}]}
        base = json.dumps(config, separators=(',', ':')).encode()
        state = dict(phase='Off', generation=5, desiredOn=False, engineActive=False,
                     engineStateKnown=True, policy={'managed': False})
        path = 'no_backup/operator-import.json'
        staged, actions = {}, []
        fingerprint = b'c' * 64

        def stage(command, *, input, **kw):
            self.assertEqual('of=' + path, command[-1])
            self.assertNotIn(path, staged)
            staged[path] = input

        def call(method, arg=None):
            if method == 'status':
                return state.copy()
            actions.append(method)
            if method == 'import-file':
                raw = staged.pop(path)
                self.assertIn('\ufffd', json.loads(raw)['outbounds'][0]['tag'])
            else:
                self.assertEqual('import', method)
                raw = base64.b64decode(arg, validate=True)
                self.assertEqual(base, raw)
            state['configRevision'] = hashlib.sha256(raw).hexdigest()
            return {'configRevision': '0' * 64} if fault == 'receipt' else state.copy()

        def adb(*args):
            nonlocal fingerprint
            if args[:3] == ('shell', 'run-as', PACKAGE):
                if args[3:] == ('ls', '-1', 'no_backup'):
                    return b'vpn-config.enc\n' + (b'operator-import.json\n' if staged else b'')
                if args[3:] == ('rm', '-f', path):
                    staged.clear()
                    return b''
                self.assertEqual('sha256sum', args[3])
                digest = hashlib.sha256(staged[path]).hexdigest().encode() if args[4] == path else fingerprint
                return digest + b'  ' + args[4].encode() + b'\n'
            method = args[6]
            actions.append(method)
            raw = staged[path] if method == 'import-file' else base64.b64decode(args[8], validate=True)
            with self.assertRaises(UnicodeDecodeError):
                raw.decode()
            self.assertIn('\ufffd', json.loads(raw.decode(errors='replace'))['outbounds'][0]['tag'])
            if fault != 'leak':
                staged.clear()
            if fault == 'accepted':
                return b'Result: Bundle[{ok=true}]\n'
            if fault == method:
                fingerprint = b'd' * 64
            if fault == 'generation':
                state['generation'] += 1
            return b'Result: Bundle[{ok=false, error=command_rejected}]\n'

        with patch.object(driver, 'call', side_effect=call), patch.object(driver, 'adb', side_effect=adb), \
                patch.object(driver.subprocess, 'run', side_effect=stage):
            try:
                driver.verify_unmanaged_imports(config)
            finally:
                self.assertFalse(staged)
        self.assertEqual(['import-file', 'import'] * 2, actions)

    def test_valid_replacement_and_malformed_input_take_distinct_paths(self):
        self.exercise()

    def test_false_success_or_hidden_writes_fail_the_driver(self):
        for fault, message in [('leak', 'staging cleanup'), ('accepted', 'receipt'),
                               ('receipt', 'revision'), ('generation', 'generation'),
                               ('import', 'encrypted'), ('import-file', 'encrypted')]:
            with self.subTest(fault=fault), self.assertRaisesRegex(AssertionError, message):
                self.exercise(fault)


class SignedProbeTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict(os.environ, {'GITHUB_ACTIONS': 'true', 'SYN443_CI_AVD': 'syn443-ci'}))
        self.proxy = SimpleNamespace(health_ok=True, progress=0)
        self.peer = PACKAGE + '.test'
        self.token = 'ab' * 16
        self.raw = self.token.encode('ascii')
        self.ok = b'Result: Bundle[{result=' + self.raw + b'_ok}]\n'
        self.expected = b'HTTP/1.1 204 No Content\r\nX-Syn443-Start: ' + self.raw + b'\r\nConnection: close\r\n\r\n'
        stack.enter_context(patch.object(driver.secrets, 'token_hex', return_value=self.token))
        self.call = stack.enter_context(patch.object(driver, 'adb'))

    def trial(self, reply, *, send='exact', handler=driver.EnrolledRouteProxy, stage='signature'):
        def provider(*args, **kwargs):
            self.assertEqual(self.raw, self.proxy.start_challenge)
            witness = self.proxy.start_witness
            self.assertEqual(self.expected, witness.expected)
            self.assertEqual('unseen', witness.snapshot())
            request = b'GET /syn443-start/' + self.raw + b' HTTP/1.1\r\n'
            if send == 'health':
                request = b'GET /generate_204 HTTP/1.1\r\n'
            elif send == 'foreign':
                request = request.replace(self.raw, b'cd' * 16)
            elif send == 'stale_handler':
                # The connection was accepted before the next trial was armed.
                self.proxy.start_witness = driver._StartReply(self.expected.replace(self.raw, b'cd' * 16))
            source = io.BytesIO(b'CONNECT 203.0.113.10:80 HTTP/1.1\r\n\r\n' + request + b'\r\n')

            def read(limit):
                if send == 'stale_handler':
                    self.proxy.start_witness = witness
                if send == 'headers_timeout' and witness.requested.is_set():
                    raise TimeoutError(self.token)
                return source.readline(limit)

            def write(data):
                if data == self.expected and send != 'stale_handler':
                    self.assertEqual('writing', witness.snapshot())
                    if send == 'broken':
                        raise OSError(self.token)
            socket = SimpleNamespace(settimeout=lambda _: None, makefile=lambda _: SimpleNamespace(readline=read),
                                     sendall=write)
            try:
                handler(socket, None, self.proxy)
            except OSError:
                self.assertIn(send, ('broken', 'headers_timeout'))
            if isinstance(reply, Exception):
                raise reply
            return reply

        self.call.reset_mock()
        self.call.side_effect = provider
        try:
            driver.signed_probe_response(self.proxy, package=self.peer, stage=stage)
        finally:
            self.call.assert_called_once_with('shell', 'content', 'call', '--uri', 'content://' + self.peer + '.traffic',
                                              '--method', 'signed-probe', '--arg', self.token, timeout=15)
            self.assertIsNone(self.proxy.start_challenge)
            self.assertIsNone(self.proxy.start_witness)

    def test_only_the_exact_peer_receipt_plus_matching_proxy_send_is_accepted(self):
        self.trial(self.ok)
        self.trial(self.ok.replace(b'\n', b'\r\n'))
        for send in ('health', 'foreign', 'stale_handler', 'broken', 'headers_timeout'):
            with self.subTest(send=send), patch.object(driver.threading.Event, 'wait', return_value=False) as wait, \
                    self.assertRaisesRegex(AssertionError, 'reason=missing_proxy_send'):
                try:
                    self.trial(self.ok, send=send)
                finally:
                    wait.assert_called_once_with(1)
        for raw in (None, self.ok.decode(), b'', self.ok.replace(self.raw, b'cd' * 16), self.ok + self.ok, b' ' + self.ok, self.ok + b'\n',
                    self.ok.replace(b'_ok', b'_ready'), self.ok + b'private data'):
            with self.assertRaisesRegex(AssertionError, 'reason=invalid_receipt'):
                self.trial(raw)

    def test_signed_reserve_requires_matching_ipv6_transport_peer_and_single_send(self):
        self.proxy.progress_lock = driver.threading.Lock()
        answer = self.ok.replace(b'_ok', b'_v6_ok')
        for fault in ('valid', 'wrong_family', 'wrong_port', 'stale', 'inactive', 'foreign', 'old_path',
                      'old_receipt', 'broken', 'duplicate', 'primary'):
            with self.subTest(fault=fault):
                self.proxy.reserve_replies = None if fault == 'inactive' else 4
                writes = []
                def provider(*args, **kwargs):
                    self.assertIsNone(self.proxy.start_challenge)
                    witness = self.proxy.start_witness
                    self.assertIsInstance(witness, driver._ReserveIPv6Reply)
                    response = self.expected.replace(b'X-Syn443-Start:', b'X-Syn443-Start-V6:')
                    self.assertEqual(response, witness.expected)
                    authority = b'[2001:db8::443]:80'
                    if fault == 'wrong_family':
                        authority = b'203.0.113.10:80'
                    if fault == 'wrong_port':
                        authority = b'[2001:db8::443]:443'
                    request = b'GET /syn443-start-v6/' + self.raw + b' HTTP/1.1\r\n'
                    if fault == 'foreign':
                        request = request.replace(self.raw, b'cd' * 16)
                    if fault == 'old_path':
                        request = request.replace(b'start-v6', b'start')
                    if fault == 'stale':
                        self.proxy.start_witness = driver._ReserveIPv6Reply(b'cd' * 16)
                    wire = (b'CONNECT ' + authority + b' HTTP/1.1\r\n\r\n' + request +
                            b'Host: fixture.invalid\r\nConnection: close\r\n\r\n')
                    def send(data):
                        if data == response:
                            if fault == 'broken':
                                raise BrokenPipeError()
                            writes.append(data)
                    handler = driver.EnrolledRouteProxy if fault == 'primary' else driver._FailoverReserveProxy
                    for _ in range(2 if fault == 'duplicate' else 1):
                        sock = SimpleNamespace(settimeout=lambda _: None, makefile=lambda _: io.BytesIO(wire), sendall=send)
                        try:
                            handler(sock, None, self.proxy)
                        except BrokenPipeError:
                            self.assertEqual('broken', fault)
                    return self.ok if fault == 'old_receipt' else answer
                self.call.reset_mock()
                self.call.side_effect = provider
                def run():
                    driver.signed_probe_response(self.proxy, package=self.peer, stage='reserve_ipv6')
                if fault == 'valid':
                    run()
                elif fault in ('old_receipt', 'duplicate'):
                    with self.assertRaisesRegex(AssertionError, 'reason=' + (
                            'invalid_receipt' if fault == 'old_receipt' else 'missing_proxy_send')):
                        run()
                else:
                    with patch.object(driver.threading.Event, 'wait', return_value=False), \
                            self.assertRaisesRegex(AssertionError, 'reason=missing_proxy_send'):
                        run()
                self.assertEqual(1 if fault in ('valid', 'old_receipt', 'duplicate') else 0, len(writes))
                self.call.assert_called_once_with('shell', 'content', 'call', '--uri',
                    'content://' + self.peer + '.traffic', '--method', 'signed-probe-v6', '--arg', self.token, timeout=15)
                self.assertIsNone(self.proxy.start_challenge)
                self.assertIsNone(self.proxy.start_witness)

    def test_reserve_requires_a_matching_send_even_with_an_existing_ssh_quorum(self):
        self.proxy.progress_lock = driver.threading.Lock()
        self.proxy.reserve_replies = 4
        for stage in driver._PROGRAM_REJECTIONS:
            self.trial(self.ok, handler=driver._FailoverReserveProxy, stage=stage)
            for send in ('foreign', 'health', 'stale_handler', 'broken'):
                with self.subTest(stage=stage, send=send), patch.object(driver.threading.Event, 'wait', return_value=False), \
                        self.assertRaisesRegex(AssertionError, f'stage={stage}, .*reason=missing_proxy_send'):
                    self.trial(self.ok, handler=driver._FailoverReserveProxy, stage=stage, send=send)
        self.assertEqual(4, self.proxy.reserve_replies)

    def test_signed_probe_timeout_stage_and_exact_get_are_independent_of_reply(self):
        for stage in ('before', 'connect', 'write', 'read', 'eof', 'after'):
            raw = f'Result: Bundle[{{result=invalid_timeout_{stage}}}]'.encode()
            for send, observed in (('foreign', 'unseen'), ('health', 'unseen'), ('headers_timeout', 'get_received'),
                                   ('broken', 'write_failed'), ('exact', 'sent')):
                with self.subTest(stage=stage, send=send), self.assertRaises(AssertionError) as failure:
                    self.trial(raw, send=send)
                self.assertEqual(f'Signed policy probe failed (stage=signature, proxy={observed}, reason=timeout_{stage})',
                                 str(failure.exception))
                self.assertIsNone(failure.exception.__context__)

    def test_unknown_signed_probe_timeout_is_redacted_and_terminal(self):
        for suffix in (b'uid', b'reply', b'', b'read_extra', b'read\nextra', self.raw, b'after}]\nother'):
            with self.assertRaises(AssertionError) as failure:
                self.trial(b'Result: Bundle[{result=invalid_timeout_' + suffix + b'}]', send='headers_timeout')
            self.assertEqual('Signed policy probe failed (stage=signature, proxy=get_received, reason=invalid_receipt)',
                             str(failure.exception))

    def test_provider_failure_and_ambiguous_delivery_do_not_replay_or_expose_payloads(self):
        for stage in ('uid', 'before', 'connect', 'write', 'read', 'reply', 'eof', 'after', 'timeout'):
            with self.assertRaisesRegex(AssertionError, f'reason={stage}\\)'):
                self.trial(f'Result: Bundle[{{result=invalid_{stage}}}]'.encode())
        for cause, reply in (('adb_timeout', subprocess.TimeoutExpired(self.token, 15)),
                             ('adb_failed', subprocess.CalledProcessError(1, self.token)),
                             ('adb_failed', OSError(self.token)),
                             ('invalid_receipt', b'Result: Bundle[{result=invalid_' + self.raw + b'}]')):
            with self.assertRaises(AssertionError) as failure:
                self.trial(reply)
            self.assertEqual(str(failure.exception), f'Signed policy probe failed (stage=signature, proxy=sent, reason={cause})')
            self.assertIsNone(failure.exception.__context__)

    def test_reject_non_fixture_uid_stage_or_environment_without_dispatch(self):
        for package, stage in ((PACKAGE, 'baseline'), (self.peer, 'signature\nextra')):
            with self.assertRaises(ValueError):
                driver.signed_probe_response(self.proxy, package=package, stage=stage)
        with patch.dict(os.environ, {'SYN443_CI_AVD': 'other'}), self.assertRaises(ValueError):
            driver.signed_probe_response(self.proxy, package=self.peer, stage='baseline')
        self.call.assert_not_called()
        self.assertEqual({'health_ok': True, 'progress': 0}, vars(self.proxy))


class DiagnosticEntryTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict(os.environ, {'GITHUB_ACTIONS': 'true', 'SYN443_CI_AVD': 'syn443-ci'}))
        self.tree = stack.enter_context(patch('run_enrolled_vpn.tree'))
        self.tap = stack.enter_context(patch('run_enrolled_vpn.tap'))
        self.adb = stack.enter_context(patch('run_enrolled_vpn.adb'))
        stack.enter_context(patch.object(driver, '_require_diagnostic_avd'))
        self.main = ('app_main', (b'abc', driver._MAIN_COMPONENT))
        self.focus = stack.enter_context(patch.object(driver, '_diagnostic_focus', return_value=self.main))

    @staticmethod
    def screen(bounds='[40,720][500,800]', *, anchor=None, package=PACKAGE, child=False):
        root = ET.Element('hierarchy')
        home = ET.SubElement(root, 'node', package=package, text='private fixture')
        if anchor is not None:
            ET.SubElement(home, 'node', package=package, text=anchor)
        else:
            button = ET.SubElement(home, 'node', package=package, bounds=bounds, enabled='true', clickable='true')
            if child:
                ET.SubElement(button, 'node', package=package, text='Диагностический архив', clickable='false')
            else:
                button.set('content-desc', 'Диагностический архив')
        return root

    def test_one_stable_clickable_parent_after_layout_shift_and_one_direction_correction(self):
        final = self.screen(child=True)
        self.tree.side_effect = [self.screen(package='other'), self.screen(anchor='VPN включён'),
                                 self.screen(anchor='Маршруты и диагностика'), self.screen('[40,650][500,730]', child=True),
                                 self.screen(child=True), final]
        tap_diagnostics_once(1080, 1920)
        self.assertEqual(6, self.tree.call_count)
        self.tap.assert_called_once_with(final[0][0])
        down, up = [item.args for item in self.adb.call_args_list]
        self.assertEqual(down[:3], ('shell', 'input', 'swipe'))
        self.assertEqual(up[:3], down[:3])
        self.assertGreater(int(down[4]), int(down[6]))
        self.assertLess(int(up[4]), int(up[6]))
        self.assertLess(int(up[6])-int(up[4]), int(down[4])-int(down[6]))

    def test_account_controls_below_archive_move_back_towards_the_header(self):
        for label in ('Вход в SYN443', 'Конфигурация VPN', 'Выйти и отвязать устройство',
                      'Привязать по приглашению или QR',
                      'Чат с администратором', 'Обновление приложения'):
            with self.subTest(label=label):
                self.adb.reset_mock()
                self.tap.reset_mock()
                final = self.screen()
                self.tree.side_effect = [self.screen(anchor=label), self.screen(), final]
                tap_diagnostics_once(1080, 1920)
                self.adb.assert_called_once()
                args = self.adb.call_args.args
                self.assertLess(int(args[4]), int(args[6]))
                self.tap.assert_called_once_with(final[0][0])

    def test_clipped_entry_is_centered_before_one_tap_and_lost_ack_is_not_replayed(self):
        final = self.screen()
        self.tree.side_effect = [self.screen('[40,1830][500,1832]'), self.screen(), final]
        self.tap.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            tap_diagnostics_once(1080, 1920)
        self.assertEqual(3, self.tree.call_count)
        self.tap.assert_called_once_with(final[0][0])
        self.adb.assert_called_once()
        self.assertGreater(int(self.adb.call_args.args[4]), int(self.adb.call_args.args[6]))

    def test_navigation_is_bounded_and_never_taps_a_moving_button(self):
        self.tree.side_effect = [self.screen('[40,65][500,70]'), self.screen(anchor='VPN выключен'),
                                 self.screen(anchor='Маршруты и диагностика')]
        with self.assertRaisesRegex(AssertionError, 'clipped_top,before_entry,past_entry'):
            tap_diagnostics_once(1080, 1920)
        self.assertEqual(self.adb.call_count, 2)
        self.tap.assert_not_called()
        self.tree.side_effect = [self.screen(f'[40,{700+n}][500,{780+n}]') for n in range(6)]
        with self.assertRaisesRegex(AssertionError, 'not stable'):
            tap_diagnostics_once(1080, 1920)
        self.tap.assert_not_called()

    def test_foreign_hidden_disabled_ambiguous_and_invalid_targets_do_not_receive_input(self):
        screens = [self.screen(package='private.other'), self.screen(anchor='private fixture'),
                   self.screen('private bounds'), self.screen('[40,700][500,702]'),
                   self.screen('[40,700][40,780]'), self.screen('[40,700][1500,780]')]
        for index, attribute, value in ((0, 'package', 'private.other'), (0, 'enabled', 'false'),
                                        (1, 'visible-to-user', 'false'), (0, 'clickable', 'false')):
            screen = self.screen(child=True)
            (screen[0][0] if index == 0 else screen[0][0][0]).set(attribute, value)
            screens.append(screen)
        duplicate = self.screen()
        duplicate[0].append(copy.deepcopy(duplicate[0][0]))
        screens.append(duplicate)
        for index, screen in enumerate(screens):
            with self.subTest(index=index):
                self.tree.reset_mock()
                self.tree.return_value = screen
                with self.assertRaises(AssertionError) as failed:
                    tap_diagnostics_once(1080, 1920)
                self.assertNotIn('private', str(failed.exception))
                self.assertNotIn('bounds=', str(failed.exception))
                self.assertEqual(6, self.tree.call_count)
                self.tap.assert_not_called()
                self.adb.assert_not_called()

    def test_wrong_environment_does_not_read_or_operate_the_screen(self):
        with patch.dict(os.environ, {'GITHUB_ACTIONS': 'false'}), self.assertRaises(AssertionError):
            tap_diagnostics_once(1080, 1920)
        self.tree.assert_not_called()
        self.adb.assert_not_called()
        self.tap.assert_not_called()

    def test_new_window_or_interrupted_focus_requires_two_fresh_samples(self):
        self.tree.return_value = self.screen()
        replacement = ('app_main', (b'cab', driver._MAIN_COMPONENT))
        self.focus.side_effect = [self.main, replacement, ('permission_ui', None), replacement, replacement]
        tap_diagnostics_once(1080, 1920)
        self.assertEqual(5, self.tree.call_count)
        self.tap.assert_called_once()
        self.adb.assert_not_called()

    def test_foreign_focus_blocks_both_swipe_and_tap_even_with_a_stale_home_tree(self):
        self.tree.side_effect = [self.screen(), self.screen(), self.screen(anchor='VPN включён')] * 2
        self.focus.side_effect = [self.main, ('other_app', None), ('permission_ui', None)] * 2
        with self.assertRaisesRegex(AssertionError, 'other_app.*permission_ui'):
            tap_diagnostics_once(1080, 1920)
        self.tap.assert_not_called()
        self.adb.assert_not_called()


class DiagnosticForegroundTest(unittest.TestCase):
    main = b'  mCurrentFocus=Window{a01 u0 io.syn443.android/.MainActivity}\n'
    launcher = b'  mCurrentFocus=Window{b02 u0 com.android.launcher3/.uioverrides.QuickstepLauncher}\n'
    resumed = (b'  topResumedActivity=ActivityRecord{1a u0 com.android.launcher3/'
               b'com.android.launcher3.uioverrides.QuickstepLauncher t2}\n  mKeyguardShowing=false\n')
    start = ('shell', 'am', 'start', '-W', '-n', PACKAGE + '/.MainActivity')

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict(os.environ, {'GITHUB_ACTIONS': 'true', 'SYN443_CI_AVD': 'syn443-ci'}))
        self.tree = stack.enter_context(patch.object(driver, 'tree'))
        self.tap = stack.enter_context(patch.object(driver, 'tap'))
        self.adb = stack.enter_context(patch.object(driver, 'adb', side_effect=self.reply))
        self.home_tree = DiagnosticEntryTest.screen()
        self.launcher_tree = DiagnosticEntryTest.screen(package='com.android.launcher3')
        self.responses = {
            ('emu', 'avd', 'name'): b'syn443-ci\nOK\n',
            ('shell', 'getprop', 'ro.hardware'): b'ranchu\n',
            ('shell', 'dumpsys', 'activity', 'activities'): self.resumed,
            self.start: b'Status: ok\n',
        }
        self.focus = iter(())

    def reply(self, *args, **kwargs):
        if args == ('shell', 'dumpsys', 'window', 'displays'):
            return next(self.focus)
        return self.responses[args]

    def starts(self):
        return sum(item.args == self.start for item in self.adb.call_args_list)

    def test_start_requires_disposable_avd_and_exact_acknowledgement(self):
        for key in (('emu', 'avd', 'name'), ('shell', 'getprop', 'ro.hardware')):
            with patch.dict(self.responses, {key: b'private'}), self.assertRaises(AssertionError):
                driver._start_diagnostic_home()
        self.assertEqual(0, self.starts())
        driver._start_diagnostic_home()
        self.assertEqual(1, self.starts())
        for raw in (b'private', b'Status: timeout\n', b'Status: ok\nStatus: ok\n'):
            with patch.dict(self.responses, {self.start: raw}), self.assertRaises(AssertionError) as error:
                driver._start_diagnostic_home()
            self.assertNotIn('private', str(error.exception))
        self.assertEqual(4, self.starts())

    def test_only_one_verified_launcher_restore_before_two_stable_home_samples(self):
        full = self.main.replace(b'/.MainActivity', b'/io.syn443.android.MainActivity')
        self.focus = iter([self.launcher, self.launcher, self.launcher, self.main, full])
        self.tree.side_effect = [self.launcher_tree, self.launcher_tree, self.home_tree, self.home_tree]
        tap_diagnostics_once(1080, 1920)
        self.assertEqual(1, self.starts())
        self.assertEqual(4, self.tree.call_count)
        self.tap.assert_called_once_with(self.home_tree[0][0])

    def test_legacy_resumed_activity_and_full_nexus_launcher_component(self):
        package = 'com.google.android.apps.nexuslauncher'
        component = package.encode() + b'/.NexusLauncherActivity'
        launcher = b'mCurrentFocus=Window{abc u0 ' + component + b'}\n'
        activity = (b'mResumedActivity: ActivityRecord{c01 u0 ' + package.encode() + b'/' +
                    package.encode() + b'.NexusLauncherActivity t1}\nmKeyguardShowing=false\n')
        self.responses[('shell', 'dumpsys', 'activity', 'activities')] = activity
        self.focus = iter([launcher, launcher, self.main, self.main])
        self.tree.side_effect = [DiagnosticEntryTest.screen(package=package), self.home_tree, self.home_tree]
        tap_diagnostics_once(1080, 1920)
        self.assertEqual(1, self.starts())
        self.tap.assert_called_once()

    def test_timeout_or_ambiguous_root_never_authorizes_a_gesture(self):
        mixed = copy.deepcopy(self.home_tree)
        mixed.append(self.launcher_tree[0])
        self.tree.side_effect = [mixed, ET.Element('hierarchy'), self.home_tree] * 2
        self.focus = iter([self.main, self.main, self.main] * 2)
        with self.assertRaisesRegex(AssertionError, 'mixed_root,empty_root,visible'):
            tap_diagnostics_once(1080, 1920)
        self.tap.assert_not_called()
        self.adb.side_effect = subprocess.TimeoutExpired('private', 3)
        self.assertEqual(('focus_unavailable', None), driver._diagnostic_focus())

    def test_launcher_cannot_restore_after_swipe_or_foreign_window(self):
        for first in (self.main, b'mCurrentFocus=null\n'):
            self.adb.reset_mock()
            self.focus = iter([first] + [self.launcher] * 5)
            self.tree.side_effect = [DiagnosticEntryTest.screen(anchor='VPN включён')] + [self.launcher_tree] * 5
            with patch.dict(self.responses, {('shell','input','swipe','540','1440','540','640','320'): b''}):
                with self.assertRaisesRegex(AssertionError, 'launcher'):
                    tap_diagnostics_once(1080, 1920)
            self.assertEqual(0, self.starts())
            self.tap.assert_not_called()

    def test_launcher_needs_matching_resumed_activity_unlocked_state_tree_and_final_focus(self):
        activity = ('shell', 'dumpsys', 'activity', 'activities')
        self.focus = iter([self.launcher])
        focus, window = driver._diagnostic_focus()
        self.assertEqual('launcher', focus)
        for raw in (self.resumed.replace(b'false', b'true'), self.resumed.splitlines()[0],
                    self.resumed.replace(b'u0 ', b'u10 '), self.resumed.replace(b'QuickstepLauncher', b'private'),
                    self.resumed + b'mResumedActivity: private\n', self.resumed + b'mAodShowing=true\n'):
            with patch.dict(self.responses, {activity: raw}):
                driver._start_diagnostic_home(restore=(self.launcher_tree, window))
        driver._start_diagnostic_home(restore=(self.home_tree, window))
        self.focus = iter([self.main, self.launcher.replace(b'b02', b'b03')])
        for _ in range(2):
            driver._start_diagnostic_home(restore=(self.launcher_tree, window))
        self.assertEqual(0, self.starts())

    def test_blocked_window_evidence_contains_only_fixed_categories(self):
        self.tree.return_value = self.home_tree
        self.focus = iter([self.main.replace(b'u0', b'u9'), self.main + self.main,
                           self.main + b'mKeyguardShowing=true\n',
                           b'mCurrentFocus=Window{abc u0 com.android.permissioncontroller/.private}\n',
                           self.main.replace(b'MainActivity', b'private'),
                           b'mCurrentFocus=Window{abc u0 Application Not Responding: private}\n'])
        with self.assertRaises(AssertionError) as error:
            tap_diagnostics_once(1080, 1920)
        self.assertNotIn('private', str(error.exception))
        for category in ('unknown_window', 'ambiguous', 'keyguard', 'permission_ui', 'app_other', 'foreign_anr'):
            self.assertIn(category, str(error.exception))
        self.assertEqual(0, self.starts())
        self.tap.assert_not_called()


class SignedFailoverEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.reserve = SimpleNamespace(progress_lock=driver.threading.Lock(), reserve_replies=None,
                                       server_address=(None, 14002), ssh_ok=True, delay=0,
                                       serve_forever=lambda: None, shutdown=lambda: None, server_close=lambda: None)
        self.case = ET.Element('testcase', classname='io.syn443.android.EnrolledVpn',
                               name='enrolledNegotiatedFailoverAutonomouslySwitchesWorkingTun')

    def probe(self, mode='ok'):
        # Exercise the real request parser and both writes, without opening a socket.
        wire = io.BytesIO(b'CONNECT 192.0.2.9:22 HTTP/1.1\r\n\r\n')
        writes = []

        def send(data):
            self.assertFalse(self.reserve.progress_lock.locked())
            writes.append(data)
            if mode == 'arm_during_write':
                self.reserve.reserve_replies = 0
            if len(writes) == 2 and mode == 'broken':
                raise BrokenPipeError()

        socket = SimpleNamespace(settimeout=lambda _: None, makefile=lambda _: wire, sendall=send)
        driver._FailoverReserveProxy(socket, None, self.reserve)
        self.assertEqual(2, len(writes))
        self.assertEqual(b'SSH-2.0-synthetic\r\n' if self.reserve.ssh_ok else b'wrong-protocol\r\n', writes[-1])

    def test_only_completed_correct_reserve_banners_started_after_outage_count(self):
        self.probe()
        self.assertIsNone(self.reserve.reserve_replies)
        self.probe('arm_during_write')
        self.reserve.ssh_ok = False
        self.probe()
        self.reserve.ssh_ok = True
        with self.assertRaises(BrokenPipeError):
            self.probe('broken')
        self.assertEqual(0, self.reserve.reserve_replies)
        for expected in (1, 2, 3, 4, 4):
            self.probe()
            self.assertEqual(expected, self.reserve.reserve_replies)

    def trial(self, fault=None):
        primary = SimpleNamespace(ssh_ok=True)
        fixture = SimpleNamespace(config={'outbounds': [{'tag': 'primary'}], 'route': {}},
                                  sessions={'key': {'deviceId': 'device'}}, registrations=1)
        exchanges = []
        waits = []
        now_ns = 0

        def timestamp():
            if fault == 'missing_mark' and now_ns == 5_000_999_999:
                raise OSError('unavailable diagnostic clock')
            return now_ns

        def control(action):
            if action == 'policy-refresh':
                self.assertTrue(primary.ssh_ok)
                return
            if action == 'status':
                return {'phase': 'Online', 'engineActive': True,
                        'policy': {'phase': 'committed', 'activeRevision': 2, 'activationGeneration': 1}}
            if action == 'auth-status':
                return {'generation': 9 if fault == 'session' else 8}
            self.assertEqual('routes-status', action)
            selected = 'primary' if primary.ssh_ok else 'reserve'
            return {'routes': [{'id': selected, 'label': selected},
                               {'id': 'group', 'label': 'internal', 'state': 'working',
                                'measuredPath': ['group', selected]}]}

        def wait(condition, timeout):
            nonlocal now_ns
            waits.append(timeout)
            if timeout == 240:
                self.assertFalse(primary.ssh_ok)
                self.assertEqual(0, self.reserve.reserve_replies)
                for now_ns in (5_000_999_999, 6_000_000_000, 7_000_000_000):
                    self.probe()
                if fault not in ('short', 'late_fourth'):
                    now_ns = 8_500_999_999
                    self.probe()
                now_ns = 9_222_222_222
            self.assertTrue(condition())
            if timeout == 240:
                # A completed callback may become visible between the status
                # observation and the existing locked count assertion.
                now_ns += 1
                if fault == 'late_fourth':
                    self.probe()
                now_ns += 100_000_000  # Poll bookkeeping is not the measured-path instant.

        def exchange(proxy, destination=None, *, expected_status=204):
            nonlocal now_ns
            self.assertNotIn('failoverRecoveryMs', self.case.attrib)
            exchanges.append((proxy is self.reserve, destination is None, expected_status))
            if destination is not None:
                now_ns = 16_345_999_999
            elif proxy is self.reserve:
                now_ns = 13_345_999_999
            elif expected_status == 503:
                now_ns = 4_000_990_222
            else:
                now_ns = 1_000_000_000
            if destination is not None and fault == 'default':
                raise RuntimeError('wrong default')

        def ipv6(subject, reserve, generation, engine, activation, thumb, device):
            self.assertIs(subject, fixture)
            self.assertEqual((self.reserve, 8, 'engine', 1, 'key', 'device'),
                             (reserve, generation, engine, activation, thumb, device))
            self.assertEqual('12345', self.case.get('failoverRecoveryMs'))
            self.assertEqual([{'ip_cidr': ['192.0.2.9/32', '203.0.113.10/32', '2001:db8::443/128'],
                               'action': 'route', 'outbound': 'internal'}], fixture.config['route']['rules'])
            if fault == 'ipv6':
                raise RuntimeError('missing IPv6 receipt')

        def updates(*args):
            ipv6_probe.assert_called_once()
            self.assertEqual([100, 240], waits)
            self.assertEqual([(False, True, 204), (False, True, 503), (True, True, 204), (False, False, 503)], exchanges)
            self.assertEqual('12345', self.case.get('failoverRecoveryMs'))
            if fault == 'ac51':
                raise RuntimeError('next case')

        with ExitStack() as stack:
            server = stack.enter_context(patch.object(driver, 'Server', return_value=self.reserve))
            stack.enter_context(patch.object(driver.threading, 'Thread'))
            stack.enter_context(patch.object(driver, 'adb'))
            stack.enter_context(patch.object(driver, 'call', side_effect=control))
            stack.enter_context(patch.object(driver, 'pid', return_value='engine'))
            stack.enter_context(patch.object(driver, 'await_condition', side_effect=wait))
            stack.enter_context(patch.object(driver, 'exchange_through_proxy', side_effect=exchange))
            stack.enter_context(patch.object(driver.time, 'monotonic_ns', side_effect=timestamp))
            ipv6_probe = stack.enter_context(patch.object(driver, '_signed_reserve_ipv6', side_effect=ipv6))
            next_case = stack.enter_context(patch.object(driver, 'rejected_program_updates', side_effect=updates))
            printed = stack.enter_context(patch('builtins.print'))
            driver.signed_program_failover(fixture, primary, 8, self.case)
            self.assertIs(driver._FailoverReserveProxy, server.call_args.args[1])
            next_case.assert_called_once()
            self.assertTrue(all(call.kwargs == {'flush': True} for call in printed.call_args_list))
            return [call.args[0] for call in printed.call_args_list]

    def test_ac10_milestones_use_the_original_outage_and_only_the_observed_events(self):
        self.assertEqual([
            'Signed Wi-Fi failover payloads: primary=204, primary=503, reserve=204, default=503',
            'Signed Wi-Fi failover: single Connect tap, failoverRecoveryMs=12345',
            'AC10 timings status=ok http503Ms=3000 ssh1Ms=4000 ssh4Ms=7500 measuredMs=8222 tun204Ms=12345',
        ], self.trial())
        self.assertEqual({'name', 'classname', 'failoverRecoveryMs'}, set(self.case.attrib))
        self.assertEqual('12345', self.case.get('failoverRecoveryMs'))

    def test_ac10_late_fourth_write_reports_uncertain_order_even_inside_one_millisecond(self):
        self.assertEqual('AC10 timings status=order_unknown tun204Ms=12345', self.trial('late_fourth')[-1])
        self.assertEqual('12345', self.case.get('failoverRecoveryMs'))

    def test_ac10_missing_mark_preserves_the_original_count_and_recovery(self):
        self.assertEqual('AC10 timings status=unavailable tun204Ms=12345', self.trial('missing_mark')[-1])
        self.assertEqual(4, self.reserve.reserve_replies)
        self.assertEqual('12345', self.case.get('failoverRecoveryMs'))

    def test_ac10_only_first_and_fourth_completed_reserve_writes_publish_marks_under_lock(self):
        marks = []

        def timestamp():
            self.assertTrue(self.reserve.progress_lock.locked())
            marks.append(self.reserve.reserve_replies)
            return len(marks) * 1_000_000

        with patch.object(driver.time, 'monotonic_ns', side_effect=timestamp):
            self.probe('arm_during_write')
            self.reserve.ssh_ok = False
            self.probe()
            self.reserve.ssh_ok = True
            with self.assertRaises(BrokenPipeError):
                self.probe('broken')
            for _ in range(6):
                self.probe()
        self.assertEqual([1, 4], marks)
        self.assertEqual((1_000_000, 2_000_000), (self.reserve.first_ssh_ns, self.reserve.fourth_ssh_ns))

    def test_signed_ipv6_must_keep_measured_route_and_committed_activation_on_both_sides(self):
        with self.assertRaisesRegex(RuntimeError, 'missing IPv6 receipt'):
            self.trial('ipv6')
        self.assertEqual('12345', self.case.get('failoverRecoveryMs'))
        key = ('key', 2)
        for fault in ('valid', 'wrong_hash', 'rollback', 'switched', 'engine', 'unmanaged', 'other_source', 'rebound', 'activation'):
            with self.subTest(fault=fault), ExitStack() as stack:
                report = dict(outcome='committed', activePolicyRevision=2, policyRevision=2,
                              activationGeneration=1, envelopeHash=driver.envelope_digest(b'envelope'))
                fixture = SimpleNamespace(sessions={'key': {'deviceId': 'device'}}, registrations=1,
                    envelopes={key: 'envelope'}, activation_reports={key: report}, activation_attempts={key: 1})
                policy = dict(managed=True, source='account', activationGeneration=1, phase='committed', activeRevision=2)
                state = dict(phase='Online', engineActive=True, policy=policy)
                if fault == 'wrong_hash':
                    report['envelopeHash'] = driver.envelope_digest(b'other')

                def exchange(proxy, *, package, stage):
                    self.assertIs(self.reserve, proxy)
                    self.assertEqual((PACKAGE + '.test', 'reserve_ipv6'), (package, stage))
                    if fault == 'rollback':
                        report['outcome'] = 'rolled_back'
                    if fault == 'unmanaged':
                        policy['managed'] = False
                    if fault == 'other_source':
                        policy['source'] = 'bootstrap'
                    if fault == 'rebound':
                        fixture.sessions['key']['deviceId'] = 'other'
                    if fault == 'activation':
                        policy['activationGeneration'] = 2

                stack.enter_context(patch.object(driver, '_probe_peer_package', return_value=PACKAGE + '.test'))
                stack.enter_context(patch.object(driver, 'await_condition', side_effect=lambda f, _: self.assertTrue(f())))
                stack.enter_context(patch.object(driver, 'call', side_effect=lambda op:
                    {'status': state, 'auth-status': {'generation': 8}}[op]))
                stack.enter_context(patch.object(driver, 'pid',
                    side_effect=['engine', 'new' if fault == 'engine' else 'engine']))
                measured = stack.enter_context(patch.object(driver, '_failover_measured',
                    side_effect=[True, fault != 'switched']))
                probe = stack.enter_context(patch.object(driver, 'signed_probe_response', side_effect=exchange))
                stack.enter_context(patch('builtins.print'))
                def run():
                    driver._signed_reserve_ipv6(fixture, self.reserve, 8, 'engine', 1, 'key', 'device')
                if fault == 'valid':
                    run()
                    self.assertEqual(2, measured.call_count)
                    measured.assert_called_with('reserve')
                else:
                    with self.assertRaises(AssertionError):
                        run()
                self.assertEqual(0 if fault == 'wrong_hash' else 1, probe.call_count)

    def test_rejected_programs_each_require_a_fresh_peer_exchange_and_the_selected_reserve(self):
        from policy_fixture import b64

        def encode(header, body):
            return '.'.join(b64(json.dumps(item).encode()) for item in (header, body, 'test'))

        def sign(_, **options):
            return encode({}, dict(contentHash='same', decisionBundle=encode({}, options['decision_program'])))

        initial = encode({}, dict(contentHash='same', decisionBundle=encode({}, dict(program={}))))
        for fault in (None, 'uid', 'socket', 'path', 'activation'):
            fixture = SimpleNamespace(
                publisher=SimpleNamespace(sign=sign, signed_document=encode), config={}, revision=2,
                policy_ttl_seconds=60, extra_capabilities=(), decision_program={}, policy_example=None,
                sessions={'key': {'deviceId': 'same'}}, envelopes={('key', 2): initial}, registrations=1,
                activation_reports={}, example_deliveries={})
            stages = []

            def control(method):
                if method == 'policy-refresh':
                    self.assertNotIn(fixture.policy_example, fixture.example_deliveries)
                    fixture.example_deliveries[fixture.policy_example] = 1
                elif method == 'auth-status':
                    return {'generation': 8, 'busy': False}
                elif method == 'routes-status':
                    selected = 'other' if fault == 'path' else 'reserve'
                    return {'routes': [{'id': 'reserve', 'label': 'reserve'},
                                       {'id': 'group', 'label': 'internal', 'state': 'working',
                                        'measuredPath': ['group', selected]}]}
                else:
                    self.assertEqual('status', method)
                    return {'phase': 'Online', 'engineActive': True, 'policy': {
                        'phase': 'committed', 'activeRevision': 2, 'activationGeneration': 1}}

            def wait(predicate, timeout):
                self.assertFalse(predicate())
                self.assertTrue(predicate())

            def exchange(server, *, package, stage):
                self.assertIs(server, self.reserve)
                self.assertEqual(PACKAGE + '.test', package)
                stages.append(stage)
                self.assertEqual(len(fixture.example_deliveries), len(stages))
                if fault == 'socket':
                    raise AssertionError('first socket failed')
                if fault == 'activation':
                    fixture.activation_reports['key', 3] = {}

            with self.subTest(fault=fault), patch.object(driver, 'call', side_effect=control), \
                    patch.object(driver, 'adb', side_effect=[b'10001', b'10001' if fault == 'uid' else b'10002']), \
                    patch.object(driver, 'await_condition', side_effect=wait), patch.object(driver, 'pid', return_value='engine'), \
                    patch.object(driver, 'signed_probe_response', side_effect=exchange), patch('builtins.print'):
                with self.assertRaises(AssertionError) if fault else nullcontext():
                    driver.rejected_program_updates(fixture, self.reserve, 8, 'engine', 1, 'key', 'same')
                expected = ['decision_signature', 'decision_loop', 'decision_action', 'decision_module']
                self.assertEqual([] if fault == 'uid' else expected[:1] if fault else expected, stages)
                self.assertIsNone(fixture.policy_example)

    def test_four_sends_and_complete_ac10_publish_one_monotonic_duration_before_ac51(self):
        self.trial()
        self.assertEqual('12345', self.case.get('failoverRecoveryMs'))
        self.assertEqual({'name', 'classname', 'failoverRecoveryMs'}, set(self.case.attrib))

    def test_failover_measurement_rejects_other_tests_and_existing_receipts_before_dispatch(self):
        with patch.object(driver, 'Server') as server:
            for field, value in (('name', 'other'), ('classname', 'other'), ('failoverRecoveryMs', '1')):
                case = copy.deepcopy(self.case)
                case.set(field, value)
                with self.subTest(field=field), self.assertRaises(AssertionError):
                    driver.signed_program_failover(None, None, None, case)
            server.assert_not_called()

    def test_incomplete_ac10_never_publishes_and_ac51_does_not_erase_the_measurement(self):
        for fault, error in (('short', AssertionError), ('default', RuntimeError), ('session', AssertionError)):
            with self.subTest(fault=fault), self.assertRaises(error):
                self.trial(fault)
            self.assertNotIn('failoverRecoveryMs', self.case.attrib)
        with self.assertRaisesRegex(RuntimeError, 'next case'):
            self.trial('ac51')
        self.assertEqual('12345', self.case.get('failoverRecoveryMs'))


class SignedPolicyReadinessTest(unittest.TestCase):
    def test_connect_tap_requires_stable_unique_app_control_and_never_retries_delivery(self):
        def screen(x=8, package=PACKAGE, duplicate=False):
            root = ET.Element('hierarchy')
            ET.SubElement(root, 'node', package=package, text='VPN выключен')
            for _ in range(2 if duplicate else 1):
                parent = ET.SubElement(root, 'node', package=package, clickable='true', enabled='true',
                                       bounds=f'[{x},10][48,90]')
                ET.SubElement(parent, 'node', package=package, text='Подключиться')
            return root

        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {'GITHUB_ACTIONS': 'true', 'SYN443_CI_AVD': 'syn443-ci'}))
            stack.enter_context(patch('run_enrolled_vpn.adb', side_effect=[b'syn443-ci\nOK\n', b'ranchu']))
            final = screen()
            trees = stack.enter_context(patch('run_enrolled_vpn.tree', side_effect=[
                screen(package='other'), screen(duplicate=True), screen(x=9), screen(), final]))
            stack.enter_context(patch('run_enrolled_vpn.time.sleep'))
            stack.enter_context(patch('run_enrolled_vpn.vpn_stopped', return_value=True))
            tap = stack.enter_context(patch('run_enrolled_vpn.tap', side_effect=TimeoutError))
            with self.assertRaises(TimeoutError):
                tap_connect_once()
            self.assertEqual(5, trees.call_count)
            tap.assert_called_once_with(final[1])

    def test_connect_tap_rejects_a_non_ci_environment(self):
        with patch.dict(os.environ, {'GITHUB_ACTIONS': 'false'}), patch('run_enrolled_vpn.adb') as adb:
            with self.assertRaises(AssertionError):
                tap_connect_once()
            adb.assert_not_called()

    def test_operator_mode_signed_profiles_are_distinct_and_only_last_candidate_is_on_wifi(self):
        base = {'type': 'http', 'tag': 'original', 'server': '127.0.0.1', 'server_port': 14001}
        graph, catalogue, selected = operator_mode_candidates(base, 14002)
        choices, = graph['templates'][0]['slots']
        self.assertEqual(21, len(choices))
        self.assertEqual(set(choices), set(catalogue))
        self.assertEqual(21, len({(p['server'], p['server_port']) for p in catalogue.values()}))
        self.assertEqual([selected], [h['id'] for h in graph['hops'] if 'WIFI' in h['entryModes']])
        self.assertEqual(choices[-1], selected)
        self.assertEqual(dict(base, tag=selected, server_port=14002), catalogue[selected])
        self.assertEqual(14001, base['server_port'])

    def test_wifi_preflight_does_not_start_proxy_or_run_enrollment(self):
        from run_enrolled_vpn import main

        installed_driver = b'io.syn443.android.test/io.syn443.android.EnrollmentDriver'
        for hardware in (b'ranchu\n', b'physical\n'):
            with self.subTest(hardware=hardware), \
                    patch('sys.argv', ['run_enrolled_vpn.py', '--prepare-wifi']), \
                    patch('run_enrolled_vpn.adb', side_effect=[hardware, installed_driver]), \
                    patch('run_enrolled_vpn.prepare_emulator_wifi') as prepare, \
                    patch('run_enrolled_vpn.Server') as server:
                if hardware.startswith(b'ranchu'):
                    main()
                    prepare.assert_called_once_with()
                else:
                    with self.assertRaises(AssertionError):
                        main()
                    prepare.assert_not_called()
                server.assert_not_called()

    def _wifi_fixture(self, states, scan, saved=b"", sdk=35, serial=b"emulator-5554", avd=b"syn443-ci\nOK",
                      selection=b"no_match", code=b"-1"):
        observations = iter(states)
        elapsed = [0.0]
        def advance(seconds):
            elapsed[0] += seconds
        def respond(*args, **kwargs):
            if args == ("get-serialno",): return serial
            if args == ("emu","avd","name"): return avd
            if args == ("shell","getprop","ro.hardware"): return b"ranchu"
            if args == ("shell","getprop","ro.build.version.sdk"): return str(sdk).encode('ascii')
            if args[:3] == ("shell","am","instrument"):
                if "selectFixtureWifi" in args:
                    self.assertEqual(29, sdk)
                    self.assertEqual(("shell","am","instrument","-w","-e","selectFixtureWifi","true",
                                      "-e","syn443CiFixtureWifi","api29-open",
                                      "io.syn443.android.test/io.syn443.android.EnrollmentDriver"), args)
                    self.assertGreaterEqual(elapsed[0], 2+12)
                    self.assertLessEqual(elapsed[0]+kwargs["timeout"], 2+70)
                    return b"INSTRUMENTATION_RESULT: wifiSelection="+selection+b"\r\nINSTRUMENTATION_CODE: "+code
                self.assertIn("observeFixtureWifi", args)
                self.assertNotIn("syn443CiFixtureWifi", args)
                return b"INSTRUMENTATION_RESULT: wifiEligibility="+next(observations)+b"\nINSTRUMENTATION_CODE: -1"
            if args == ("shell","cmd","wifi","list-scan-results"): return scan
            if args == ("shell","cmd","wifi","list-networks"): return saved
            return b""
        with patch.dict(os.environ, {"GITHUB_ACTIONS":"true","SYN443_CI_AVD":"syn443-ci"}), \
                patch("run_enrolled_vpn.adb",side_effect=respond) as adb, \
                patch("run_enrolled_vpn.time.sleep",side_effect=advance), \
                patch("run_enrolled_vpn.time.monotonic",side_effect=lambda:elapsed[0]):
            prepare_emulator_wifi()
        return [c.args for c in adb.call_args_list]

    def test_api29_saved_wifi_request_needs_a_fresh_unprivileged_observation(self):
        states = [b"missing"] * 9 + [b"unvalidated", b"eligible"]
        calls = self._wifi_fixture(states, b"", sdk=29, selection=b"requested")
        selected, = [index for index, call in enumerate(calls) if "selectFixtureWifi" in call]
        self.assertIn("observeFixtureWifi", calls[selected-1])
        self.assertIn("observeFixtureWifi", calls[selected+1])
        self.assertEqual(len(states), sum("observeFixtureWifi" in c for c in calls))
        self.assertFalse(any("cmd" in c for c in calls))
        settling = self._wifi_fixture([b"unvalidated"] * 10 + [b"eligible"], b"", sdk=29)
        self.assertFalse(any("selectFixtureWifi" in c for c in settling))
        for selection in (b"requested", b"rejected"):
            with self.subTest(selection=selection), self.assertRaisesRegex(
                    AssertionError, "defaultSeen=True, connectionAttempts=1, selection="+selection.decode()):
                self._wifi_fixture([b"missing"] * 60, b"", sdk=29, selection=selection)
        for selection, code in ((b"requested", b"0"), (b"eligible", b"-1"),
                                (b"requested\nINSTRUMENTATION_RESULT: wifiSelection=requested", b"-1")):
            with self.subTest(selection=selection, code=code), self.assertRaisesRegex(
                    AssertionError, "^Invalid API29 Wi-Fi selection response$"):
                self._wifi_fixture(states, b"", sdk=29, selection=selection, code=code)
        for rejected in ({"serial": b"physical"}, {"avd": b"other\nOK"}):
            with self.subTest(rejected=rejected), self.assertRaisesRegex(AssertionError, "disposable CI emulator"):
                self._wifi_fixture([], b"", sdk=29, **rejected)

    def test_wifi_reassociation_requires_disposable_emulator_and_new_app_uid_observation(self):
        fixture = self._wifi_fixture
        no_change = fixture([b"eligible"], b"")
        self.assertFalse(any("svc" in c or "cmd" in c for c in no_change))
        # API 29 cannot use cmd wifi connect-network. Require an independent
        # app-UID observation after the single toggle, even with the stock AP.
        legacy = fixture([b"missing", b"missing", b"unvalidated", b"eligible"], b"AndroidWifi", sdk=29)
        self.assertEqual([c for c in legacy if "svc" in c or "cmd" in c],
                         [("shell","svc","wifi","disable"), ("shell","svc","wifi","enable")])
        self.assertEqual(4, sum(c[:3] == ("shell","am","instrument") for c in legacy))
        with self.assertRaisesRegex(AssertionError, "defaultSeen=False, connectionAttempts=0"):
            fixture([b"missing"] * 60, b"AndroidWifi", sdk=29)
        recovered = fixture([b"missing",b"unvalidated",b"eligible"], b"AndroidWifi")
        self.assertIn(("shell","cmd","wifi","connect-network","AndroidWifi","open"), recovered)
        self.assertFalse(any("connect-network" in c for c in fixture([b"unvalidated",b"eligible"], b"unrelated")))
        select = ("shell","cmd","wifi","connect-network","AndroidWifi","open")
        saved = fixture([b"missing",b"eligible"], b"", b"0 AndroidWifi open")
        self.assertEqual([c for c in saved if "connect-network" in c], [select])
        delayed = fixture([b"missing"]*12+[b"eligible"], b"other-AndroidWifi-test")
        self.assertEqual([c for c in delayed if "connect-network" in c], [select])
        with self.assertRaisesRegex(AssertionError, "defaultSeen=False, connectionAttempts=2"):
            fixture([b"missing"]*60, b"other-AndroidWifi-test")
        with patch.dict(os.environ, {"GITHUB_ACTIONS":"false"}), patch("run_enrolled_vpn.adb") as adb:
            with self.assertRaises(AssertionError): prepare_emulator_wifi()
            adb.assert_not_called()

    def test_online_during_publication_is_incomplete_until_the_engine_and_revision_match(self):
        online = {'phase': 'Online', 'engineActive': True}
        for partial in (None, {}, {'phase': 'committed'}, {'phase': 'committed', 'activeRevision': 1},
                        {'phase': 'preparing', 'activeRevision': 2}):
            self.assertFalse(committed_online(dict(online, policy=partial), 2))
        ready = dict(online, policy={'phase': 'committed', 'activeRevision': 2})
        self.assertTrue(committed_online(ready, 2))
        self.assertFalse(committed_online(dict(ready, engineActive=False), 2))


class OnlineUpgradeTest(unittest.TestCase):
    ci = {'GITHUB_ACTIONS': 'true', 'SYN443_CI_AVD': 'syn443-ci'}
    emulator = [b'syn443-ci\nOK\n', b'ranchu\n', b'35\n']

    def test_online_upgrade_rejects_non_ci_or_wrong_avd_before_setup(self):
        for env, responses in [({}, []), (dict(self.ci, SYN443_CI_AVD='other'), []),
                               (self.ci, [b'other\nOK\n']), (self.ci, self.emulator[:1] + [b'physical']),
                               (self.ci, self.emulator[:2] + [b'34'])]:
            with self.subTest(env=env, responses=responses), patch.dict(os.environ, env, clear=True), \
                    patch.object(driver.sys, 'argv', ['driver', '--online-upgrade']), \
                    patch.object(driver, 'adb', side_effect=responses) as adb, patch.object(driver, 'Server') as server:
                with self.assertRaises(ValueError):
                    driver.main()
                self.assertEqual(adb.call_count, len(responses))
                server.assert_not_called()

    def test_online_upgrade_requires_the_exact_increment_and_recorded_apk_pair(self):
        with TemporaryDirectory() as root, patch.dict(os.environ, dict(self.ci, RUNNER_TEMP=root)):
            directory = Path(root) / 'upgrade-fixture'
            directory.mkdir()
            (Path(root) / 'base-debug.apk').write_bytes(b'base')
            (directory / 'new-debug.apk').write_bytes(b'candidate')
            receipt = dict(previous=10, following=11, baseSha256=hashlib.sha256(b'base').hexdigest(),
                           candidate=dict(bytes=9, sha256=hashlib.sha256(b'candidate').hexdigest()))
            for change in [{}, {'following': 10}, {'following': 12}, {'sameVersionRollback': True},
                           {'baseSha256': 'wrong'}, {'candidate': {}}, {'previous': True}]:
                (directory / 'upgrade.json').write_text(json.dumps(dict(receipt, **change)), encoding='utf-8')
                with self.subTest(change=change), patch.object(driver, 'adb', side_effect=self.emulator + [b' versionCode=10\n']):
                    if change:
                        with self.assertRaises(ValueError):
                            driver.online_upgrade_fixture()
                    else:
                        self.assertEqual(driver.online_upgrade_fixture(), receipt)

    def test_duplicate_process_or_tunnel_sample_is_terminal_even_inside_a_poll(self):
        link = b'1: lo: <UP>\n2: tun0: <UP,POINTOPOINT>\n'
        for pids, data in [([ControlUnavailable()], link), (['11', ControlUnavailable()], link),
                           (['11', '12'], link + b'3: tun1: <UP>\n'), (['11', '12'], b'')]:
            with patch.object(driver, 'pid', side_effect=pids), patch.object(driver, 'adb', return_value=data):
                with self.assertRaises(AssertionError):
                    driver._upgrade_owners()
        original = ('11', '12', b'2')
        with patch.object(driver, '_upgrade_owners', side_effect=[original, AssertionError('concurrent owner')]):
            with self.assertRaisesRegex(AssertionError, 'concurrent owner'):
                with driver._watch_upgrade_owners(original):
                    pass

    def upgrade(self, mode='automatic', fault=None):
        self.steps = []
        fixture = SimpleNamespace(sessions={'key': {'deviceId': 'device'}}, registrations=1, revision=1,
                                  policy_requests=1, envelopes={('key', 1): b'one'})
        proxy = SimpleNamespace(progress=1)
        status = dict(generation=7, desiredOn=True, phase='Online', engineStateKnown=True, engineActive=True,
                      intentBoot=5, resumeRequired=False, configRevision='config', eventSequence=3,
                      events=[dict(phase='Online', sequence=3, intentGeneration=7)],
                      policy=dict(managed=True, source='account', activeRevision=1, phase='committed'))
        auth = dict(generation=14, phase='POLICY_CACHED')

        def adb(*args, **kwargs):
            if args[:2] == ('install', '-r'):
                self.steps.append('install')
                if fault == 'install-ack':
                    raise subprocess.TimeoutExpired('install', 120)
                if mode == 'automatic':
                    proxy.progress += 1
                    if fault != 'stale':
                        status['events'].append(dict(phase='Online', sequence=4, intentGeneration=7))
                else:
                    status.update(engineActive=False, resumeRequired=mode == 'marker')
                    if mode == 'restricted':
                        status.update(phase='NeedsAction', reason='os_start_restricted')
                if fault == 'key':
                    fixture.sessions = {'new': {'deviceId': 'device'}}
                if fault == 'device':
                    fixture.sessions['key']['deviceId'] = 'other'
                if fault == 'registration':
                    fixture.registrations += 1
                if fault == 'auth':
                    auth['generation'] += 1
                if fault == 'intent':
                    status['desiredOn'] = False
                if fault == 'generation':
                    status['generation'] += 1
                if fault == 'permission':
                    status.update(phase='NeedsPermission', reason='vpn_permission_required')
                return b'Success\n'
            if args == ('shell', 'run-as', PACKAGE, 'cat', 'no_backup/vpn-intent.json'):
                self.steps.append('passive')
                return json.dumps(status).encode()
            if args == ('shell', 'am', 'start', '-W', '-n', PACKAGE + '/.MainActivity'):
                self.steps.append('open')
                status.update(resumeRequired=True, phase='NeedsAction', reason='explicit_resume_required')
                return b''
            self.fail('Unexpected emulator operation')

        def control(method):
            if 'install' in self.steps and 'passive' not in self.steps:
                self.fail('Provider initialized before passive observation')
            if method == 'status':
                return copy.deepcopy(status)
            if method == 'auth-status':
                return auth
            self.steps.append(method)
            if method == 'connect':
                if fault == 'connect-ack':
                    raise ControlUnavailable()
                status.update(generation=8, resumeRequired=False, engineActive=True, phase='Online')
                return dict(generation=8)
            if method == 'policy-refresh':
                if fault != 'unsigned':
                    fixture.policy_requests += 1
                fixture.envelopes['other' if fault == 'foreign' else 'key', fixture.revision] = b'two'
                status['policy']['activeRevision'] = fixture.revision
                return {}
            self.fail('Unexpected provider command')

        def owners(**kwargs):
            if 'install' not in self.steps or fault == 'old-owner':
                return ('11', '12', b'2')
            if not status['engineActive'] and fault != 'premature':
                return ('21', '', None)
            return ('21', '22', b'3')

        def traffic(_):
            self.steps.append('traffic')
            if fault == 'traffic' and 'install' in self.steps:
                raise AssertionError('No application reply')

        with ExitStack() as stack:
            for name, effect in [('adb', adb), ('call', control), ('installed_version', [10, 11]),
                                 ('installed_uid', [1, 2 if fault == 'uid' else 1, 1]),
                                 ('_upgrade_owners', owners), ('exchange_through_proxy', traffic),
                                 ('await_condition', lambda predicate, timeout: self.assertTrue(predicate()))]:
                stack.enter_context(patch.object(driver, name, side_effect=effect))
            stack.enter_context(patch.object(driver, '_watch_upgrade_owners', return_value=nullcontext()))
            stack.enter_context(patch.object(driver, 'upgrade_directory', return_value=Path('private')))
            output = stack.enter_context(patch('sys.stdout', new_callable=io.StringIO))
            driver.check_online_upgrade(fixture, proxy, 14, {'previous': 10, 'following': 11})
            return output.getvalue()

    def test_recovered_online_generation_uses_no_ui_or_connect_and_refreshes_with_the_same_key(self):
        self.assertEqual(self.upgrade(), 'Online upgrade recovery: automatic\n')
        self.assertEqual(self.steps, ['traffic', 'install', 'passive', 'traffic', 'policy-refresh', 'traffic'])

    def test_explicit_connect_only_after_missing_marker_or_os_restriction_without_engine(self):
        for mode in ['marker', 'restricted']:
            self.assertEqual(self.upgrade(mode), 'Online upgrade recovery: explicit\n')
            self.assertEqual(self.steps, ['traffic', 'install', 'passive', 'open', 'connect', 'traffic', 'policy-refresh', 'traffic'])
            with self.assertRaises(AssertionError):
                self.upgrade(mode, 'premature')
            self.assertNotIn('connect', self.steps)

    def test_missing_acknowledgements_never_repeat_install_or_connect(self):
        for command, error in [('install', subprocess.TimeoutExpired), ('connect', ControlUnavailable)]:
            with self.assertRaises(error):
                self.upgrade('marker', command + '-ack')
            self.assertEqual(self.steps.count(command), 1)

    def test_stale_or_changed_evidence_and_missing_traffic_are_not_repaired_by_connect(self):
        for fault in ['stale', 'old-owner', 'permission', 'uid', 'key', 'device', 'auth', 'registration',
                      'intent', 'generation', 'unsigned', 'foreign', 'traffic']:
            with self.subTest(fault=fault), self.assertRaises(AssertionError):
                self.upgrade(fault=fault)
            self.assertNotIn('connect', self.steps)


class EnrolledForceStopTest(unittest.TestCase):
    def exercise(self, fault=''):
        key = ('bound', 'device')
        fixture = SimpleNamespace(registrations=1, sessions={key[0]: {'deviceId': key[1]}}, revision=2,
                                  policy_requests=1, envelopes={(key[0], 2): b'two'})
        proxy = SimpleNamespace(progress=1)
        stage = 'online'
        auth = dict(generation=14, phase='POLICY_CACHED')
        status = dict(generation=7, desiredOn=True, phase='Online', engineStateKnown=True, engineActive=True,
                      intentBoot=5, resumeRequired=False, configRevision='config',
                      policy=dict(managed=True, source='account', activeRevision=2, phase='committed'))
        events = []

        def adb(*args):
            nonlocal stage
            if args == ('emu', 'avd', 'name'):
                return b'syn443-ci\nOK\n'
            if args == ('shell', 'getprop', 'ro.hardware'):
                return b'ranchu'
            if args == ('shell', 'getprop', 'ro.build.version.sdk'):
                return b'35'
            if args == ('shell', 'am', 'force-stop', PACKAGE):
                self.assertEqual(stage, 'online')
                stage = 'stopped'
            elif args == ('shell', 'am', 'start', '-W', '-n', PACKAGE + '/.MainActivity'):
                self.assertEqual(stage, 'stopped')
                stage = 'paused'
                status.update(resumeRequired=True, phase='NeedsAction', reason='explicit_resume_required', engineActive=False)
                if fault == 'auth':
                    auth['generation'] += 1
                if fault == 'new-device':
                    fixture.sessions[key[0]]['deviceId'] = 'other'
                if fault == 'key':
                    fixture.sessions = {'replacement': {'deviceId': key[1]}}
                if fault == 'registration':
                    fixture.registrations += 1
            else:
                self.fail('Unexpected ADB operation')
            events.append(stage)

        def owners(*, ready=False):
            if stage == 'online':
                return '11', '12', b'3'
            if stage == 'stopped':
                return ('', '', None) if fault != 'restart' else ('21', '', None)
            if stage == 'paused':
                return '21', '', None if fault != 'orphan' else b'3'
            return '21', '22', b'4' if fault != 'old-owner' else b'3'

        def call(operation):
            nonlocal stage
            self.assertNotEqual(stage, 'stopped')
            if operation == 'status':
                return copy.deepcopy(status)
            if operation == 'auth-status':
                return auth.copy()
            if operation == 'connect':
                self.assertEqual(stage, 'paused')
                stage = 'connected'
                status.update(generation=8, engineActive=True, phase='Online', resumeRequired=False)
                proxy.progress += 1
                events.append('connected')
                return status.copy()
            self.assertEqual(operation, 'policy-refresh')
            self.assertEqual(fixture.revision, 3)
            fixture.policy_requests += 1
            if fault != 'unsigned':
                fixture.envelopes[(key[0], 3)] = b'three'
            status['policy']['activeRevision'] = 3
            events.append('refresh')

        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, GITHUB_ACTIONS='true', SYN443_CI_AVD='syn443-ci'))
            stack.enter_context(patch.object(driver.time, 'sleep'))
            for name, fn in [('adb', adb), ('call', call), ('_upgrade_owners', owners),
                             ('await_condition', lambda predicate, timeout: self.assertTrue(predicate())),
                             ('exchange_through_proxy', lambda _: events.append('traffic'))]:
                stack.enter_context(patch.object(driver, name, side_effect=fn))
            driver.check_enrolled_force_stop(fixture, proxy, 14, key)
        self.assertEqual(events, ['stopped', 'paused', 'connected', 'refresh', 'traffic'])

    def test_enrolled_stop_defers_provider_and_resumes_once(self):
        self.exercise()

    def test_enrolled_stop_requires_same_binding_explicit_connect_and_fresh_policy(self):
        for fault in ['auth', 'new-device', 'key', 'registration', 'restart', 'orphan', 'old-owner', 'unsigned']:
            with self.subTest(fault=fault), self.assertRaises(AssertionError):
                self.exercise(fault)


class FreshInstallReadinessTest(unittest.TestCase):
    def test_startup_polls_only_reads_and_uses_one_final_signed_out_snapshot(self):
        with patch('run_vpn_process_faults.time.sleep'), patch('run_enrolled_vpn.vpn_stopped', return_value=True), patch('run_enrolled_vpn.call') as invoke:
            invoke.side_effect = [ControlUnavailable(), {'phase': 'SIGNED_OUT'}, {},
                                  {'phase': 'SIGNED_OUT', 'busy': True}, {'phase': 'SIGNED_OUT', 'busy': False}]
            logout(fresh_install=True)
        self.assertEqual([args.args[0] for args in invoke.call_args_list],
                         ['auth-status', 'auth-status', 'auth-cancel', 'auth-status', 'auth-status'])

    def test_lost_cancel_acknowledgement_is_never_replayed(self):
        with patch('run_enrolled_vpn.call') as invoke:
            invoke.side_effect = [{'phase': 'SIGNED_OUT'}, ControlUnavailable()]
            with self.assertRaises(ControlUnavailable):
                logout(fresh_install=True)
        self.assertEqual([args.args[0] for args in invoke.call_args_list], ['auth-status', 'auth-cancel'])


class StoppedControllerRecoveryTest(unittest.TestCase):
    state={'desiredOn':False,'generation':7,'engineActive':False,
           'policy':{'phase':'rolled_back','activeRevision':1}}

    def test_missing_controller_is_recreated_by_the_first_status_request(self):
        live=False
        def request(method):
            nonlocal live
            live=True
            return copy.deepcopy(self.state) if method=='status' else {'busy':False}
        def process(suffix):
            self.assertTrue(live,'PID was checked before requesting provider recreation')
            return 'new-controller' if suffix==':controller' else ''
        with patch('run_enrolled_vpn.call',side_effect=request),patch('run_enrolled_vpn.pid',side_effect=process):
            self.assertTrue(stopped_rollback_recovered('old-controller',7))

    def test_changed_stop_intent_or_new_native_owner_fails_immediately(self):
        for changes,engine in [({'desiredOn':True},''),({'generation':8},''),({},'unexpected-engine')]:
            state=copy.deepcopy(self.state);state.update(changes)
            with patch('run_enrolled_vpn.call',return_value=state),patch('run_enrolled_vpn.pid',return_value=engine):
                with self.assertRaises(AssertionError):stopped_rollback_recovered('old-controller',7)

    def test_uncommitted_or_unknown_runtime_state_cannot_complete_recovery(self):
        for changes in [{'engineActive':None},{'policy':{'phase':'applying'}},{'policy':{'phase':'committed','activeRevision':2}}]:
            state=copy.deepcopy(self.state);state.update(changes)
            def request(method):return state if method=='status' else {'busy':False}
            with patch('run_enrolled_vpn.call',side_effect=request),patch('run_enrolled_vpn.pid',side_effect=lambda suffix:'new-controller' if suffix==':controller' else ''):
                self.assertFalse(stopped_rollback_recovered('old-controller',7))

    def test_management_outage_requires_a_disposable_emulator_before_touching_a_port(self):
        with patch.dict(os.environ, {'GITHUB_ACTIONS': 'false'}), patch('run_enrolled_vpn.adb') as adb:
            with self.assertRaises(ValueError):
                enrolled_management_outage(None, None, 0)
            adb.assert_not_called()

    def test_issuer_outage_requires_new_session_policy_and_same_live_tunnel(self):
        for failure in (None, 'discovery', 'stale', 'no_get', 'no_commit', 'replaced', 'epoch', 'generation'):
            with self.subTest(failure=failure), ExitStack() as stack:
                fixture = SimpleNamespace(telemetry_outage=True, telemetry_receipts=[], issuer_outage=False,
                                          issuer_policy_receipt=None, revision=1, envelopes={},
                                          sessions={'key': {'generation': 4}})
                state = dict(desiredOn=True, phase='Online', engineActive=True, generation=7, networkEpoch=3,
                             policy=dict(phase='committed', activeRevision=1))
                observations = []
                link = b'12: tun0: <POINTOPOINT,UP,LOWER_UP> mtu 1280\n'

                def discovery(current, expected):
                    self.assertIs(current, fixture)
                    self.assertEqual(current.issuer_outage, expected == 503)
                    observations.append(expected)
                    if failure == 'discovery':
                        raise AssertionError('missing issuer failure')

                def arm():
                    self.assertEqual(observations, [503])
                    observations.append('armed')
                    return 'key', 5

                def control(method):
                    nonlocal link
                    if method == 'status':
                        return state
                    self.assertEqual(method, 'policy-refresh')
                    self.assertTrue(fixture.issuer_outage)
                    observations.append('refresh')
                    fixture.sessions['key']['generation'] = 5
                    fixture.revision = 2
                    fixture.issuer_policy_receipt = ('key', 4 if failure == 'stale' else 5)
                    if failure != 'no_get':
                        fixture.envelopes[('key', 2)] = 'signed'
                    if failure != 'no_commit':
                        state['policy']['activeRevision'] = 2
                    if failure == 'replaced':
                        link = link.replace(b'12:', b'13:')
                    if failure == 'epoch':
                        state['networkEpoch'] += 1
                    if failure == 'generation':
                        state['generation'] += 1

                def wait(predicate, timeout):
                    self.assertFalse(predicate())
                    if not predicate():
                        raise AssertionError('missing device renewal')

                fixture.arm_issuer_refresh = arm
                stack.enter_context(patch.object(driver, '_issuer_discovery', side_effect=discovery))
                stack.enter_context(patch.object(driver, 'call', side_effect=control))
                stack.enter_context(patch.object(driver, 'adb', side_effect=lambda *args, **kwargs: link))
                stack.enter_context(patch.object(driver, 'await_condition', side_effect=wait))
                stack.enter_context(patch.object(driver, 'exchange_through_proxy',
                                                 side_effect=lambda proxy: observations.append('traffic')))
                if failure is None:
                    driver.enrolled_issuer_outage(fixture, object())
                    self.assertEqual(observations, [503, 'armed', 'traffic', 'refresh', 'traffic', 503, 200])
                else:
                    with self.assertRaises(AssertionError):
                        driver.enrolled_issuer_outage(fixture, object())
                self.assertFalse(fixture.issuer_outage)

    def test_issuer_tunnel_requires_one_active_kernel_interface(self):
        state = dict(desiredOn=True, phase='Online', engineActive=True, generation=7, networkEpoch=3,
                     policy=dict(phase='committed', activeRevision=1))
        up = b'42: tun0: <POINTOPOINT,UP,LOWER_UP> mtu 1280\n'
        with patch.object(driver, 'call', return_value=state), patch.object(driver, 'adb') as links:
            for invalid in (b'', up + up, up.replace(b',UP,', b','), up.replace(b'tun0', b'eth0')):
                links.return_value = invalid
                with self.assertRaises(AssertionError):
                    driver._issuer_tunnel(1)
            links.return_value = up
            self.assertEqual(driver._issuer_tunnel(1), (7, 3, (b'42', b'tun0')))
            links.assert_called_with('shell', 'ip', 'link', timeout=8)
            links.side_effect = PermissionError('denied')
            with self.assertRaises(PermissionError):
                driver._issuer_tunnel(1)

    def test_queue_pressure_requires_rejected_full_batch_and_an_exact_observation_after_stop(self):
        from unittest.mock import call
        witness = b'INSTRUMENTATION_RESULT: outageQueue=bounded_with_loss\nINSTRUMENTATION_CODE: -1\n'
        fixture = SimpleNamespace(telemetry_outage=True, rejected_batch_sizes=[32], telemetry_receipts=[])
        with patch('run_enrolled_vpn.call') as stop, patch('run_enrolled_vpn.await_condition') as wait, \
                patch('run_enrolled_vpn.adb', return_value=witness) as reader:
            wait.side_effect = lambda predicate: stop.assert_called_once_with('disconnect')
            verify_outage_queue(fixture)
            self.assertEqual(reader.call_args, call('shell', 'am', 'instrument', '-w', '-e',
                'verifyOutageQueue', 'true', PACKAGE + '.test/io.syn443.android.EnrollmentDriver', timeout=45))
            wait.assert_called_once()
        for invalid in [b'', witness + witness, witness.replace(b'bounded_with_loss', b'failed'),
                        witness.replace(b'-1', b'0'), witness + b'INSTRUMENTATION_FAILED: private\n']:
            with self.subTest(invalid=invalid), patch('run_enrolled_vpn.call'), \
                    patch('run_enrolled_vpn.await_condition'), patch('run_enrolled_vpn.adb', return_value=invalid):
                with self.assertRaisesRegex(AssertionError, '^Missing bounded outage queue evidence$'):
                    verify_outage_queue(fixture)
        for sizes, receipts in [([], []), ([31], []), ([32], [1]), ([32, 33], []), ([32]*17, [])]:
            fixture.rejected_batch_sizes, fixture.telemetry_receipts = sizes, receipts
            with patch('run_enrolled_vpn.call') as stop, patch('run_enrolled_vpn.adb') as reader:
                with self.assertRaises(AssertionError):
                    verify_outage_queue(fixture)
                reader.assert_not_called()
                stop.assert_not_called()

    def test_management_port_is_restored_if_the_app_does_not_observe_a_refusal(self):
        from unittest.mock import call
        port = 'tcp:10001'
        fixture = SimpleNamespace(server=SimpleNamespace(server_port=10001), telemetry_enabled=True,
                                  issuer='https://127.0.0.1:10001/realms/test', origin='https://127.0.0.1:10001',
                                  sessions={'key': {'deviceId': 'device'}}, registrations=1)
        proxy = SimpleNamespace(server_address=('127.0.0.1', 10002))
        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {'GITHUB_ACTIONS': 'true', 'SYN443_CI_AVD': 'syn443-ci'}))
            adb = stack.enter_context(patch('run_enrolled_vpn.adb', side_effect=[
                b"syn443-ci\nOK", b"emulator tcp:10001 tcp:10001", b"", b"emulator tcp:10002 tcp:10002", b""]))
            stack.enter_context(patch('run_enrolled_vpn.exchange_through_proxy'))
            issuer = stack.enter_context(patch('run_enrolled_vpn.enrolled_issuer_outage'))
            stack.enter_context(patch('run_enrolled_vpn.pid', return_value='original'))
            control = stack.enter_context(patch('run_enrolled_vpn.call', return_value={'generation': 1}))
            stack.enter_context(patch('run_enrolled_vpn.committed_online', return_value=True))
            stack.enter_context(patch('run_enrolled_vpn.subprocess.run',
                                      return_value=SimpleNamespace(returncode=0, stdout=b'', stderr=b'')))
            with self.assertRaises(AssertionError):
                enrolled_management_outage(fixture, proxy, 1)
            self.assertEqual([call('reverse', '--remove', port), call('reverse', '--list'),
                              call('reverse', port, port)], adb.call_args_list[-3:])
            issuer.assert_called_once_with(fixture, proxy)
            self.assertEqual([call('status'), call('auth-status'), call('status')], control.call_args_list)

    def test_failure_diagnostics_never_copy_untrusted_or_private_fields(self):
        import json
        state=copy.deepcopy(self.state)
        state.update(token='synthetic-secret',netbird={'peers':['private-fixture']},error='synthetic-secret')
        state['policy'].update(phase='synthetic-secret',reason='private-reason',activeRevision='synthetic-secret',target='synthetic-secret')
        with patch('run_enrolled_vpn.call',side_effect=lambda method:state if method=='status' else {'busy':False,'token':'synthetic-secret'}),patch('run_enrolled_vpn.pid',return_value=''):
            result=failure_summary()
        self.assertEqual('unknown',result['policy']['phase'])
        self.assertNotIn('activeRevision',result['policy'])
        self.assertNotIn('reason',result['policy'])
        state['policy']['reason']='activation_deadline'
        with patch('run_enrolled_vpn.call',return_value=state),patch('run_enrolled_vpn.pid',return_value=''):
            self.assertEqual('activation_deadline',failure_summary()['policy']['reason'])
        self.assertNotIn('synthetic-secret',json.dumps(result))
        self.assertNotIn('private-fixture',json.dumps(result))


class ChatDeliveryDriverTest(unittest.TestCase):
    def test_interruption_requires_stable_vpn_ownership_and_a_new_network(self):
        for fault in ('none', 'controller', 'engine', 'policy', 'epoch', 'progress', 'budget',
                      'intent', 'duplicate', 'registration', 'attachment', 'history', 'session', 'poll'):
            with self.subTest(fault=fault):
                self.simulate(fault)

    def test_chat_return_needs_two_consecutive_ready_reads_in_one_epoch(self):
        for observations in (('unvalidated', 'ready', 'ready'), ('ready', 'new_epoch', 'ready'),
                             ('ready', 'unavailable', 'ready', 'ready'),
                             ('ready', 'failed_check', 'ready', 'ready')):
            with self.subTest(observations=observations):
                self.simulate('none', observations)

    def test_chat_return_rejects_unconfirmed_wifi_and_stale_or_foreign_checks_before_payload(self):
        for last, reason in (
                ('new_epoch', 'waiting_for_confirmation'), ('unavailable', 'control_unavailable'),
                ('recovering', 'not_committed_online'), ('cellular', 'no_wifi'),
                ('unvalidated', 'unvalidated_wifi'), ('no_address', 'incomplete_ipv4'),
                ('no_default', 'incomplete_ipv4'), ('no_health', 'no_current_check'),
                ('not_current', 'no_current_check'), ('negative_age', 'stale_check'),
                ('expired', 'stale_check'), ('wrong_epoch', 'wrong_check_owner'),
                ('wrong_intent', 'wrong_check_owner'), ('wrong_policy', 'wrong_check_owner'),
                ('empty_checks', 'check_not_passed'), ('failed_check', 'check_not_passed')):
            with self.subTest(last=last):
                self.simulate('none', ('ready', last), timeout_reason=reason)

    def test_chat_return_never_polls_past_multiple_process_owners(self):
        for process in ('engine', 'controller'):
            with self.subTest(process=process):
                self.simulate('ambiguous_' + process, ('ready',) * 3)

    def test_chat_return_does_not_retry_failed_payload_or_restore_chat(self):
        self.simulate('payload')

    def test_chat_return_rechecks_epoch_and_health_immediately_after_payload(self):
        for fault in ('post_epoch', 'post_check', 'post_unavailable'):
            with self.subTest(fault=fault):
                self.simulate(fault)

    def simulate(self, fault, observations=('ready', 'ready'), *, timeout_reason=None):
        wifi = dict(transport='WIFI', androidValidated=True, ipv4Address=True, ipv4Default=True)
        state = {'generation': 1, 'desiredOn': True, 'configRevision': 4, 'networkEpoch': 20,
                 'physicalLink': wifi, 'phase': 'Online', 'engineActive': True,
                 'policy': {'activationGeneration': 2, 'phase': 'committed', 'activeRevision': 1}}
        surface = ['main']
        radio = [True]
        delivered = []
        restored = []
        reads = []
        post_reads = []
        payload_error = AssertionError('payload failed')
        proxy = SimpleNamespace(progress=10)
        session = {'deviceId': 'synthetic'}
        scenario = SimpleNamespace(requests=4, dropped=driver.threading.Event(), history=driver.threading.Event())
        fixture = SimpleNamespace(chat_recovery=scenario, registrations=1, sessions={'fixture': session})

        def call(method):
            if method == 'auth-status':
                return {'generation': 3}
            self.assertEqual(method, 'status')
            current = copy.deepcopy(state)
            if 'internetChecks' not in current or restored:
                return current
            if len(delivered) == 2:
                post_reads.append(True)
                if fault == 'post_unavailable':
                    raise ControlUnavailable('private-fixture')
                return current
            step = observations[len(reads)]
            reads.append(step)
            link = current['physicalLink']
            health = current['internetChecks']
            batch = health['lastBatch']
            if step == 'new_epoch':
                current['networkEpoch'] = state['networkEpoch'] = 23
                batch['networkEpoch'] = state['internetChecks']['lastBatch']['networkEpoch'] = 23
            elif step == 'unavailable':
                raise ControlUnavailable('private-fixture')
            elif step == 'recovering':
                current['phase'] = 'Recovering'
            elif step == 'cellular':
                link['transport'] = 'CELLULAR'
            elif step == 'unvalidated':
                link['androidValidated'] = False
            elif step == 'no_address':
                del link['ipv4Address']
            elif step == 'no_default':
                link['ipv4Default'] = False
            elif step == 'no_health':
                del current['internetChecks']
            elif step == 'not_current':
                health['current'] = False
            elif step in ('negative_age', 'expired'):
                health['ageMs'] = -1 if step == 'negative_age' else 30_001
            elif step == 'wrong_epoch':
                batch['networkEpoch'] -= 1
            elif step == 'wrong_intent':
                batch['intentGeneration'] += 1
            elif step == 'wrong_policy':
                batch['activationGeneration'] += 1
            elif step == 'empty_checks':
                batch['checks'].clear()
            elif step == 'failed_check':
                batch['checks'].append(dict(outcome='FAIL', failure='private-fixture'))
            else:
                self.assertEqual('ready', step)
            return current

        def adb(*args):
            if args[1:4] == ('cmd', 'connectivity', 'airplane-mode'):
                return b'enabled'
            if args[1:3] == ('svc', 'wifi'):
                radio[0] = args[-1] == 'enable'
                if not radio[0]:
                    self.assertEqual('home', surface[0])
                    self.assertTrue(scenario.dropped.is_set())
                    state.update(phase='NoNetwork', reason='network_unavailable', physicalLink=None, networkEpoch=21)
                    if fault == 'intent':
                        state['generation'] += 1
                    if fault == 'budget':
                        state['heavyWallMs'] = [42]
                else:
                    state.update(phase='Online', physicalLink=wifi, networkEpoch=21 if fault == 'epoch' else 22)
                    # Both observations can refer to the very same successful batch.
                    batch = dict(networkEpoch=state['networkEpoch'], intentGeneration=1, activationGeneration=2,
                                 sampledElapsedMs=500, checks=[dict(outcome='PASS')])
                    state['internetChecks'] = dict(current=True, ageMs=100, lastBatch=batch)
                    if fault == 'policy':
                        state['policy']['activationGeneration'] += 1
                    if fault != 'progress':
                        proxy.progress += 1
                return
            if args[1:3] == ('am', 'start'):
                self.assertEqual([True], restored)
                surface[0] = 'main'
                return
            self.assertEqual(('input', 'keyevent'), args[1:3])
            surface[0] = {'KEYCODE_HOME': 'home', 'KEYCODE_BACK': 'main'}[args[-1]]

        def show():
            self.assertEqual('main', surface[0])
            surface[0] = 'chat'
            if restored:
                scenario.history.set()
            else:
                scenario.dropped.set()

        def restore():
            self.assertEqual(['Online', 'Online'], delivered)
            self.assertEqual([True], post_reads)
            self.assertTrue(radio[0])
            self.assertEqual('home', surface[0])
            restored.append(True)
            if fault == 'registration':
                fixture.registrations = 2
            if fault == 'session':
                session['deviceId'] = 'another'

        def pid(suffix):
            if fault == 'ambiguous_' + suffix[1:] and len(reads) == 1:
                raise ControlUnavailable('private-fixture')
            return 'rotated' if fault == suffix[1:] and not radio[0] else suffix

        def verify():
            self.assertNotIn(fault, ('duplicate', 'attachment'))

        scenario.restore, scenario.verify = restore, verify
        def wait(seconds):
            self.assertGreater(seconds, 10)
            if fault == 'poll':
                scenario.requests += 1

        def poll(predicate, timeout):
            for _ in range(len(observations) if timeout == 90 else 1):
                try:
                    if predicate():
                        return
                except ControlUnavailable:
                    pass
            raise driver.RecoveryTimeout('fixture deadline')

        def exchange(_):
            delivered.append(state['phase'])
            if len(delivered) == 2:
                self.assertEqual(list(observations), reads)
                if fault == 'payload':
                    raise payload_error
                if fault == 'post_epoch':
                    state['networkEpoch'] = state['internetChecks']['lastBatch']['networkEpoch'] = 23
                if fault == 'post_check':
                    state['internetChecks']['current'] = False

        def surface_now():
            if len(delivered) == 2 and not restored:
                self.assertEqual([True], post_reads)
            return surface[0]

        with patch.multiple(driver, time=SimpleNamespace(sleep=wait), _require_diagnostic_avd=lambda: None,
                            adb=adb, call=call, pid=pid,
                            _chat_surface=surface_now, _show_chat=show, _chat_received=lambda: fault != 'history',
                            await_condition=poll, exchange_through_proxy=exchange):
            if timeout_reason:
                with self.assertRaises(driver.RecoveryTimeout) as error:
                    driver.enrolled_chat_recovery(fixture, proxy, 3)
                self.assertEqual('Chat Wi-Fi recovery timed out: ' + timeout_reason, str(error.exception))
                self.assertEqual(['Online'], delivered)
                self.assertFalse(restored)
            elif fault == 'payload':
                with self.assertRaises(AssertionError) as error:
                    driver.enrolled_chat_recovery(fixture, proxy, 3)
                self.assertIs(payload_error, error.exception)
                self.assertEqual(['Online', 'Online'], delivered)
                self.assertFalse(restored)
            elif fault.startswith('ambiguous_'):
                with self.assertRaises(AssertionError) as error:
                    driver.enrolled_chat_recovery(fixture, proxy, 3)
                self.assertEqual('Chat Wi-Fi recovery failed: ambiguous_process_owner', str(error.exception))
                self.assertEqual(['ready'], reads)
                self.assertEqual(['Online'], delivered)
                self.assertFalse(restored)
            elif fault.startswith('post_'):
                with self.assertRaises(AssertionError) as error:
                    driver.enrolled_chat_recovery(fixture, proxy, 3)
                reason = {'post_epoch': 'epoch_changed', 'post_check': 'no_current_check',
                          'post_unavailable': 'control_unavailable'}[fault]
                self.assertEqual('Chat Wi-Fi recovery failed: ' + reason, str(error.exception))
                self.assertEqual([True], post_reads)
                self.assertEqual(['Online', 'Online'], delivered)
                self.assertFalse(restored)
            elif fault == 'none':
                driver.enrolled_chat_recovery(fixture, proxy, 3)
                self.assertEqual(['Online'] * 3, delivered)
                self.assertEqual('main', surface[0])
            else:
                with self.assertRaises(AssertionError):
                    driver.enrolled_chat_recovery(fixture, proxy, 3)
                if fault in ('controller', 'engine', 'policy', 'epoch', 'progress', 'budget', 'intent', 'poll'):
                    self.assertEqual(['Online'], delivered)
                    self.assertFalse(restored)
            self.assertTrue(radio[0])

    def test_enrolled_chat_requires_the_exact_outcome(self):
        import ast
        root = driver.Path(driver.__file__).parent
        source = ast.parse((root / 'check_test_evidence.py').read_text(encoding='utf-8'))
        required = ('io.syn443.android.EnrolledVpn', 'enrolledChatRestoresMissingPartAcrossWifiLossWithoutRestartingVpn')
        check, = [node for node in source.body if isinstance(node, ast.If) and
                  any(isinstance(item, ast.Assert) and required[1] in ast.unparse(item) for item in node.body)]
        code = compile(ast.Module(body=[check], type_ignores=[]), '<chat-evidence>', 'exec')
        exec(code, dict(mode='emulator', identities=[required]))
        for cases in ([], [('other', required[1])], [(required[0], 'other')]):
            with self.assertRaisesRegex(AssertionError, 'Missing interrupted chat delivery outcome'):
                exec(code, dict(mode='emulator', identities=cases))
        suite = ast.parse((root / 'run_enrolled_vpn.py').read_text(encoding='utf-8'))
        plans = [ast.literal_eval(n.value) for n in ast.walk(suite) if isinstance(n, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == 'names' for t in n.targets)
                 and isinstance(n.value, ast.List)]
        self.assertEqual(1, sum(plan.count(required[1]) for plan in plans))
