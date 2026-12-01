"""Pure tests of the enrolled status scenario; real signatures/TLS run in hosted E2E."""
import base64
import ast
import copy
from email.message import Message
from pathlib import Path
import unittest

from support_status_fixture import OFFER_PATH, RESULT_PATH, SupportStatusScenario, canonical, digest


class SyntheticPublisher:
    def signed_document(self, header, payload):
        self.header, self.payload = copy.deepcopy(header), copy.deepcopy(payload)
        encode = lambda value: base64.urlsafe_b64encode(value).rstrip(b'=').decode()
        # A deterministic shape-only signature, never a trusted crypto fixture.
        return encode(canonical(header))+'.'+encode(canonical(payload))+'.'+encode(bytes(64))


class SupportStatusFixtureTest(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000_000
        self.publisher = SyntheticPublisher()
        self.fixture = SupportStatusScenario(self.publisher, lambda: self.now)
        self.session = dict(deviceId='synthetic-status-device', generation=0, accessUntilMs=self.now+590_000)
        self.thumb = digest(b'synthetic-status-key')
        self.headers = Message()
        self.headers['Content-Type'] = 'application/json'

    def request(self, path, raw, *, headers=None, thumb=None, session=None):
        return self.fixture.request('POST', path, self.headers if headers is None else headers, raw,
                                    self.thumb if thumb is None else thumb, self.session if session is None else session)

    def offer(self):
        status, reply, _ = self.request(OFFER_PATH, b'{}')
        self.assertEqual(200, status)
        return reply

    def result(self):
        if self.fixture.command is None:
            self.offer()
        return dict(schemaVersion=1, action='runtime.status.v1', commandId=self.fixture.command['commandId'],
                    requestHash=digest(canonical(self.fixture.command)), permitHash=digest(self.fixture.permit.encode()),
                    capturedAfterMs=self.now-1000, capturedBeforeMs=self.now+1000,
                    snapshot=dict(build=123, phase='off', policyRevision=0, engineKnown=True,
                                  engineActive=False, network='wifi'))

    def test_offer_signs_only_closed_bound_command_without_collecting_status(self):
        reply = self.offer()
        self.assertEqual({'command', 'permit'}, set(reply))
        command = reply['command']
        self.assertEqual({'schemaVersion', 'action', 'commandId', 'targetDevice', 'keyThumbprint',
                          'authorizationBinding', 'securityEpoch', 'revocationFloor', 'requestedAtMs', 'expiresAtMs'}, set(command))
        self.assertEqual((self.session['deviceId'], self.thumb), (command['targetDevice'], command['keyThumbprint']))
        self.assertEqual(300_000, command['expiresAtMs']-command['requestedAtMs'])
        self.assertEqual({'alg':'ES256', 'kid':'test-root', 'typ':'syn443-support-status+jws'}, self.publisher.header)
        self.assertEqual(digest(canonical(command)), self.publisher.payload['requestHash'])
        self.assertEqual('runtime.status.v1', self.publisher.payload['scope'])
        self.assertEqual('syn443-support-status', self.publisher.payload['audience'])
        self.assertIsNone(self.fixture.snapshot)
        self.assertIsNone(self.fixture.receipt)
        self.assertEqual((1, 0), (self.fixture.offer_requests, self.fixture.result_requests))
        with self.assertRaises(AssertionError):
            self.offer()

    def test_result_matches_preview_and_correlates_one_exact_historical_receipt(self):
        result = self.result()
        body = canonical(result)
        status, receipt, _ = self.request(RESULT_PATH, body)
        self.assertEqual((200, 'completed', digest(body)), (status, receipt['state'], receipt['resultHash']))
        self.assertEqual((result['commandId'], result['requestHash']), (receipt['commandId'], receipt['requestHash']))
        self.assertEqual(result['snapshot'], self.fixture.snapshot)
        self.assertEqual(body, self.fixture.original_result)
        self.now += 1000
        self.assertEqual(receipt, self.request(RESULT_PATH, body)[1])
        self.assertEqual(2, self.fixture.result_requests)

    def test_result_rejects_foreign_binding_hashes_and_changed_retry(self):
        original = self.result()
        for field in ('commandId', 'requestHash', 'permitHash'):
            changed = copy.deepcopy(original)
            changed[field] = digest(b'other-synthetic-correlation')
            with self.assertRaises(AssertionError):
                self.request(RESULT_PATH, canonical(changed))
        for session in (dict(self.session, deviceId='another-synthetic-device'), dict(self.session, generation=1)):
            with self.assertRaises(AssertionError):
                self.request(RESULT_PATH, canonical(original), session=session)
        with self.assertRaises(AssertionError):
            self.request(RESULT_PATH, canonical(original), thumb=digest(b'foreign-key'))
        self.request(RESULT_PATH, canonical(original))
        original['snapshot']['build'] += 1
        with self.assertRaises(AssertionError):
            self.request(RESULT_PATH, canonical(original))
        self.assertEqual(1, self.fixture.result_requests)

    def test_endpoint_rejects_nonempty_offer_origin_duplicate_headers_and_oversize(self):
        for raw in (b'{"unexpected":1}', b'{ }', b'{} ', b'x'*1025):
            with self.assertRaises(AssertionError):
                self.request(OFFER_PATH, raw)
        for name, value in (('Origin', 'https://synthetic.example'), ('Content-Type', 'application/json')):
            headers = Message()
            headers['Content-Type'] = 'application/json'
            headers[name] = value
            with self.assertRaises(AssertionError):
                self.request(OFFER_PATH, b'{}', headers=headers)
        self.assertEqual(0, self.fixture.offer_requests)

    def test_result_rejects_expiry_duplicate_fields_and_false_off_projection(self):
        result = self.result()
        for field, value in (('phase', 'online'), ('policyRevision', True), ('engineKnown', False),
                             ('engineActive', True), ('network', 'unknown'), ('build', True)):
            changed = copy.deepcopy(result)
            changed['snapshot'][field] = value
            with self.assertRaises(AssertionError):
                self.request(RESULT_PATH, canonical(changed))
        for field, value in (('capturedAfterMs', True), ('capturedBeforeMs', self.now+50_001)):
            changed = copy.deepcopy(result)
            changed[field] = value
            with self.assertRaises(AssertionError):
                self.request(RESULT_PATH, canonical(changed))
        with self.assertRaises(AssertionError):
            self.request(RESULT_PATH, b'{"schemaVersion":1,'+canonical(result)[1:])
        self.now = self.fixture.command['expiresAtMs']
        with self.assertRaises(AssertionError):
            self.request(RESULT_PATH, canonical(result))
        self.assertIsNone(self.fixture.receipt)
        self.assertEqual(0, self.fixture.result_requests)

    def test_hosted_gate_requires_the_exact_enrolled_ui_identity(self):
        root = Path(__file__).resolve().parent
        tree = ast.parse((root/'check_test_evidence.py').read_text(encoding='utf-8'))
        assignment, = [node for node in tree.body if isinstance(node, ast.Assign) and
                       any(isinstance(name, ast.Name) and name.id == 'SUPPORT_STATUS_ENROLLED_REQUIRED'
                           for name in node.targets)]
        required = ast.literal_eval(assignment.value)
        self.assertEqual(('io.syn443.android.EnrolledVpn',
                          'enrolledSupportStatusRequiresPreviewThenSendsOneCorrelatedReceipt'), required)
        gate, = [node for node in tree.body if isinstance(node, ast.If) and
                 ast.unparse(node.test) == "mode == 'emulator'" and
                 any(isinstance(statement, ast.Assert) and 'SUPPORT_STATUS_ENROLLED_REQUIRED' in ast.unparse(statement)
                     for statement in node.body)]
        code = compile(ast.fix_missing_locations(ast.Module(body=[gate], type_ignores=[])), '<synthetic-evidence-gate>', 'exec')
        exec(code, dict(mode='emulator', identities=[required], SUPPORT_STATUS_ENROLLED_REQUIRED=required))
        for identities in ([], [('foreign.EnrolledVpn', required[1])], [(required[0], 'renamedSyntheticCase')]):
            with self.assertRaises(AssertionError):
                exec(code, dict(mode='emulator', identities=identities, SUPPORT_STATUS_ENROLLED_REQUIRED=required))
        driver = ast.parse((root/'run_enrolled_vpn.py').read_text(encoding='utf-8'))
        self.assertEqual(1, sum(isinstance(node, ast.FunctionDef) and node.name == 'enrolled_support_status'
                                for node in driver.body))
        inventories = [ast.literal_eval(node.value) for node in ast.walk(driver)
                       if isinstance(node, ast.Assign) and any(isinstance(name, ast.Name) and name.id == 'names'
                                                              for name in node.targets) and isinstance(node.value, ast.List)]
        self.assertEqual(1, sum(values.count(required[1]) for values in inventories))


if __name__ == '__main__':
    unittest.main()
