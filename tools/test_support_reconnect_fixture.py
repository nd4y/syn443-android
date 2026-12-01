"""Pure closed-fixture tests; real signatures/TLS/DPoP and UI run only in hosted E2E."""
import ast
import base64
import copy
from email.message import Message
from pathlib import Path
import re
import unittest

from support_reconnect_fixture import ACTION, OFFER_PATH, RESULT_PATH, SupportReconnectScenario, canonical, digest


class SyntheticPublisher:
    def __init__(self):
        self.calls = []

    def signed_document(self, header, payload):
        self.calls.append((copy.deepcopy(header), copy.deepcopy(payload)))
        encode = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b'=').decode()
        # Shape only; the actual enrolled server uses the existing ES256 Publisher.
        return encode(canonical(header))+'.'+encode(canonical(payload))+'.'+encode(bytes(64))


class SupportReconnectFixtureTest(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000_000
        self.publisher = SyntheticPublisher()
        self.fixture = SupportReconnectScenario(self.publisher, lambda: self.now)
        self.session = dict(deviceId='synthetic-reconnect-device', generation=0, accessUntilMs=self.now+590_000)
        self.thumb = digest(b'synthetic-reconnect-key')
        self.headers = Message()
        self.headers['Content-Type'] = 'application/json'

    def request(self, path, body, *, headers=None, thumb=None, session=None, method='POST'):
        return self.fixture.request(method, path, self.headers if headers is None else headers, body,
                                    self.thumb if thumb is None else thumb, self.session if session is None else session)

    def offer(self):
        status, reply, _ = self.request(OFFER_PATH, b'{}')
        self.assertEqual(200, status)
        return reply

    def result(self, disposition='acknowledged'):
        if self.fixture.command is None:
            self.offer()
        return dict(schemaVersion=1, action=ACTION, commandId=self.fixture.command['commandId'],
                    requestHash=digest(canonical(self.fixture.command)), permitHash=digest(self.fixture.permit.encode()),
                    disposition=disposition)

    def test_informational_offer_and_explicit_relookup_retain_one_original_command_and_signature(self):
        original = copy.deepcopy(self.offer())
        self.now += 1000
        self.assertEqual(original, self.offer())
        self.assertEqual(1, len(self.publisher.calls))
        header, payload = self.publisher.calls[0]
        self.assertEqual({'alg':'ES256', 'kid':'test-root', 'typ':'syn443-support-reconnect+jws'}, header)
        self.assertEqual(('syn443-support-reconnect', ACTION), (payload['audience'], payload['scope']))
        command = original['command']
        self.assertEqual({'schemaVersion', 'action', 'commandId', 'targetDevice', 'keyThumbprint', 'authorizationBinding',
                          'securityEpoch', 'revocationFloor', 'requestedAtMs', 'expiresAtMs'}, set(command))
        self.assertEqual((self.session['deviceId'], self.thumb), (command['targetDevice'], command['keyThumbprint']))
        self.assertEqual((1, 1, 300_000), (command['securityEpoch'], command['revocationFloor'],
                                        command['expiresAtMs']-command['requestedAtMs']))
        self.assertEqual(digest(canonical(command)), payload['requestHash'])
        self.assertEqual((2, 0), (self.fixture.offer_requests, self.fixture.result_requests))
        self.assertIsNone(self.fixture.receipt)
        self.assertIsNone(self.fixture.original_result)

    def test_closed_acknowledgement_correlates_exact_bytes_and_retries_the_original_receipt(self):
        result = self.result()
        body = canonical(result)
        status, receipt, _ = self.request(RESULT_PATH, body)
        self.assertEqual(200, status)
        self.assertEqual({'schemaVersion', 'action', 'commandId', 'requestHash', 'state', 'resultHash', 'acceptedAtMs'}, set(receipt))
        self.assertEqual((1, ACTION, result['commandId'], result['requestHash'], 'acknowledged', digest(body), self.now),
                         tuple(receipt[name] for name in ('schemaVersion','action','commandId','requestHash','state','resultHash','acceptedAtMs')))
        self.assertEqual(body, self.fixture.original_result)
        self.now += 1000
        self.assertEqual(receipt, self.request(RESULT_PATH, body)[1])
        self.assertEqual(2, self.fixture.result_requests)
        with self.assertRaises(AssertionError):
            self.request(RESULT_PATH, canonical(dict(result, disposition='dismissed')))
        with self.assertRaises(AssertionError):
            self.offer()

    def test_explicit_dismissal_is_a_closed_response_without_any_runtime_parameters(self):
        result = self.result('dismissed')
        receipt = self.request(RESULT_PATH, canonical(result))[1]
        self.assertEqual(('dismissed', ACTION), (receipt['state'], receipt['action']))
        self.assertEqual(1, self.fixture.result_requests)

    def test_unknown_duplicate_noncanonical_and_foreign_dispositions_cannot_settle(self):
        result = self.result()
        for name, value in (('action', 'runtime.status.v1'), ('disposition', 'reconnect'), ('schemaVersion', True),
                            ('commandId', digest(b'foreign-command')), ('requestHash', digest(b'foreign-command')),
                            ('permitHash', digest(b'foreign-permit')), ('desiredOn', True), ('text', 'untrusted')):
            with self.assertRaises(AssertionError):
                self.request(RESULT_PATH, canonical(dict(result, **{name:value})))
        for raw in (canonical(result)+b' ', b'{"schemaVersion":1,'+canonical(result)[1:], b'x'*1025):
            with self.assertRaises(AssertionError):
                self.request(RESULT_PATH, raw)
        for field in result:
            changed = dict(result)
            changed.pop(field)
            with self.assertRaises(AssertionError):
                self.request(RESULT_PATH, canonical(changed))
        self.assertIsNone(self.fixture.receipt)
        self.assertEqual(0, self.fixture.result_requests)

    def test_expired_permit_changed_session_and_foreign_key_cannot_lookup_or_settle(self):
        body = canonical(self.result())
        for path, raw in ((OFFER_PATH, b'{}'), (RESULT_PATH, body)):
            for session in (dict(self.session, deviceId='another-synthetic-device'), dict(self.session, generation=1),
                            dict(self.session, accessUntilMs=self.now)):
                with self.assertRaises(AssertionError):
                    self.request(path, raw, session=session)
            with self.assertRaises(AssertionError):
                self.request(path, raw, thumb=digest(b'foreign-key'))
        self.now = self.fixture.command['expiresAtMs']
        for path, raw in ((OFFER_PATH, b'{}'), (RESULT_PATH, body)):
            with self.assertRaises(AssertionError):
                self.request(path, raw)
        self.assertEqual((1, 0), (self.fixture.offer_requests, self.fixture.result_requests))

    def test_offer_requires_exact_empty_bounded_post_and_closed_headers(self):
        for raw in (b'{ }', b'{} ', b'{"text":"untrusted"}', b'x'*1025):
            with self.assertRaises(AssertionError):
                self.request(OFFER_PATH, raw)
        for name, value in (('Origin', 'https://synthetic.example'), ('Content-Type', 'application/json')):
            headers = Message()
            headers['Content-Type'] = 'application/json'
            headers[name] = value
            with self.assertRaises(AssertionError):
                self.request(OFFER_PATH, b'{}', headers=headers)
        with self.assertRaises(AssertionError):
            self.request(OFFER_PATH, b'{}', method='GET')
        self.assertEqual(0, self.fixture.offer_requests)

    def test_exact_enrolled_gate_and_fixture_paths_match_the_fixed_client_contract(self):
        root = Path(__file__).resolve().parent.parent
        source = (root/'core/identity/src/main/kotlin/io/syn443/identity/SupportReconnectDelivery.kt').read_text(encoding='utf-8')
        for name, value in (('OFFER_PATH', OFFER_PATH), ('RESULT_PATH', RESULT_PATH), ('ACTION', ACTION)):
            self.assertEqual([value], re.findall(r'const val '+name+r' = "([^"]+)"', source))
        tree = ast.parse((root/'tools/check_test_evidence.py').read_text(encoding='utf-8'))
        assignment, = [node for node in tree.body if isinstance(node, ast.Assign) and
                       any(isinstance(name, ast.Name) and name.id == 'SUPPORT_RECONNECT_ENROLLED_REQUIRED' for name in node.targets)]
        required = ast.literal_eval(assignment.value)
        self.assertEqual(('io.syn443.android.EnrolledVpn',
                          'enrolledReconnectSuggestionDismissesPassivelyThenAcknowledgesOnceWhileOff'), required)
        gate, = [node for node in tree.body if isinstance(node, ast.If) and ast.unparse(node.test) == "mode == 'emulator'" and
                 any(isinstance(statement, ast.Assert) and 'SUPPORT_RECONNECT_ENROLLED_REQUIRED' in ast.unparse(statement)
                     for statement in node.body)]
        code = compile(ast.fix_missing_locations(ast.Module(body=[gate], type_ignores=[])), '<closed-enrolled-reconnect-gate>', 'exec')
        def check(identities):
            exec(code, dict(mode='emulator', identities=identities, SUPPORT_RECONNECT_ENROLLED_REQUIRED=required))
        check([required])
        for identities in ([], [('foreign.EnrolledVpn', required[1])], [(required[0], 'renamedSyntheticCase')]):
            with self.assertRaises(AssertionError):
                check(identities)
        driver = ast.parse((root/'tools/run_enrolled_vpn.py').read_text(encoding='utf-8'))
        self.assertEqual(1, sum(isinstance(node, ast.FunctionDef) and node.name == 'enrolled_support_reconnect' for node in driver.body))
        inventories = [ast.literal_eval(node.value) for node in ast.walk(driver) if isinstance(node, ast.Assign) and
                       any(isinstance(name, ast.Name) and name.id == 'names' for name in node.targets) and isinstance(node.value, ast.List)]
        self.assertEqual(1, sum(values.count(required[1]) for values in inventories))


if __name__ == '__main__':
    unittest.main()
