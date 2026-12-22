"""Exercise the enrolled handler entirely in memory. No keys, sockets or real chat data."""
import base64
from email.message import Message
import hashlib
import io
import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from chat_recovery_fixture import ChatRecoveryScenario, CONVERSATION, PART_LIMIT, UPLOAD
from enrollment_fixture import Fixture, Handler, canonical


# Keep these bytes independent of the server constants: this is the Android seed.
DATA = bytes(i % 251 for i in range(256 * 1024 + 73))
BEGIN = dict(conversation=CONVERSATION, clientId='d'*32, name='fixture.bin',
             mime='application/octet-stream', kind='file', size=len(DATA), sha256=hashlib.sha256(DATA).hexdigest())
SEND = dict(conversation=CONVERSATION, clientId='e'*32, text='synthetic', attachments=[UPLOAD])
HISTORY = dict(conversation=CONVERSATION, before=0, after=0)


def part(index):
    chunk = DATA[index * 262144:(index + 1) * 262144]
    return dict(upload=UPLOAD, part=index, data=base64.b64encode(chunk).decode(), sha256=hashlib.sha256(chunk).hexdigest())


class ChatRecoveryFixtureTest(unittest.TestCase):
    def setUp(self):
        # Use the real dispatch and response writer without constructing the TLS server.
        fixture = self.fixture = object.__new__(Fixture)
        fixture.issuer_outage = fixture.oidc_only = fixture.diagnostic_enabled = False
        fixture.support_status_requests = {}
        fixture.support_reconnect_requests = {}
        self.session = dict(accessToken='fixture', nonce='current', deviceId='test', generation=0, accessUntilMs=2**52)
        fixture.sessions = {'key': self.session}
        fixture.proof = Mock(return_value=('key', dict(nonce='current')))
        fixture.chat_recovery = self.scenario = ChatRecoveryScenario()

    def post(self, action, value, status=200, authorization='DPoP fixture'):
        body = value if isinstance(value, bytes) else canonical(value)
        h = object.__new__(Handler)
        h.path, h.command = '/v1/chat/' + action, 'POST'
        h.server = SimpleNamespace(fixture=self.fixture)
        h.headers = Message()
        h.headers['Content-Length'] = str(len(body))
        h.headers['Content-Type'] = 'application/json'
        h.headers['Authorization'] = authorization
        h.rfile, h.wfile = io.BytesIO(body), io.BytesIO()
        h.send_response, h.send_header, h.end_headers = Mock(), Mock(), Mock()
        h.close_connection = False
        h.respond()
        if status is None:
            self.assertTrue(h.close_connection)
            h.send_response.assert_not_called()
            h.end_headers.assert_not_called()
            self.assertEqual(0, h.wfile.tell())
            return
        h.send_response.assert_called_once_with(status)
        return json.loads(h.wfile.getvalue())

    def interrupt(self):
        self.assertEqual(CONVERSATION, self.post('self', {})['conversation']['id'])
        self.assertEqual([], self.post('messages', HISTORY)['messages'])
        self.assertEqual([], self.post('uploads/begin', BEGIN)['parts'])
        self.assertFalse(self.scenario.dropped.is_set())
        self.post('uploads/part', part(0), status=None)
        self.assertTrue(self.scenario.dropped.is_set())

    def publish(self):
        self.interrupt()
        count = self.scenario.requests
        self.post('self', {}, 503)
        self.post('uploads/status', dict(upload=UPLOAD), 503)
        self.assertEqual(count + 2, self.scenario.requests)
        self.scenario.restore()
        self.assertEqual([], self.post('messages', HISTORY)['messages'])
        status = self.post('uploads/status', dict(upload=UPLOAD))
        self.assertEqual([0], status['parts'])
        self.assertFalse(status['complete'])
        self.assertEqual(BEGIN['sha256'], status['attachment']['sha256'])
        self.assertTrue(self.post('uploads/part', part(1))['ok'])
        complete = self.post('uploads/complete', dict(upload=UPLOAD))
        self.assertEqual([0, 1], complete['parts'])
        self.assertTrue(complete['complete'])
        self.assertEqual(status['attachment'], complete['attachment'])
        return self.post('send', SEND)

    def test_response_loss_requires_authenticated_resume_and_real_history_write(self):
        receipt = self.publish()
        self.assertEqual(SEND['clientId'], receipt['clientId'])
        self.assertFalse(self.scenario.history.is_set())
        with self.assertRaises(AssertionError):
            self.scenario.verify()
        self.assertEqual([receipt], self.post('messages', HISTORY)['messages'])
        self.assertTrue(self.scenario.history.is_set())
        self.assertEqual([], self.post('messages', dict(HISTORY, after=1))['messages'])
        self.assertTrue(self.post('read', dict(conversation=CONVERSATION, sequence=1))['ok'])
        self.scenario.verify()

    def test_duplicate_send_cannot_pass_even_when_first_message_was_read(self):
        self.publish()
        self.post('messages', HISTORY)
        self.post('send', SEND, 400)
        with self.assertRaises(AssertionError):
            self.scenario.verify()

    def test_resume_rejects_blind_replay_changed_chunk_or_premature_completion(self):
        for action, value in [('uploads/part', part(0)), ('uploads/part', dict(part(1), sha256='0'*64)),
                              ('uploads/complete', dict(upload=UPLOAD)), ('uploads/begin', BEGIN),
                              ('uploads/status', dict(upload='f'*32))]:
            with self.subTest(action=action):
                self.fixture.chat_recovery = self.scenario = ChatRecoveryScenario()
                self.interrupt()
                self.scenario.restore()
                if action == 'uploads/part':
                    self.post('uploads/status', dict(upload=UPLOAD))
                self.post(action, value, 400)
                self.assertFalse(self.scenario.history.is_set())
                with self.assertRaises(AssertionError):
                    self.scenario.verify()

    def test_only_enabled_exact_part_route_gets_larger_body_limit(self):
        for action, size in [('uploads/part', PART_LIMIT + 1), ('uploads/part?x', 16_385),
                             ('send', 16_385), ('uploads/begin', 16_385)]:
            self.post(action, b' ' * size, 400)
        self.fixture.chat_recovery = None
        self.post('uploads/part', part(0), 400)
        self.fixture.proof.assert_not_called()

    def test_dispatch_rejects_invalid_proof_nonce_token_expiry_and_changed_binding(self):
        proof = self.fixture.proof
        proof.side_effect = AssertionError()
        self.post('self', {}, 400)
        proof.side_effect = None
        proof.return_value = ('key', dict(nonce='other'))
        self.post('self', {}, 400)
        proof.return_value = ('key', dict(nonce='current'))
        self.post('self', {}, 400, authorization='DPoP other')
        self.post('self', {})
        self.session['generation'] += 1
        self.post('self', {}, 400)
        self.session['generation'] -= 1
        self.session['accessUntilMs'] = 0
        self.post('self', {}, 400)
        self.assertEqual(6, proof.call_count)
        self.assertFalse(self.scenario.dropped.is_set())


if __name__ == '__main__':
    unittest.main()
