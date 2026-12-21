"""Exercise the enrolled driver and its actual proxy handler without sockets or ADB."""
import io
import json
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import run_enrolled_vpn as driver
from policy_fixture import b64


class EnrolledResponseTest(unittest.TestCase):
    def trial(self, *, stage='signature', reply='empty', proxy_mode='challenge', code=0):
        server = SimpleNamespace(health_ok=True, progress=0)
        client = MagicMock()
        client.__enter__.return_value = client
        client.stdin = io.BytesIO()
        client.stdout.fileno.return_value = 12
        client.poll.return_value = code
        challenge = '1234567890abcdef' * 2
        response = b'HTTP/1.1 204 No Content\r\nX-Syn443-Start: ' + challenge.encode() + b'\r\nConnection: close\r\n\r\n'
        parts = None

        def read(fd, count):
            nonlocal parts
            self.assertEqual(12, fd)
            if parts is None:
                self.assertFalse(client.stdin.closed)
                request = client.stdin.getvalue()
                self.assertEqual(1, request.count(b'GET /syn443-start/'))
                if proxy_mode == 'health':
                    request = b'GET /generate_204 HTTP/1.1\r\n\r\n'
                sock = MagicMock()
                sock.makefile.return_value = io.BytesIO(b'CONNECT 203.0.113.10:80 HTTP/1.1\r\n\r\n' + request)
                if proxy_mode == 'broken':
                    sock.sendall.side_effect = [None, BrokenPipeError('private-proxy-data')]
                    with self.assertRaises(BrokenPipeError):
                        driver.EnrolledRouteProxy(sock, None, server)
                else:
                    driver.EnrolledRouteProxy(sock, None, server)
                if proxy_mode == 'health':
                    self.assertEqual(1, server.progress)
                else:
                    self.assertEqual(response, sock.sendall.call_args.args[0])
                parts = iter({
                    'empty': [b''],
                    'partial': [response[:8], response[8:17], b''],
                    'other': [b'private-reply', b''],
                    'wrong': [response.replace(challenge.encode(), b'x' * 32)],
                    'complete': [response[:8], response[8:17], response[17:]],
                }[reply])
            part = next(parts)
            self.assertLessEqual(len(part), count)
            return part

        selector = MagicMock()
        selector.__enter__.return_value = selector
        selector.select.return_value = [] if reply == 'timeout' else [object()]
        def start(*args, **kwargs):
            self.assertEqual(challenge.encode(), server.start_challenge)
            self.assertEqual(response, server.start_witness.expected)
            self.assertEqual('unseen', server.start_witness.snapshot())
            return client

        with patch.object(driver.subprocess, 'Popen', side_effect=start) as launch, \
                patch.object(driver.selectors, 'DefaultSelector', return_value=selector), \
                patch.object(driver.os, 'read', side_effect=read), \
                patch.object(driver.secrets, 'token_hex', return_value=challenge), \
                patch.object(driver.time, 'monotonic_ns', return_value=123):
            try:
                return driver.known_start_response(server, package=driver.PACKAGE + '.test', stage=stage)
            finally:
                launch.assert_called_once()
                self.assertIn(driver.PACKAGE + '.test', launch.call_args.args[0])
                client.kill.assert_called_once()
                self.assertIsNone(server.start_challenge)
                self.assertIsNone(server.start_witness)

    def test_eof_distinguishes_proxy_health_failed_write_and_dropped_reply_without_disclosure(self):
        for stage, mode, reply, code, state in (
            ('signature', 'health', 'empty', 1, 'proxy=unseen, input=empty, adb=failed'),
            ('nested_recipient', 'broken', 'other', None, 'proxy=write_failed, input=other, adb=running'),
            ('committed', 'challenge', 'partial', 0, 'proxy=sent, input=prefix, adb=clean'),
            ('recipient', 'challenge', 'empty', 0, 'proxy=sent, input=empty, adb=clean'),
        ):
            with self.subTest(stage=stage), self.assertRaises(AssertionError) as failure:
                self.trial(stage=stage, reply=reply, proxy_mode=mode, code=code)
            self.assertEqual(f'Known-start application response was incomplete (stage={stage}, {state})',
                             str(failure.exception))

    def test_only_the_complete_fresh_reply_succeeds_across_fragmented_reads(self):
        self.assertEqual(123, self.trial(stage='old_revision', reply='complete'))
        with self.assertRaisesRegex(AssertionError, 'Assigned proxy did not return the trial response'):
            self.trial(stage='unsupported', reply='wrong')
        with self.assertRaisesRegex(driver.RecoveryTimeout, 'Known-start application response timed out'):
            self.trial(reply='timeout')

    def test_non_fixture_stage_is_rejected_before_dispatch(self):
        with patch.object(driver.subprocess, 'Popen') as launch:
            with self.assertRaisesRegex(ValueError, '^Unknown application trial$'):
                driver.known_start_response(SimpleNamespace(), stage='signature\nprivate-value')
            launch.assert_not_called()

    def test_each_rejected_update_requires_its_own_progress_and_peer_response_before_commit(self):
        # Exercise the loop and its order, not signing or authorization.
        def encode(header, body):
            return '.'.join(b64(json.dumps(value).encode()) for value in (header, body, 'fixture'))

        def sign(config, **options):
            body = {'requiredCapabilities': []}
            if 'decision_program' in options:
                body['decisionBundle'] = encode({}, {})
            return encode({}, body)

        proxy = SimpleNamespace(progress=0)
        fixture = SimpleNamespace(
            publisher=SimpleNamespace(sign=sign, signed_document=encode),
            sessions={'owner': {'deviceId': 'fixture'}}, registrations=1,
            envelopes={('owner', 1): 'initial'}, example_deliveries={}, policy_example=None,
            activation_attempts={('owner', 1): 1}, activation_reports={('owner', 1): {}},
            config={'outbounds': [{'tag': 'fixture'}], 'route': {'final': 'fixture'}},
        )
        revision = 1
        stages = []

        def control(method):
            nonlocal revision
            if method == 'status':
                return {'phase': 'Online', 'engineActive': True, 'policy': {
                    'phase': 'committed', 'activeRevision': revision, 'activationGeneration': revision}}
            if method == 'auth-status':
                return {'generation': 1, 'busy': False}
            self.assertEqual('policy-refresh', method)
            if fixture.policy_example is not None:
                self.assertNotIn(fixture.policy_example, fixture.example_deliveries)
                fixture.example_deliveries[fixture.policy_example] = 1
            else:
                revision = fixture.revision
                if revision == 3:
                    self.assertEqual(6, len(stages))
                    fixture.activation_attempts['owner', 3] = 1
                    fixture.activation_reports['owner', 3] = dict(
                        outcome='committed', activePolicyRevision=3, activationGeneration=3)

        def wait(predicate, timeout):
            if timeout == 100:
                self.assertFalse(predicate())
                proxy.progress += 1
            elif timeout == 75:
                self.assertFalse(predicate())
            self.assertTrue(predicate())

        def application(server, *, package, stage):
            self.assertIs(server, proxy)
            self.assertEqual(driver.PACKAGE + '.test', package)
            self.assertEqual(3 if stage == 'committed' else 2, revision)
            self.assertEqual(min(5, len(stages)), proxy.progress)
            self.assertEqual(proxy.progress, len(fixture.example_deliveries))
            stages.append(stage)

        with patch.object(driver, 'adb', side_effect=[b'10001', b'10002']), \
                patch.object(driver, 'call', side_effect=control), patch.object(driver, 'pid', return_value='same'), \
                patch.object(driver, 'await_condition', side_effect=wait), \
                patch.object(driver, 'signed_probe_response', side_effect=application):
            driver.check_rejected_policies(fixture, proxy, 1)
        self.assertEqual(['baseline', 'signature', 'recipient', 'old_revision', 'unsupported', 'nested_recipient', 'committed'], stages)
