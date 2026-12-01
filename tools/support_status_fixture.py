"""One closed synthetic status command, behind the enrolled fixture's real DPoP checks.

This is test-only state, not another server or a production authorization backend.
The caller first authenticates the current TLS device session and exact request bytes.
"""
import base64
import hashlib
import json
import secrets
import time


OFFER_PATH = '/v1/device/support-status/offer'
RESULT_PATH = '/v1/device/support-status/result'


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def digest(raw):
    return base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b'=').decode()


def unique_json(raw):
    def unique(pairs):
        value = dict(pairs)
        assert len(value) == len(pairs)
        return value
    return json.loads(raw, object_pairs_hook=unique)


class SupportStatusScenario:
    def __init__(self, publisher, clock=lambda: int(time.time()*1000)):
        self.publisher = publisher
        self.clock = clock
        self.offer_requests = 0
        self.result_requests = 0
        self.command = self.permit = self.session_binding = None
        self.original_result = self.snapshot = self.receipt = None

    def request(self, method, path, headers, body, thumb, session):
        assert method == 'POST' and path in (OFFER_PATH, RESULT_PATH)
        assert headers.get_all('Content-Type') == ['application/json'] and 'Origin' not in headers
        assert body is not None and 0 < len(body) <= 1024
        now = self.clock()
        assert session['accessUntilMs'] > now
        binding = (session['deviceId'], thumb, session['generation'])
        if path == OFFER_PATH:
            assert body == b'{}' and self.command is None
            requested = now - 10_000
            self.command = dict(schemaVersion=1, action='runtime.status.v1', commandId=secrets.token_urlsafe(32),
                                targetDevice=session['deviceId'], keyThumbprint=thumb,
                                authorizationBinding=digest(b'synthetic-status-authority'), securityEpoch=0,
                                revocationFloor=0, requestedAtMs=requested, expiresAtMs=requested+300_000)
            assert self.command['expiresAtMs'] < session['accessUntilMs']
            payload = dict(self.command)
            payload.pop('action')
            payload.update(audience='syn443-support-status', scope='runtime.status.v1',
                           requestHash=digest(canonical(self.command)), issuedAtMs=now-5_000)
            self.permit = self.publisher.signed_document(
                {'alg':'ES256', 'kid':'test-root', 'typ':'syn443-support-status+jws'}, payload)
            self.session_binding = binding
            self.offer_requests += 1
            reply = {'command': self.command, 'permit': self.permit}
            assert len(canonical(reply)) <= 4096
            return 200, reply, {}

        assert self.command is not None and binding == self.session_binding
        assert now < self.command['expiresAtMs']
        result = unique_json(body)
        assert type(result) is dict and set(result) == {
            'schemaVersion', 'action', 'commandId', 'requestHash', 'permitHash',
            'capturedAfterMs', 'capturedBeforeMs', 'snapshot'}
        assert type(result['schemaVersion']) is int and result['schemaVersion'] == 1
        assert result['action'] == 'runtime.status.v1' and result['commandId'] == self.command['commandId']
        assert result['requestHash'] == digest(canonical(self.command))
        assert result['permitHash'] == digest(self.permit.encode()) and body == canonical(result)
        after, before = result['capturedAfterMs'], result['capturedBeforeMs']
        assert type(after) is int and type(before) is int
        assert self.command['requestedAtMs'] <= after <= now and after <= before < self.command['expiresAtMs']
        assert before-after <= 50_000 and now-after <= 120_000 and before <= now+30_000
        snapshot = result['snapshot']
        assert type(snapshot) is dict and set(snapshot) == {
            'build', 'phase', 'policyRevision', 'engineKnown', 'engineActive', 'network'}
        assert type(snapshot['build']) is int and 1 <= snapshot['build'] <= 2_100_000_000
        # This acceptance case deliberately has no activated VPN policy.
        assert snapshot['phase'] == 'off' and type(snapshot['policyRevision']) is int and snapshot['policyRevision'] == 0
        assert snapshot['engineKnown'] is True and snapshot['engineActive'] is False and snapshot['network'] == 'wifi'
        if self.original_result is not None:
            assert body == self.original_result
        else:
            self.original_result = bytes(body)
            self.snapshot = dict(snapshot)
            self.receipt = dict(schemaVersion=1, commandId=self.command['commandId'],
                                requestHash=result['requestHash'], state='completed',
                                resultHash=digest(body), acceptedAtMs=now)
        self.result_requests += 1
        assert len(canonical(self.receipt)) <= 1024
        return 200, dict(self.receipt), {}
