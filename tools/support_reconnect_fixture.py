"""Closed informational suggestion on the existing synthetic enrolled TLS/DPoP API.

The caller authenticates each current device session and exact body before this
state is reached. No VPN runtime, generic command or new server is introduced.
"""
import secrets
import time

from support_status_fixture import canonical, digest, unique_json


OFFER_PATH = '/v1/device/support-reconnect/offer'
RESULT_PATH = '/v1/device/support-reconnect/result'
ACTION = 'runtime.reconnect.suggest.v1'


class SupportReconnectScenario:
    def __init__(self, publisher, clock=lambda: int(time.time()*1000)):
        self.publisher = publisher
        self.clock = clock
        self.offer_requests = self.result_requests = 0
        self.command = self.permit = self.session_binding = None
        self.original_result = self.receipt = None

    def request(self, method, path, headers, body, thumb, session):
        assert method == 'POST' and path in (OFFER_PATH, RESULT_PATH)
        assert headers.get_all('Content-Type') == ['application/json'] and 'Origin' not in headers
        assert body is not None and 0 < len(body) <= 1024
        now = self.clock()
        assert session['accessUntilMs'] > now
        binding = (session['deviceId'], thumb, session['generation'])
        if path == OFFER_PATH:
            assert body == b'{}' and self.receipt is None
            if self.command is None:
                requested = now-10_000
                self.command = dict(schemaVersion=1, action=ACTION, commandId=secrets.token_urlsafe(32),
                                    targetDevice=session['deviceId'], keyThumbprint=thumb,
                                    authorizationBinding=digest(b'synthetic-reconnect-authority'), securityEpoch=1,
                                    revocationFloor=1, requestedAtMs=requested, expiresAtMs=requested+300_000)
                assert self.command['expiresAtMs'] < session['accessUntilMs']
                payload = dict(self.command)
                payload.pop('action')
                payload.update(audience='syn443-support-reconnect', scope=ACTION,
                               requestHash=digest(canonical(self.command)), issuedAtMs=now-5_000)
                self.permit = self.publisher.signed_document(
                    {'alg':'ES256', 'kid':'test-root', 'typ':'syn443-support-reconnect+jws'}, payload)
                self.session_binding = binding
            assert binding == self.session_binding and now < self.command['expiresAtMs']
            # Passive local dismissal has no server settlement. A second explicit
            # lookup returns the original signed bytes, never a renewed command.
            self.offer_requests += 1
            reply = {'command': self.command, 'permit': self.permit}
            assert len(canonical(reply)) <= 4096
            return 200, reply, {}

        assert self.command is not None and binding == self.session_binding and now < self.command['expiresAtMs']
        result = unique_json(body)
        assert type(result) is dict and set(result) == {
            'schemaVersion', 'action', 'commandId', 'requestHash', 'permitHash', 'disposition'}
        assert type(result['schemaVersion']) is int and result['schemaVersion'] == 1 and result['action'] == ACTION
        assert result['commandId'] == self.command['commandId']
        assert result['requestHash'] == digest(canonical(self.command))
        assert result['permitHash'] == digest(self.permit.encode()) and body == canonical(result)
        assert result['disposition'] in ('acknowledged', 'dismissed')
        if self.original_result is not None:
            assert body == self.original_result
        else:
            self.original_result = bytes(body)
            self.receipt = dict(schemaVersion=1, action=ACTION, commandId=self.command['commandId'],
                                requestHash=result['requestHash'], state=result['disposition'],
                                resultHash=digest(body), acceptedAtMs=now)
        self.result_requests += 1
        assert len(canonical(self.receipt)) <= 1024
        return 200, dict(self.receipt), {}
