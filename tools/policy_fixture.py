"""Ephemeral, synthetic ES256 publisher for emulator conformance, OpenSSL only.

No private key or bearer is stored in the repository or emitted into test reports.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

OPENSSL = os.environ.get("SYN443_FIXTURE_OPENSSL", "openssl")

def b64(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip('=')

class Publisher:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory(prefix='syn443-policy-')
        self.key = Path(self.temp.name) / 'ephemeral.pem'
        subprocess.run([OPENSSL, 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256',
                        '-out', str(self.key)], check=True, capture_output=True)
        public = subprocess.check_output([OPENSSL, 'pkey', '-in', str(self.key), '-pubout', '-outform', 'DER'])
        self.spki = base64.b64encode(public).decode()
        self.device = 'device-ci-' + secrets.token_hex(8)
        self.bearer = secrets.token_urlsafe(32)

    def close(self):
        self.temp.cleanup()

    def sign(self, config, revision=1, checks=None, degraded=False, ttl=600, floor=0, epoch=0, operation='configure', key_thumbprint=None,
             extra_capabilities=(), decision_program=None, refresh_delay_seconds=10):
        now = int(time.time() * 1000)
        engine = json.dumps(config, separators=(',', ':'), ensure_ascii=True).encode()
        payload = {'schemaVersion': 1, 'revision': revision, 'securityEpoch': epoch, 'revocationFloor': floor, 'operation': operation,
                   'targetDevice': self.device, 'audience': 'syn443-device', 'issuedAtMs': now - 5000,
                   'notBeforeMs': now - 5000, 'refreshAfterMs': now + min(refresh_delay_seconds*1000, ttl*500),
                   'offlineUntilMs': now + ttl*1000, 'requiredCapabilities': ['engine-config.v1', 'tun.lease.v1'],
                   'algorithmRevision': 'm1-local-v1', 'engineConfigB64': b64(engine),
                   'contentHash': hashlib.sha256(engine).hexdigest(),
                   'activation': {'timeoutSeconds': 30, 'allowDegraded': degraded,
                                  'checks': checks or [{'id': 'internet', 'type': 'https_204',
                                                       'target': 'https://health.example.org/generate_204',
                                                       'port': 0, 'expected': '', 'required': True}]}}
        header = {'alg': 'ES256', 'kid': 'test-root', 'typ': 'syn443-policy+jws'}
        if key_thumbprint is not None:
            assert len(key_thumbprint)==43
            payload['schemaVersion']=2;payload['keyThumbprint']=key_thumbprint
            payload['requiredCapabilities'].append('policy.keybound.v2')
        assert len(set(extra_capabilities)) == len(extra_capabilities)
        adaptive = {'route.health.v1', 'route.adaptive-tcp.v1', 'route.decision.v1', 'network.mode-selection.v1'}
        if 'adaptive_routes' in config or adaptive.intersection(extra_capabilities) - {'route.health.v1'}:
            assert key_thumbprint and operation == 'configure' and decision_program is None
            assert set(extra_capabilities) == adaptive and 'adaptive_routes' in config and 'network_mode' in config
            assert 'route_failover' not in config
            payload['algorithmRevision'] = 'm4-graph-tcp-v1'
        else:
            assert set(extra_capabilities) <= {'route.health.v1', 'route.failover.v1', 'route.reserve-cooldown.v1'}
        if 'route.reserve-cooldown.v1' in extra_capabilities:
            assert key_thumbprint is not None and operation == 'configure'
            assert {'route.health.v1', 'route.failover.v1'} <= set(extra_capabilities) and isinstance(config.get('route_failover'), dict)
        payload['requiredCapabilities'].extend(extra_capabilities)
        if decision_program is not None:
            assert key_thumbprint and isinstance(config.get('route_failover'), dict)
            assert {'route.health.v1', 'route.failover.v1'} <= set(extra_capabilities)
            payload['algorithmRevision'] = 'm4-confirmed-v1'
            payload['requiredCapabilities'] += ['route.decision.v1', 'decision.bundle.v1']
            program_bytes = json.dumps(decision_program, sort_keys=True, separators=(',', ':')).encode()
            document = {
                'schemaVersion': 1, 'algorithmId': payload['algorithmRevision'], 'evaluatorMin': 1, 'evaluatorMax': 1,
                'requiredCapabilities': ['decision.bundle.v1', 'route.decision.v1'],
                'targetDevice': payload['targetDevice'], 'keyThumbprint': key_thumbprint, 'configHash': payload['contentHash'],
                'notBeforeMs': payload['notBeforeMs'], 'expiresMs': payload['offlineUntilMs'],
                'program': decision_program, 'policyHash': hashlib.sha256(program_bytes).hexdigest(),
            }
            payload['decisionBundle'] = self.signed_document(dict(header, typ='syn443-decision+jws'), document)
        return self.signed_document(header, payload)

    def signed_document(self, header, payload):
        canonical = lambda value: json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
        content = b64(canonical(header)) + '.' + b64(canonical(payload))
        der = subprocess.check_output([OPENSSL, 'dgst', '-sha256', '-sign', str(self.key)], input=content.encode())
        assert der[0] == 0x30 and der[1] == len(der)-2 and der[2] == 2
        rlen = der[3]; r = int.from_bytes(der[4:4+rlen], 'big'); pos = 4+rlen
        assert der[pos] == 2 and pos+2+der[pos+1] == len(der)
        s = int.from_bytes(der[pos+2:], 'big')
        return content + '.' + b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))

    def binding(self, port):
        return {'device': self.device, 'keys': {'test-root': self.spki},
                'url': 'http://127.0.0.1:' + str(port) + '/v1/device/policy',
                'bearer': self.bearer, 'serverTimeMs': int(time.time()*1000)}
