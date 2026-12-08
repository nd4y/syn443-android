#!/usr/bin/env python3
"""Pair the real Android enrollment/runtime with a disposable Control Plane."""

import base64
from http.client import HTTPException, HTTPSConnection
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

from enrollment_fixture import Fixture, Handler
from run_ac27_conflict_fixture import (
    DRIVER, TEST_BINARY, hosted_temp, require_disposable_api35, with_disposable_postgres,
)
from run_enrolled_vpn import RouteProxy, logout, prepare_emulator_wifi
from run_vpn_process_faults import PACKAGE, Server, adb, await_condition, call, vpn_stopped


BRIDGE_HEADER = 'X-Syn443-Ac26-Bridge'
ENROLLMENT_PATHS = {
    ('POST', '/v1/devices/enroll'): 'enrollment',
    ('GET', '/v1/device/policy'): 'policy',
    ('POST', '/v1/device/policy/status'): 'activation-status',
    ('POST', '/v1/device/session/refresh'): 'session-refresh',
    ('GET', '/v1/devices/capabilities'): 'account-capabilities',
    ('POST', '/v1/devices/capabilities'): 'account-capabilities',
    ('GET', '/v1/device/capabilities'): 'device-capabilities',
    ('POST', '/v1/device/capabilities'): 'device-capabilities',
    ('POST', '/v1/device/revoke'): 'session-revoke',
}
OIDC_PATHS = {
    ('GET', '/realms/test/.well-known/openid-configuration'): 'oidc-discovery',
    ('GET', '/realms/test/protocol/openid-connect/certs'): 'oidc-keys',
    ('GET', '/realms/test/protocol/openid-connect/auth'): 'oidc-authorization',
    ('POST', '/realms/test/protocol/openid-connect/token'): 'oidc-token',
}
DRIVER_STAGES = (
    b'preflight', b'signed_out', b'authorization_start', b'authorization_url',
    b'browser_tls', b'callback', b'assignment', b'candidate_validated',
)
HOST_MILESTONES = {
    b'AC26 Go session accepted',
    b'AC26 Go review published',
    b'AC26 Go policy SQL witnessed',
}


class DeviceRelay(Handler):
    def setup(self):
        super().setup()
        self.connection.settimeout(20)

    def send_response_only(self, code, message=None):
        super().send_response_only(code, message)
        method = getattr(self, 'command', '')
        path = getattr(self, 'path', '')
        family = ENROLLMENT_PATHS.get((method, path), OIDC_PATHS.get((method, path.partition('?')[0]), 'other'))
        print(f'AC26 relay {family} HTTP {int(code)}', flush=True)

    def respond(self):
        if not self.path.startswith('/v1/'):
            super().respond()
            return
        relay = self.server.ac26_relay
        try:
            if (self.command, self.path) not in ENROLLMENT_PATHS or self.headers.get('Origin') is not None:
                raise ValueError('Unsupported relay request')
            if self.headers.get_all('Host') != [relay['outer_authority']] or self.headers.get('Transfer-Encoding'):
                raise ValueError('Unexpected relay authority or body framing')
            headers = {BRIDGE_HEADER: relay['challenge']}
            for name in ('Host', 'Authorization', 'DPoP', 'Content-Type', 'Accept'):
                values = self.headers.get_all(name, [])
                if len(values) > 1:
                    raise ValueError('Duplicate relay request header')
                if values:
                    headers[name] = values[0]
            size_header = self.headers.get_all('Content-Length', ['0'])
            if len(size_header) != 1 or not re.fullmatch(r'(0|[1-9][0-9]{0,4})', size_header[0]):
                raise ValueError('Invalid relay request size')
            size = int(size_header[0])
            if size > 16_384 or self.command == 'GET' and size != 0:
                raise ValueError('Oversized relay request')
            body = self.rfile.read(size) if self.command == 'POST' else None
            if body is not None and len(body) != size:
                raise ValueError('Truncated relay request')
            connection = HTTPSConnection('127.0.0.1', relay['port'], timeout=18, context=relay['tls'])
            try:
                connection.request(self.command, self.path, body=body, headers=headers)
                reply = connection.getresponse()
                payload = reply.read(524_289)
                if len(payload) > 524_288:
                    raise ValueError('Oversized relay response')
                status = reply.status
                preserved = [h for h in reply.getheaders() if h[0].lower() in {
                    'date', 'content-type', 'dpop-nonce', 'retry-after', 'cache-control',
                    'x-syn443-device-capability-schema',
                }]
            finally:
                connection.close()
        except (HTTPException, OSError, ValueError):
            self.send_error(502, 'Disposable Enrollment relay failed')
            return
        self.send_response_only(status)
        for name, value in preserved:
            self.send_header(name, value)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def go_ready(path):
    with path.open('rb') as stream:
        data = stream.read(8193)
    if not 0 < len(data) <= 8192:
        raise RuntimeError('Invalid AC26 host ready record length')
    record = json.loads(data)
    origin = re.fullmatch(r'https://127\.0\.0\.1:([0-9]{4,5})', record['origin'])
    if (set(record) != {'origin', 'certificate', 'spki'} or not origin or
            not 1024 <= int(origin[1]) <= 65535 or not re.fullmatch(r'[A-Za-z0-9+/=]{1,4096}', record['certificate']) or
            not re.fullmatch(r'[A-Za-z0-9+/=]{1,256}', record['spki'])):
        raise RuntimeError('Invalid AC26 host ready record')
    tls = ssl.create_default_context(cadata=ssl.DER_cert_to_PEM_cert(base64.b64decode(record['certificate'], validate=True)))
    return int(origin[1]), tls, record['spki']


def reverse(port, mappings):
    endpoint = f'tcp:{port}'
    adb('reverse', '--no-rebind', endpoint, endpoint)
    mappings.append(endpoint)


def enroll_and_activate(oidc, spki, proxy):
    logout()
    prepare_emulator_wifi()
    call('policy-test-reset')
    call('test-reset')
    call('test-health', 'synthetic-http')
    bootstrap = json.dumps(oidc.bootstrap(roots={'fixture-root': spki}), separators=(',', ':')).encode()
    subprocess.run(['adb', '-e', 'shell', '-T', 'run-as', PACKAGE, 'dd', 'of=no_backup/operator-identity.json'],
                   input=bootstrap, capture_output=True, check=True, timeout=15)
    call('auth-bootstrap-file')
    await_condition(lambda: call('auth-status').get('configured') and not call('auth-status').get('busy'), 20)
    result = adb('shell', 'am', 'instrument', '-w', '-e', 'fixturePort', str(oidc.server.server_port),
                 '-e', 'fixtureCa', oidc.ca, DRIVER, timeout=75).splitlines()
    if (b'INSTRUMENTATION_RESULT: result=synthetic_enrollment_verified' not in result or
            b'INSTRUMENTATION_CODE: -1' not in result):
        prefix = b'INSTRUMENTATION_RESULT: stage='
        stage = next((value for value in DRIVER_STAGES if prefix + value in result), b'driver_launch')
        print(f'AC26 Android enrollment stage {stage.decode("ascii")}', flush=True)
        raise RuntimeError('Actual Android enrollment did not cache the initial assigned policy')
    adb('shell', 'am', 'start', '-W', '-n', PACKAGE + '/.MainActivity')
    rejection_kinds = ('needs_unlock', 'policy_refresh_requires_foreground', 'command_rejected')

    def initial_policy_is_ready():
        status = call('auth-status', timeout=5, rejection_kinds=rejection_kinds)
        assignment = status.get('assignedPolicy', {})
        return (status.get('phase') == 'POLICY_CACHED' and status.get('busy') is False and
                assignment.get('revision') == 1 and assignment.get('candidateValidated') is True)

    await_condition(initial_policy_is_ready, 20)
    print('AC26 Android ready to connect with assigned revision 1', flush=True)
    original_traffic = proxy.progress
    call('connect', rejection_kinds=rejection_kinds)

    def second_policy_is_active():
        status = call('status')
        policy = status.get('policy', {})
        return (status.get('phase') == 'Online' and policy.get('phase') == 'committed' and
                policy.get('activeRevision') == 2 and proxy.progress > original_traffic)

    await_condition(second_policy_is_active, 100)


def run_client(runner, dsn, password):
    with tempfile.TemporaryDirectory(prefix='syn443-ac26-canonical-', dir=runner) as directory:
        owned = Path(directory)
        path = owned / 'plan.json'
        ready = owned / 'ready.json'
        challenge = secrets.token_urlsafe(32)
        mappings = []
        proxy = Server(('127.0.0.1', 0), RouteProxy)
        proxy.ssh_ok = proxy.health_ok = proxy.allowed = True
        proxy.delay = proxy.route_probes = 0
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        oidc = Fixture(None, oidc_only=True)
        try:
            path.write_text(json.dumps({'origin': oidc.origin, 'certificate': oidc.ca,
                                       'proxyPort': proxy.server_address[1]}), encoding='utf-8')
            os.chmod(path, 0o600)
            environment = dict(os.environ, SYN443_TEST_DATABASE=dsn, PGPASSWORD=password,
                               SYN443_AC26_CANONICAL_PLAN=str(path), SYN443_AC26_CANONICAL_BRIDGE=challenge)
            with subprocess.Popen([str(runner / TEST_BINARY), '-test.run=^TestAndroidAC26CanonicalActivationWire$',
                                   '-test.timeout=180s', '-test.v'], env=environment,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as host:
                proof = None
                try:
                    deadline = time.monotonic() + 40
                    while not ready.is_file():
                        if host.poll() is not None or time.monotonic() >= deadline:
                            raise RuntimeError('Canonical Enrollment did not become ready')
                        time.sleep(0.1)
                    port, tls, spki = go_ready(ready)
                    oidc.server.ac26_relay = {'port': port, 'tls': tls, 'challenge': challenge,
                                             'outer_authority': urlsplit(oidc.origin).netloc}
                    oidc.server.RequestHandlerClass = DeviceRelay
                    reverse(oidc.server.server_port, mappings)
                    reverse(proxy.server_address[1], mappings)
                    enroll_and_activate(oidc, spki, proxy)
                    proof, _ = host.communicate(timeout=12)
                    if host.returncode or not any(line.startswith(b'--- PASS: TestAndroidAC26CanonicalActivationWire (')
                                                  for line in proof.splitlines()):
                        raise RuntimeError('Actual pinned Enrollment did not attest the canonical activation and refusals')
                    print('Android AC26 canonical activation and exact stored acknowledgement verified')
                finally:
                    if host.poll() is None:
                        host.kill()
                    if proof is None:
                        proof, _ = host.communicate(timeout=10)
                    # Never print publisher output other than these fixed milestone lines.
                    for line in proof.splitlines():
                        if line in HOST_MILESTONES:
                            print(line.decode('ascii'), flush=True)
        finally:
            try:
                if mappings:
                    try:
                        call('disconnect')
                        await_condition(vpn_stopped, 15)
                    finally:
                        for endpoint in reversed(mappings):
                            adb('reverse', '--remove', endpoint)
            finally:
                oidc.close()
                proxy.shutdown()
                proxy.server_close()
                thread.join(timeout=3)


def main():
    runner = hosted_temp()
    if sys.argv[1:] != ['run']:
        raise RuntimeError('Expected AC26 canonical fixture run')
    require_disposable_api35()
    with_disposable_postgres(lambda dsn, password: run_client(runner, dsn, password))


if __name__ == '__main__':
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        sys.exit('Disposable AC26 canonical activation fixture failed')
