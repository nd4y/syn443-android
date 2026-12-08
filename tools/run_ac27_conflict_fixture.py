#!/usr/bin/env python3
"""Disposable API 35 client against the pinned Control Plane AC27 fixture."""

import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


REPO = Path(__file__).resolve().parent.parent
UPSTREAM = 'https://github.com/nd4y/syn443-control-plane.git'
SOURCE = 'cf377485be5c878ed4f2b9a15fd489ad6ef01f1a'
POSTGRES = 'postgres@sha256:afc7e2d441324c0388fa80c3d24f733b4194a4eb7f47dd8ee2b08eb1a24a647c'
DRIVER = 'io.syn443.android.test/io.syn443.android.EnrollmentDriver'
DOCKER = ('docker', '--host', 'unix:///var/run/docker.sock')
TEST_BINARY = 'syn443-control-editor.test'
HOST_TESTS = (
    REPO / 'tools/ac26-client-host/ac26_canonical_activation_test.go',
    REPO / 'tools/ac27-client-host/ac27_android_conflict_test.go',
)


def hosted_temp():
    if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_OS') != 'Linux':
        raise RuntimeError('AC27 fixture requires Linux on GitHub Actions')
    path = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    if not path.is_dir() or path == path.parent:
        raise RuntimeError('AC27 runner temporary directory is invalid')
    return path


def command(*args, timeout=10, **options):
    return subprocess.run(args, check=True, capture_output=True, timeout=timeout, **options).stdout


def prepare(runner):
    target = runner / TEST_BINARY
    if target.exists() or target.is_symlink():
        raise RuntimeError('AC27 test destination already exists')
    with tempfile.TemporaryDirectory(prefix='syn443-ac27-source-', dir=runner) as source:
        env = dict(os.environ, GIT_TERMINAL_PROMPT='0', GOWORK='off', GOTOOLCHAIN='local')
        command('git', 'init', '-q', cwd=source, env=env)
        command('git', '-c', 'protocol.file.allow=never', 'fetch', '--quiet', '--depth=1', '--no-tags',
                UPSTREAM, SOURCE, cwd=source, env=env, timeout=90)
        command('git', 'checkout', '--quiet', '--detach', 'FETCH_HEAD', cwd=source, env=env, timeout=30)
        if command('git', 'rev-parse', 'HEAD', cwd=source, env=env).decode().strip() != SOURCE:
            raise RuntimeError('AC27 server pin mismatch')
        for fixture in HOST_TESTS:
            destination = Path(source) / 'internal/deviceprovisioning' / fixture.name
            with fixture.open('rb') as body, destination.open('xb') as output:
                shutil.copyfileobj(body, output)
        subprocess.run(['go', 'test', '-tags', 'postgres', '-c', '-mod=readonly', '-o', str(target), './internal/deviceprovisioning'],
                       cwd=source, env=env, check=True, timeout=300)


def ready_record(path):
    with path.open('rb') as stream:
        data = stream.read(8193)
    if not 0 < len(data) <= 8192:
        raise RuntimeError('AC27 fixture ready record size rejected')
    ready = json.loads(data)
    if set(ready) != {'origin', 'issuer', 'device', 'certificate', 'code', 'challenge'}:
        raise RuntimeError('AC27 fixture ready record shape rejected')
    origin = re.fullmatch(r'https://127\.0\.0\.1:([0-9]{4,5})', ready['origin'])
    issuer = re.fullmatch(r'https://127\.0\.0\.1:([0-9]{4,5})/realms/admin', ready['issuer'])
    if (not origin or not issuer or not 1024 <= int(origin[1]) <= 65535 or
            not 1024 <= int(issuer[1]) <= 65535 or
            not re.fullmatch(r'[A-Za-z0-9_-]{8,64}', ready['device']) or
            not re.fullmatch(r'[A-Za-z0-9+/=]{1,4096}', ready['certificate']) or
            ready['code'] == ready['challenge'] or
            not all(re.fullmatch(r'[A-Za-z0-9_-]{43}', ready[key]) for key in ('code', 'challenge'))):
        raise RuntimeError('AC27 fixture ready record binding rejected')
    return ready, origin[1]


def adb(*args, timeout=10):
    return command('adb', '-e', *args, timeout=timeout)


def run_client(runner, dsn, password):
    with tempfile.TemporaryDirectory(prefix='syn443-ac27-host-', dir=runner) as owned:
        path = Path(owned) / 'ready.json'
        binary = runner / TEST_BINARY
        with subprocess.Popen([str(binary), '-test.run=^TestAndroidAC27ConflictWire$', '-test.timeout=120s', '-test.v'],
                              env=dict(os.environ, SYN443_AC27_READY=str(path), SYN443_TEST_DATABASE=dsn, PGPASSWORD=password),
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as host:
            endpoint = None
            try:
                deadline = time.monotonic() + 20
                while not path.is_file():
                    if host.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError('AC27 Control Plane fixture did not become ready')
                    time.sleep(0.1)
                ready, port = ready_record(path)
                mapping = f'tcp:{port}'
                adb('reverse', '--no-rebind', mapping, mapping)
                endpoint = mapping
                report = adb('shell', 'am', 'instrument', '-w', '-e', 'ac27Port', port,
                             '-e', 'ac27Issuer', ready['issuer'], '-e', 'ac27Device', ready['device'],
                             '-e', 'ac27Certificate', ready['certificate'], '-e', 'ac27Code', ready['code'],
                             '-e', 'ac27Challenge', ready['challenge'], DRIVER, timeout=90).splitlines()
                if (b'INSTRUMENTATION_RESULT: ac27ConflictWire=verified' not in report or
                        b'INSTRUMENTATION_CODE: -1' not in report):
                    raise RuntimeError('Android did not verify the real server conflict and local rebase')
                proof, _ = host.communicate(timeout=10)
                if host.returncode or not any(line.startswith(b'--- PASS: TestAndroidAC27ConflictWire (')
                                              for line in proof.splitlines()):
                    raise RuntimeError('Pinned Control Plane did not verify the signed editor and exact terminal conflict')
                print(f'AC27 Android conflict and local rebase verified against {SOURCE}')
            finally:
                try:
                    if endpoint is not None:
                        adb('reverse', '--remove', endpoint)
                finally:
                    if host.poll() is None:
                        host.kill()
                    host.wait(timeout=10)


def require_disposable_api35():
    if (os.environ.get('SYN443_CI_AVD') != 'syn443-ci' or
            adb('emu', 'avd', 'name').splitlines() != [b'syn443-ci', b'OK'] or
            adb('shell', 'getprop', 'ro.hardware').strip() not in (b'ranchu', b'goldfish') or
            adb('shell', 'getprop', 'ro.build.version.sdk').strip() != b'35'):
        raise RuntimeError('AC27 requires the disposable API 35 emulator')


def with_disposable_postgres(action):
    password = secrets.token_hex(32)
    container = command(*DOCKER, 'run', '--detach', '--rm', '--cpus=1', '--memory=1g', '--shm-size=32m',
                        '--publish', '127.0.0.1::5432', '--env', 'POSTGRES_PASSWORD', POSTGRES,
                        timeout=60, env=dict(os.environ, POSTGRES_PASSWORD=password)).decode().strip()
    if not re.fullmatch(r'[0-9a-f]{64}', container):
        raise RuntimeError('AC27 fixture container ID rejected')
    try:
        address = command(*DOCKER, 'port', container, '5432/tcp').decode().strip()
        binding = re.fullmatch(r'127\.0\.0\.1:([0-9]{4,5})', address)
        if not binding or not 1024 <= int(binding[1]) <= 65535:
            raise RuntimeError('AC27 PostgreSQL fixture is not on owned loopback')
        deadline = time.monotonic() + 30
        while True:
            status = subprocess.run([*DOCKER, 'exec', container, 'pg_isready', '-q', '-h', '127.0.0.1', '-U', 'postgres'],
                                    capture_output=True, timeout=5)
            if status.returncode == 0:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError('AC27 PostgreSQL fixture did not become ready')
            time.sleep(0.2)
        action(f'postgres://postgres@{address}/postgres?sslmode=disable', password)
    finally:
        command(*DOCKER, 'rm', '-f', container)


def run(runner):
    require_disposable_api35()
    with_disposable_postgres(lambda dsn, password: run_client(runner, dsn, password))


def stop(_signal, _frame):
    raise InterruptedError('AC27 fixture interrupted')


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, stop)
    try:
        if len(sys.argv) != 2 or sys.argv[1] not in ('prepare', 'run'):
            raise RuntimeError('Expected AC27 fixture prepare or run')
        action = prepare if sys.argv[1] == 'prepare' else run
        action(hosted_temp())
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        sys.exit('AC27 disposable fixture failed')
