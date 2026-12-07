#!/usr/bin/env python3
"""Build the pinned server verifier and run it against one hosted Android emulator."""

import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit


SOURCE = 'd8542abd2d294287b2b1392a9eb02de41bbf9d4f'
UPSTREAM = 'https://github.com/nd4y/syn443-control-plane.git'
REPO = Path(__file__).resolve().parents[1]
DRIVER = 'io.syn443.android.test/io.syn443.android.EnrollmentDriver'


def hosted_temp():
    path = Path(os.environ['RUNNER_TEMP'])
    if os.environ.get('GITHUB_ACTIONS') != 'true' or not path.is_absolute() or path.is_symlink():
        raise RuntimeError('AC26 fixture requires GitHub Actions')
    path = path.resolve(strict=True)
    if not path.is_dir() or path == path.parent:
        raise RuntimeError('AC26 runner temporary directory is invalid')
    return path


def prepare(runner):
    binary = runner / 'syn443-ac26-witness.test'
    if binary.exists() or binary.is_symlink():
        raise RuntimeError('AC26 verifier destination already exists')
    fixture = REPO / 'tools/ac26-witness-host/ac26_android_witness_test.go'
    with tempfile.TemporaryDirectory(prefix='syn443-ac26-source-', dir=runner) as source:
        env = dict(os.environ, GIT_TERMINAL_PROMPT='0', GOWORK='off', GOTOOLCHAIN='local')
        subprocess.run(['git', 'init', '-q'], cwd=source, env=env, check=True, timeout=10)
        subprocess.run(['git', '-c', 'protocol.file.allow=never', 'fetch', '--quiet', '--depth=1',
                        '--no-tags', UPSTREAM, SOURCE], cwd=source, env=env, check=True, timeout=90)
        subprocess.run(['git', 'checkout', '--quiet', '--detach', 'FETCH_HEAD'],
                       cwd=source, env=env, check=True, timeout=30)
        commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, timeout=10).decode().strip()
        if commit != SOURCE:
            raise RuntimeError('AC26 verifier source pin mismatch')
        with (Path(source) / 'internal/enrollment/ac26_android_witness_test.go').open('xb') as target:
            target.write(fixture.read_bytes())
        subprocess.run(['go', 'test', '-c', '-mod=readonly', '-o', str(binary), './internal/enrollment'],
                       cwd=source, env=env, check=True, timeout=300)


def adb(*arguments, timeout=10):
    return subprocess.run(['adb', '-e', *arguments], check=True, capture_output=True, timeout=timeout).stdout


def run(runner):
    if (os.environ.get('SYN443_CI_AVD') != 'syn443-ci' or
            adb('emu', 'avd', 'name').splitlines() != [b'syn443-ci', b'OK'] or
            adb('shell', 'getprop', 'ro.hardware').strip() not in (b'ranchu', b'goldfish') or
            adb('shell', 'getprop', 'ro.build.version.sdk').strip() != b'35'):
        raise RuntimeError('AC26 wire fixture requires the disposable API 35 emulator')
    binary = runner / 'syn443-ac26-witness.test'
    with tempfile.TemporaryDirectory(prefix='syn443-ac26-host-', dir=runner) as owned:
        ready = Path(owned) / 'ready.json'
        with subprocess.Popen([str(binary), '-test.run=^TestAndroidAC26WitnessWire$', '-test.timeout=95s', '-test.v'],
                              env=dict(os.environ, SYN443_AC26_READY=str(ready)),
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as host:
            endpoint = None
            try:
                deadline = time.monotonic() + 10
                while not ready.is_file():
                    if host.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError('AC26 verifier did not become ready')
                    time.sleep(0.1)
                fixture = json.loads(ready.read_bytes())
                origin = urlsplit(fixture['origin'])
                certificate = fixture['certificate']
                challenge = fixture['challenge']
                if (origin.scheme != 'https' or origin.hostname != '127.0.0.1' or origin.port is None or
                        not 1024 <= origin.port <= 65535 or fixture['origin'] != f'https://127.0.0.1:{origin.port}' or
                        not re.fullmatch(r'[A-Za-z0-9+/=]{1,4096}', certificate) or
                        not re.fullmatch(r'[A-Za-z0-9_-]{43}', challenge)):
                    raise RuntimeError('AC26 verifier ready record rejected')
                mapping = f'tcp:{origin.port}'
                adb('reverse', '--no-rebind', mapping, mapping)
                endpoint = mapping
                android = adb('shell', 'am', 'instrument', '-w', '-e', 'ac26Port', str(origin.port),
                              '-e', 'ac26Certificate', certificate, '-e', 'ac26Challenge', challenge, DRIVER, timeout=65)
                result = android.splitlines()
                if (b'INSTRUMENTATION_RESULT: ac26WitnessWire=verified' not in result or
                        b'INSTRUMENTATION_CODE: -1' not in result):
                    raise RuntimeError('Android did not verify the AC26 witness receipt')
                proof, _ = host.communicate(timeout=10)
                if host.returncode or not any(line.startswith(b'--- PASS: TestAndroidAC26WitnessWire (')
                                              for line in proof.splitlines()):
                    raise RuntimeError('Pinned server did not verify AC26 witness wire and wrong-body rejection')
                print(f'AC26 Android witness wire and negative control verified against {SOURCE}')
            finally:
                try:
                    if endpoint is not None:
                        adb('reverse', '--remove', endpoint)
                finally:
                    if host.poll() is None:
                        host.kill()
                    host.wait(timeout=10)


def stop(_signum, _frame):
    raise InterruptedError('AC26 fixture interrupted')


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, stop)
    try:
        if len(sys.argv) != 2 or sys.argv[1] not in ('prepare', 'run'):
            raise RuntimeError('Expected AC26 fixture prepare or run')
        action = prepare if sys.argv[1] == 'prepare' else run
        action(hosted_temp())
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        sys.exit('AC26 fixture process or private setup failed')
