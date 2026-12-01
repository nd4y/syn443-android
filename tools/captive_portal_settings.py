"""Restore only the three CTS localhost probe overrides on our disposable API35 AVD.

The backup stays in RUNNER_TEMP, outside uploaded reports. No setting value,
command output or arbitrary exception may reach the public diagnostic stream.
"""
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import time

ANNOTATION = 'io.syn443.android.Api35CaptivePortalAcceptance'
CASE = ('io.syn443.android.VpnLifecycleTest',
        'actualAndroidCaptivePortalWaitsForLoginThenRecoversTheOwnedTun')
# Closed allowances: existing setup, body, local settings/Wi-Fi restoration,
# ordinary teardown and scheduling margin. Host restoration gets another120s.
PORTAL_INSTRUMENTATION_SECONDS = 80 + 100 + 85 + 15 + 20
PORTAL_OUTER_SECONDS = PORTAL_INSTRUMENTATION_SECONDS + 120
KEYS = ('test_captive_portal_http_url', 'test_captive_portal_https_url',
        'test_url_expiration_time')


def _output(command):
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=10, check=False)
        if result.returncode or len(result.stdout) > 65536:
            raise ValueError()
        return result.stdout.decode('utf-8').replace('\r\n', '\n')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ValueError('captive_portal_settings_unavailable') from None


def _shell(adb, *parts):
    return _output([*adb, 'shell', shlex.join(parts)])


def require_api35(adb):
    if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('SYN443_CI_AVD') != 'syn443-ci':
        raise ValueError('captive_portal_requires_disposable_api35')
    serial = _output([*adb, 'get-serialno']).strip()
    if (not re.fullmatch(r'emulator-[0-9]+', serial)
            or _output([*adb, 'emu', 'avd', 'name']).splitlines() != ['syn443-ci', 'OK']
            or _shell(adb, 'getprop', 'ro.hardware').strip() not in {'ranchu', 'goldfish'}
            or _shell(adb, 'getprop', 'ro.build.version.sdk').strip() != '35'
            or _shell(adb, 'cmd', 'connectivity', 'airplane-mode').strip() != 'enabled'):
        raise ValueError('captive_portal_requires_disposable_api35')
    return serial


def parse_values(raw):
    values = dict.fromkeys(KEYS)
    seen = set()
    for line in raw.splitlines():
        key, separator, value = line.partition('=')
        if key not in KEYS:
            continue
        if not separator or key in seen or len(value.encode('utf-8')) > 2048 or any(c in value for c in '\x00\r\n'):
            raise ValueError('captive_portal_backup_invalid')
        seen.add(key)
        values[key] = value
    return values


def _values(adb):
    values = parse_values(_shell(adb, 'device_config', 'list', 'connectivity'))
    for key, value in values.items():
        if value is None:
            continue
        raw = _shell(adb, 'device_config', 'get', 'connectivity', key)
        # Remove only the CLI's terminator, not any character belonging to a value.
        if not raw.endswith('\n') or raw[:-1] != value or '\r' in value or '\n' in value:
            raise ValueError('captive_portal_backup_invalid')
    return values


def _closed_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError()
        result[key] = value
    return result


def _wifi_state(adb):
    # Existing test-APK observation mode reads ConnectivityManager only. It
    # returns before AndroidJUnitRunner and never installs portal overrides.
    raw = _shell(adb, 'am', 'instrument', '-w', '-r', '-e', 'observeFixtureWifi', 'true',
                 'io.syn443.android.test/io.syn443.android.EnrollmentDriver')
    values = [match.group(1) for line in raw.splitlines() if (match := re.fullmatch(
        r'INSTRUMENTATION_RESULT: wifiEligibility=(eligible|missing|unavailable|unvalidated|metered|unstable)', line))]
    if len(values) != 1 or 'INSTRUMENTATION_CODE: -1' not in raw.splitlines():
        raise ValueError('captive_portal_restore_failed')
    return values[0]


def _path():
    try:
        root = Path(os.environ['RUNNER_TEMP'])
    except KeyError:
        raise ValueError('captive_portal_backup_invalid') from None
    if not root.is_absolute():
        raise ValueError('captive_portal_backup_invalid')
    return root / 'syn443-captive-portal-private' / 'device-config.json'


def _context(serial):
    try:
        run, attempt = int(os.environ['GITHUB_RUN_ID']), int(os.environ['GITHUB_RUN_ATTEMPT'])
        if run <= 0 or attempt <= 0:
            raise ValueError()
        return {'schemaVersion': 1, 'run': run, 'attempt': attempt, 'serial': serial}
    except (KeyError, ValueError):
        raise ValueError('captive_portal_backup_invalid') from None


def backup(adb):
    serial = require_api35(adb)
    path = _path()
    if path.is_symlink() or path.parent.is_symlink() or path.exists():
        raise ValueError('captive_portal_backup_pending')
    payload = {**_context(serial), 'values': _values(adb)}
    path.parent.mkdir(mode=0o700, exist_ok=True)
    data = json.dumps(payload, ensure_ascii=True, separators=(',', ':')).encode('ascii')
    try:
        with path.open('xb') as stream:
            os.chmod(path, 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError:
        raise ValueError('captive_portal_backup_unavailable') from None


def restore(adb):
    path = _path()
    if not path.exists() and not path.is_symlink():
        return
    serial = require_api35(adb)
    try:
        if path.is_symlink() or path.parent.is_symlink() or path.stat().st_size > 16384:
            raise ValueError()
        payload = json.loads(path.read_bytes(), object_pairs_hook=_closed_object)
        expected = _context(serial)
        if (not isinstance(payload, dict) or set(payload) != {*expected, 'values'}
                or any(type(payload.get(key)) is not int for key in ('schemaVersion', 'run', 'attempt'))
                or any(payload[key] != value for key, value in expected.items())
                or not isinstance(payload['values'], dict) or set(payload['values']) != set(KEYS)
                or any(value is not None and (not isinstance(value, str)
                       or len(value.encode('utf-8')) > 2048 or any(c in value for c in '\x00\r\n'))
                       for value in payload['values'].values())):
            raise ValueError()
        original = payload['values']
    except (OSError, ValueError, TypeError, UnicodeError):
        raise ValueError('captive_portal_backup_invalid') from None
    # Killing the adb client does not stop instrumentation. Retire its exact
    # synthetic package owners before restoring, so a late writer cannot
    # reinstall the overrides after an outer timeout or interrupted Python.
    _shell(adb, 'am', 'force-stop', 'io.syn443.android.test')
    _shell(adb, 'am', 'force-stop', 'io.syn443.android')
    query = ('pidof io.syn443.android io.syn443.android:controller io.syn443.android:engine '
             'io.syn443.android.test io.syn443.android.test:acceptance 2>/dev/null || true')
    until = time.monotonic() + 5
    while _output([*adb, 'shell', query]).strip():
        if time.monotonic() >= until:
            raise ValueError('captive_portal_owner_not_retired')
        time.sleep(0.1)
    current = _values(adb)
    failed = False
    for key in KEYS:
        if current[key] == original[key]:
            continue
        try:
            if original[key] is None:
                _shell(adb, 'device_config', 'delete', 'connectivity', key)
            else:
                _shell(adb, 'device_config', 'put', 'connectivity', key, original[key])
        except ValueError:
            failed = True  # Still attempt the other owned keys.
    try:
        failed = failed or _values(adb) != original
    except ValueError:
        failed = True
    if failed:
        raise ValueError('captive_portal_restore_failed')
    # NetworkMonitor caches the URLs at construction. Even an interrupted
    # Kotlin finally may have restored properties but not yet replaced that
    # monitor, so always observe disabled Wi-Fi before enabling it again.
    try:
        try:
            _shell(adb, 'svc', 'wifi', 'disable')
            until = time.monotonic() + 10
            while _wifi_state(adb) != 'missing':
                if time.monotonic() >= until:
                    raise ValueError()
                time.sleep(0.1)
        finally:
            _shell(adb, 'svc', 'wifi', 'enable')
        until = time.monotonic() + 35
        while _wifi_state(adb) != 'eligible':
            if time.monotonic() >= until:
                raise ValueError()
            time.sleep(0.1)
    except ValueError:
        raise ValueError('captive_portal_restore_failed') from None
    try:
        path.unlink()
    except OSError:
        raise ValueError('captive_portal_restore_failed') from None
