import json
import os
from pathlib import Path
import shlex
import tempfile
import unittest
from unittest.mock import patch

import captive_portal_settings as portal
REAL_OUTPUT = portal._output


class FakeAdb:
    def __init__(self):
        self.values = {portal.KEYS[0]: 'null', portal.KEYS[1]: "original ' value; $(synthetic)"}
        self.hardware, self.sdk, self.airplane = 'ranchu', '35', 'enabled'
        self.serial, self.avd = 'emulator-5554', 'syn443-ci'
        self.calls, self.writes, self.fail = [], [], set()
        self.wifi_enabled = True

    def __call__(self, command):
        self.calls.append(command)
        if command[-1] == 'get-serialno':
            return self.serial + '\n'
        if command[-3:] == ['emu', 'avd', 'name']:
            return self.avd + '\nOK\n'
        words = shlex.split(command[-1])
        if words == ['getprop', 'ro.hardware']:
            return self.hardware + '\n'
        if words == ['getprop', 'ro.build.version.sdk']:
            return self.sdk + '\n'
        if words == ['cmd', 'connectivity', 'airplane-mode']:
            return self.airplane + '\n'
        if words == ['device_config', 'list', 'connectivity']:
            return 'unrelated=private synthetic value\n' + ''.join(k + '=' + v + '\n' for k, v in self.values.items())
        if words[:3] == ['device_config', 'get', 'connectivity']:
            return self.values.get(words[3], 'null') + '\n'
        if words[:3] in (['device_config', 'put', 'connectivity'], ['device_config', 'delete', 'connectivity']):
            self.writes.append(words)
            if words[3] in self.fail:
                raise ValueError('captive_portal_settings_unavailable')
            if words[1] == 'put':
                self.values[words[3]] = words[4]
            else:
                self.values.pop(words[3], None)
            return ''
        if words[:2] == ['svc', 'wifi']:
            self.wifi_enabled = words[-1] == 'enable'
            return ''
        if words[:2] == ['am', 'instrument'] and 'observeFixtureWifi' in words:
            state = 'eligible' if self.wifi_enabled else 'missing'
            return 'INSTRUMENTATION_RESULT: wifiEligibility=' + state + '\nINSTRUMENTATION_CODE: -1\n'
        if words[:2] == ['am', 'force-stop'] or words[0] == 'pidof':
            return ''
        raise AssertionError('Unexpected synthetic ADB operation')


class CaptivePortalSettingsTest(unittest.TestCase):
    def test_android_fixture_keeps_the_public_sdk_notification_and_scoped_cli(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'app/src/androidTest/kotlin/io/syn443/android/Api35CaptivePortalAcceptance.kt').read_text(encoding='utf-8')
        self.assertNotIn('import android.provider.DeviceConfig', source)
        self.assertNotIn('startCaptivePortalApp', source)
        self.assertNotIn('hidden_api_policy', source)
        self.assertIn('GLOBAL_ACTION_NOTIFICATIONS', source)
        self.assertIn('"device_config", "put"', source)
        self.assertIn('"device_config", "delete"', source)
        self.assertIn('"android.permission.CHANGE_NETWORK_STATE"', source)
        self.assertNotIn('android.permission.NETWORK_SETTINGS', source)
        self.assertLess(source.index('Build.VERSION.SDK_INT == 35'), source.index('private val original = run {'))
        self.assertIn('executeShellCommandRwe("sh")', source)
        self.assertNotIn('executeShellCommand(command)', source)
        for operation in ('stdin.write(', 'stdout.read(', 'stderr.read('):
            self.assertLess(source.index('Os.poll('), source.index(operation))
        self.assertIn('AutoCloseInputStream(pipes[0])', source)
        self.assertIn('AutoCloseOutputStream(pipes[1])', source)
        self.assertIn('AutoCloseInputStream(pipes[2])', source)
        self.assertIn('minOf(512, script.size - written)', source)
        self.assertIn('if true; then\\n/system/bin/timeout -s KILL', source)
        self.assertIn('until - childSeconds * 1_000 - 500', source)
        self.assertIn('out.size() + count <= 65536', source)
        self.assertIn('err.size() + count <= 8192', source)
        self.assertIn('SYN443_PORTAL_EXIT=0\\n', source)
        self.assertIn('descriptors?.forEach { runCatching { it.close() } }', source)
        self.assertIn('SystemClock.elapsedRealtime() + 5_000', source)
        self.assertIn('restoreDeadline = SystemClock.elapsedRealtime() + 40_000', source)
        self.assertNotIn('Future.get(', source)
        # A framework RemoteViews title reports android, while its host must be
        # SystemUI. Never broaden title matching to a foreign app/window.
        self.assertIn('clickOwnedText(systemNotification = true)', source)
        self.assertIn('node.packageName?.toString() in setOf("android", "com.android.systemui")', source)
        self.assertIn('it.startsWith("Sign in to")', source)
        self.assertIn('if (root.packageName?.toString() != "com.android.systemui") return false', source)
        self.assertLess(source.index('if (root.packageName?.toString()'), source.index('visit(root, 0)'))
        self.assertIn('if (!node.isVisibleToUser || (requireClickable && !node.isClickable)) return false', source)
        self.assertIn('attempt(node, systemNotification)', source)
        self.assertIn('attempt(current, true)', source)
        self.assertIn('val current = parent ?: return@repeat', source)
        self.assertIn('if (stage.ordinal > notificationStage.ordinal)', source)
        for stage in ('NOTIFICATION_SHADE', 'NOTIFICATION_TITLE', 'NOTIFICATION_CLICKABLE'):
            self.assertIn('notificationCheckpoint(CaptivePortalStage.' + stage + ')', source)
        self.assertIn('++visited > 256 || depth > 16', source)
        self.assertIn('repeat(6)', source)
        self.assertIn('finally { root.recycle() }', source)

    def test_notification_tap_keeps_fresh_owner_geometry_and_pointer_release(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'app/src/androidTest/kotlin/io/syn443/android/Api35CaptivePortalAcceptance.kt').read_text(encoding='utf-8')
        fallback = source.split('private fun tapSystemTitle(', 1)[1].split('private fun url(', 1)[0]
        self.assertIn('return systemNotification && tapSystemTitle(node, matches)', source)
        self.assertLess(source.index('attempt(node, systemNotification)'), source.index('return systemNotification && tapSystemTitle(node, matches)'))
        for guard in ('SystemClock.elapsedRealtime() >= deadline', '!node.refresh()', '!node.isVisibleToUser',
                      '!node.isEnabled', '!matches(node)', 'currentRoot.packageName?.toString() != "com.android.systemui"',
                      'node.windowId != currentRoot.windowId', 'displays.size != 1',
                      'displays[0].displayId != Display.DEFAULT_DISPLAY', '!displays[0].isValid',
                      'size.x <= 0 || size.y <= 0', '!titleBounds.intersect(rootBounds)',
                      '!titleBounds.intersect(Rect(0, 0, size.x, size.y))', 'titleBounds.isEmpty'):
            self.assertIn(guard, fallback)
            self.assertLess(fallback.index(guard), fallback.index('MotionEvent.obtain('))
        self.assertIn('titleBounds.exactCenterX() to titleBounds.exactCenterY()', fallback)
        self.assertIn('finally { currentRoot.recycle() }', fallback)
        self.assertEqual(2, fallback.count('injectInputEvent('))
        self.assertIn('down.source = InputDevice.SOURCE_TOUCHSCREEN', fallback)
        self.assertIn('up.source = InputDevice.SOURCE_TOUCHSCREEN', fallback)
        self.assertIn('MotionEvent.ACTION_DOWN', fallback)
        self.assertIn('MotionEvent.ACTION_UP', fallback)
        self.assertLess(fallback.index('} finally {\n            down.recycle()'), fallback.index('MotionEvent.ACTION_UP'))
        self.assertIn('finally { up.recycle() }', fallback)
        self.assertIn('return (acceptedDown && acceptedUp)', fallback)
        self.assertIn('CaptivePortalStage.NOTIFICATION_VISIBLE', fallback)
        self.assertIn('if (it) notificationCheckpoint(CaptivePortalStage.NOTIFICATION_TAP)', fallback)
        self.assertNotIn('performGlobalAction', fallback)
        self.assertNotIn('startActivity', fallback)
        self.assertNotIn('asShell(', fallback)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.env = patch.dict(os.environ, {'RUNNER_TEMP': self.temp.name, 'GITHUB_ACTIONS': 'true',
            'SYN443_CI_AVD': 'syn443-ci', 'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '1'})
        self.env.start(); self.addCleanup(self.env.stop)
        self.adb = FakeAdb()
        self.output = patch.object(portal, '_output', self.adb)
        self.output.start(); self.addCleanup(self.output.stop)

    def test_snapshot_and_timeout_restore_keep_exact_values_absence_and_safe_shell_quoting(self):
        original = self.adb.values.copy()
        portal.backup(['adb', '-e'])
        snapshot = portal._path()
        self.assertTrue(snapshot.is_file())
        self.adb.values = dict.fromkeys(portal.KEYS, 'http://localhost:1234/synthetic')
        portal.restore(['adb', '-e'])
        self.assertEqual(original, self.adb.values)
        self.assertFalse(snapshot.exists())
        self.assertTrue(any(c[-1] == 'svc wifi disable' for c in self.adb.calls))
        self.assertTrue(any(c[-1] == 'svc wifi enable' for c in self.adb.calls))
        self.assertEqual(set(portal.KEYS), {w[3] for w in self.adb.writes})
        self.assertNotIn('unrelated', json.dumps(original))
        commands = [c[-1] for c in self.adb.calls]
        self.assertLess(commands.index('am force-stop io.syn443.android'),
                        next(i for i, c in enumerate(commands) if c.startswith('device_config put')))

    def test_guard_rejects_foreign_hardware_sdk_radio_serial_avd_and_environment_before_settings(self):
        for field, value in [('hardware', 'physical'), ('sdk', '29'), ('airplane', 'disabled'),
                             ('serial', 'phone'), ('avd', 'unowned-avd')]:
            with self.subTest(field=field):
                adb = FakeAdb(); setattr(adb, field, value)
                with patch.object(portal, '_output', adb), self.assertRaisesRegex(ValueError, '^captive_portal_requires_disposable_api35$'):
                    portal.backup(['adb', '-e'])
                self.assertFalse(any('device_config' in c[-1] for c in adb.calls))
        with patch.dict(os.environ, {'GITHUB_ACTIONS': 'false'}), self.assertRaises(ValueError):
            portal.backup(['adb', '-e'])

    def test_exact_already_restored_values_still_retire_cached_monitor_without_overwriting_backup(self):
        portal.backup(['adb', '-e'])
        before = portal._path().read_bytes()
        with self.assertRaisesRegex(ValueError, '^captive_portal_backup_pending$'):
            portal.backup(['adb', '-e'])
        self.assertEqual(before, portal._path().read_bytes())
        portal.restore(['adb', '-e'])
        self.assertFalse(self.adb.writes)
        self.assertTrue(any(c[-1] == 'svc wifi disable' for c in self.adb.calls))
        self.assertTrue(any(c[-1] == 'svc wifi enable' for c in self.adb.calls))

    def test_failure_still_attempts_other_keys_and_keeps_backup_for_outer_cleanup(self):
        original = self.adb.values.copy()
        portal.backup(['adb', '-e'])
        self.adb.values = dict.fromkeys(portal.KEYS, 'synthetic changed')
        self.adb.fail = {portal.KEYS[0]}
        with self.assertRaisesRegex(ValueError, '^captive_portal_restore_failed$'):
            portal.restore(['adb', '-e'])
        self.assertEqual(set(portal.KEYS), {w[3] for w in self.adb.writes})
        self.assertTrue(portal._path().exists())
        self.adb.fail.clear()
        portal.restore(['adb', '-e'])
        self.assertEqual(original, self.adb.values)
        self.assertFalse(portal._path().exists())

    def test_corrupt_foreign_and_duplicate_backup_cannot_write_any_setting(self):
        portal.backup(['adb', '-e'])
        path = portal._path(); original = path.read_bytes()
        for raw in [b'{}', b'not-json', original.replace(b'"run":123', b'"run":124'),
                    original.replace(b'"schemaVersion":1', b'"schemaVersion":1,"schemaVersion":1')]:
            with self.subTest(kind=len(raw)):
                path.write_bytes(raw)
                with self.assertRaisesRegex(ValueError, '^captive_portal_backup_invalid$'):
                    portal.restore(['adb', '-e'])
                self.assertFalse(self.adb.writes)
        path.write_bytes(original)
        portal.restore(['adb', '-e'])

    def test_unretired_instrumentation_cannot_race_restoration(self):
        portal.backup(['adb', '-e'])
        def held(command):
            if command[-1].startswith('pidof '):
                return 'synthetic-owner-still-present\n'
            return self.adb(command)
        with patch.object(portal, '_output', held), patch.object(portal.time, 'monotonic', side_effect=[0, 6]):
            with self.assertRaisesRegex(ValueError, '^captive_portal_owner_not_retired$'):
                portal.restore(['adb', '-e'])
        self.assertFalse(self.adb.writes)
        self.assertTrue(portal._path().exists())

    def test_multiline_or_duplicate_owned_property_is_rejected_before_mutation(self):
        with self.assertRaises(ValueError):
            portal.parse_values(portal.KEYS[0] + '=one\n' + portal.KEYS[0] + '=two\n')
        self.adb.values[portal.KEYS[0]] = 'one\nwrapped=value'
        with self.assertRaisesRegex(ValueError, '^captive_portal_backup_invalid$'):
            portal.backup(['adb', '-e'])
        self.assertFalse(self.adb.writes)
        self.assertFalse(portal._path().exists())

    def test_raw_subprocess_failure_never_publishes_command_or_setting_value(self):
        with patch.object(portal.subprocess, 'run', side_effect=OSError('private synthetic secret')):
            with self.assertRaisesRegex(ValueError, '^captive_portal_settings_unavailable$') as failure:
                REAL_OUTPUT(['synthetic-private-command'])
        self.assertNotIn('private', str(failure.exception))


if __name__ == '__main__':
    unittest.main()
