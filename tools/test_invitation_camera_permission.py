import os
import subprocess
import unittest
import xml.etree.ElementTree as ET
from unittest.mock import patch

import run_invitation_camera_permission as camera


class CameraPermissionTest(unittest.TestCase):
    def setUp(self):
        # Tests always supply synthetic ADB observations, even on a machine
        # where a real device or a different emulator happens to be present.
        self.enterContext(patch.object(camera, 'adb', side_effect=AssertionError('Unmocked ADB')))
        self.enterContext(patch.object(camera, 'tap', side_effect=AssertionError('Unexpected tap')))
        self.enterContext(patch.object(camera, 'tree', side_effect=AssertionError('Unexpected UI observation')))
        self.now = 0
        self.enterContext(patch.object(camera.time, 'monotonic', side_effect=lambda: self.now))
        self.enterContext(patch.object(camera.time, 'sleep', side_effect=self.advance))

    def advance(self, delay):
        self.now += delay

    def test_preflight_queries_current_user_without_launching_target_instrumentation(self):
        with patch.object(camera, 'adb', side_effect=[b'10\n', b'-1\n']) as adb:
            camera.require_initial_camera_denied()
        self.assertEqual([c.args for c in adb.call_args_list], [
            ('shell', 'am', 'get-current-user'),
            ('shell', 'dumpsys', 'package', 'check-permission', 'android.permission.CAMERA', camera.PACKAGE, '10'),
        ])
        for replies in ([b'0', b'0'], [b'0', b'unknown'], [b'not-a-user']):
            with self.subTest(replies=replies), patch.object(camera, 'adb', side_effect=replies), self.assertRaises(AssertionError):
                camera.require_initial_camera_denied()

    def test_missing_runtime_row_requires_installed_request_and_current_denied_grant(self):
        fresh = b'  Package [io.syn443.android] (abc):\n    requested permissions:\n      android.permission.CAMERA\n'
        with patch.object(camera, 'adb', side_effect=[fresh,b'0',b'-1']):
            self.assertEqual((False,False),camera.installed_camera_state())
        for bad in (fresh.replace(b'io.syn443.android', b'example.other'),
                    fresh.replace(b'android.permission.CAMERA', b'android.permission.INTERNET'),
                    fresh+b'      android.permission.CAMERA: granted=unknown\n'):
            with patch.object(camera, 'adb', return_value=bad), self.assertRaises(AssertionError):
                camera.installed_camera_state()
        with patch.object(camera, 'adb', side_effect=[fresh,b'0',b'0']), self.assertRaises(AssertionError):
            camera.installed_camera_state()

    def test_denial_must_be_an_explicit_android_decision(self):
        self.assertEqual((False, False), camera.camera_state(b'  android.permission.CAMERA: granted=false\r\n'))
        prefix = b'android.permission.CAMERA: granted=false, flags=['
        self.assertEqual((False, False), camera.camera_state(prefix + b' USER_SENSITIVE_WHEN_DENIED]'))
        self.assertEqual((False, True), camera.camera_state(prefix + b' USER_SET|USER_SENSITIVE_WHEN_DENIED]'))
        self.assertEqual((True, True), camera.camera_state(prefix.replace(b'false', b'true') + b' USER_SET]'))
        with self.assertRaises(AssertionError):
            camera.camera_state(prefix + b']\n' + prefix + b']')

    def test_only_the_visible_syn443_camera_request_may_be_denied(self):
        owner = 'com.android.permissioncontroller'
        def node(name, text=''):
            return ET.Element('node', {'package': owner, 'enabled': 'true', 'clickable': 'true',
                                       'resource-id': owner + ':id/' + name, 'text': text, 'bounds': '[10,10][50,50]'})
        message = node('permission_message', 'Allow SYN443 to take pictures and record video?')
        button = node('permission_deny_button')
        button.set('bounds', '[10,60][50,100]')
        self.assertIs(button, camera.camera_deny_target([message, button]))
        for nodes in ([button], [message, button, button], [node('permission_message', 'Allow SYN443 to send notifications?'), button],
                      [node('permission_message', 'Allow a different app to use your camera?'), button]):
            self.assertIsNone(camera.camera_deny_target(nodes))

    def test_screen_diagnostic_uses_only_fixed_categories(self):
        for package, label in [(camera.PACKAGE,'enrollment'),('com.android.systemui','system_ui'),
                               ('com.android.launcher3','launcher'),('com.android.permissioncontroller','permission'),
                               ('private.example','other')]:
            self.assertEqual(label, camera.visible_owner([ET.Element('node', package=package)]))


    def test_camera_error_never_taps_or_logs_dynamic_content(self):
        nodes = [ET.Element('node', package='android', text='private-dialog-content',
                            **{'resource-id': 'android:id/aerr_close'}),
                 ET.Element('node', package='private.example', text='private-other-content')]
        with patch.object(camera, 'tree', return_value=ET.Element('hierarchy')) as tree, \
                patch.object(camera, 'display_size', return_value=(100, 200)), \
                patch.object(camera, 'installed_camera_state', return_value=(False, False)), \
                patch.object(camera, 'anr_owner_diagnostic',
                             return_value={'category': 'syn443_app', 'correlated': True}) as owner, \
                patch.object(camera, 'observe_recent_crash_events', return_value=['other']), \
                patch.object(camera, 'tap') as tap, \
                patch('builtins.print') as emit:
            tree.return_value.extend(nodes)
            with self.assertRaisesRegex(AssertionError, 'application crash or ANR'):
                camera.find_node(lambda node: False, 'open scanner', recover_initial_focus=True)
            with self.assertRaisesRegex(AssertionError, 'application crash or ANR'):
                camera.deny_camera()
            self.assertEqual(2, owner.call_count)
            tap.assert_not_called()
            for call, stage in zip(emit.call_args_list, ('open scanner', 'deny permission'), strict=True):
                self.assertIn(stage, call.args[0])
                self.assertIn('aerr_close', call.args[0])
                self.assertNotIn('private-', call.args[0])
                self.assertNotIn('private.example', call.args[0])

    @staticmethod
    def launcher_tree(owner='com.android.launcher3'):
        root = ET.Element('hierarchy')
        frame = ET.SubElement(root, 'node', package=owner, bounds='[0,0][100,200]')
        ET.SubElement(frame, 'node', package=owner, enabled='true', bounds='[0,0][100,180]')
        ET.SubElement(frame, 'node', package='private.widget', enabled='true', bounds='[0,180][100,200]')
        return root

    def test_preinstall_launcher_is_read_only_on_legacy_and_current_window_formats(self):
        for sdk, owner, component in (
                (29, 'com.android.launcher3', '.Launcher'),
                (35, 'com.android.launcher3', '.uioverrides.QuickstepLauncher'),
                (37, 'com.google.android.apps.nexuslauncher', '.NexusLauncherActivity')):
            unlocked = b'mKeyguardShowing=false mAodShowing=false\n'
            window = f'mCurrentFocus=Window{{abc u0 {owner}/{component}}}\n'.encode('ascii')
            window_command = ('shell', 'dumpsys', 'window')
            if sdk != 29:
                window_command += ('displays',)
            reads = {
                ('emu', 'avd', 'name'): b'syn443-ci\nOK\n',
                ('shell', 'getprop', 'ro.hardware'): b'ranchu',
                ('shell', 'id', '-u'): b'2000\n',
                ('shell', 'dumpsys', 'activity', 'activities'): b'' if sdk == 29 else unlocked,
                window_command: unlocked + window if sdk == 29 else window,
                ('shell', 'wm', 'size'): b'Physical size: 100x200\n',
            }
            with self.subTest(sdk=sdk), patch.dict(os.environ, GITHUB_ACTIONS='true', SYN443_CI_AVD='syn443-ci'), \
                    patch.object(camera, 'adb', side_effect=lambda *args, **kwargs: reads[args]), \
                    patch.object(camera, 'preinstall_tree', side_effect=lambda deadline: (self.launcher_tree(owner), None)) as snapshots, \
                    patch('builtins.print') as emit:
                camera.main(before_install=True)
                self.assertEqual(2, snapshots.call_count)
                emit.assert_called_once_with('Pre-install launcher ready', flush=True)

    def test_preinstall_stability_requires_matching_window_and_visible_launcher_content(self):
        ready = 'launcher', ('com.android.launcher3', 'com.android.launcher3.Launcher', b'1')
        moved = 'launcher', (*ready[1][:2], b'2')
        valid = self.launcher_tree()
        mixed = self.launcher_tree()
        mixed.append(self.launcher_tree('private.overlay')[0])
        hidden = self.launcher_tree()
        hidden[0][0].set('visible-to-user', 'false')
        for first, last, snapshot in (
                (ready, moved, valid), (moved, moved, valid),
                (('keyguard', None), ('keyguard', None), valid),
                (('foreign', None), ('foreign', None), valid),
                (ready, ready, ET.Element('hierarchy')), (ready, ready, mixed),
                (ready, ready, self.launcher_tree('private.launcher')), (ready, ready, hidden)):
            with patch.object(camera, 'focused_window', side_effect=[ready, ready, first, last] + [ready] * 4), \
                    patch.object(camera, 'display_size', return_value=(100, 200)), \
                    patch.object(camera, 'preinstall_tree', side_effect=[(v, None) for v in (valid, snapshot, valid, valid)]) as trees:
                camera.await_preinstall_launcher(self.now + 3)
                self.assertEqual(4, trees.call_count)

    def test_preinstall_rejects_wrong_environment_and_never_accepts_a_late_sample(self):
        with patch.dict(os.environ, GITHUB_ACTIONS='false'), patch.object(camera, 'adb') as adb, \
                self.assertRaises(AssertionError):
            camera.main(before_install=True)
        adb.assert_not_called()
        for replies in ([b'other\nOK\n'], [b'syn443-ci\nOK\n', b'other'], [b'syn443-ci\nOK\n', b'goldfish', b'0']):
            with patch.dict(os.environ, GITHUB_ACTIONS='true', SYN443_CI_AVD='syn443-ci'), \
                    patch.object(camera, 'adb', side_effect=replies), patch.object(camera, 'preinstall_tree') as trees, \
                    self.assertRaises(AssertionError):
                camera.main(before_install=True)
            trees.assert_not_called()
        ready = 'launcher', ('com.android.launcher3', 'com.android.launcher3.Launcher', b'1')
        def delayed_tree(deadline):
            self.advance(.5)
            return self.launcher_tree(), None
        with patch.object(camera, 'focused_window', return_value=ready), \
                patch.object(camera, 'display_size', return_value=(100, 200)), \
                patch.object(camera, 'preinstall_tree', side_effect=delayed_tree) as trees, \
                self.assertRaisesRegex(AssertionError, 'Pre-install launcher not ready'):
            camera.await_preinstall_launcher(self.now + 1.5)
        self.assertEqual(2, trees.call_count)

    def test_preinstall_stops_immediately_on_an_error_in_an_unknown_window(self):
        root = ET.Element('hierarchy')
        ET.SubElement(root, 'node', {'package': 'android', 'resource-id': 'android:id/aerr_close',
                                    'text': 'private-dialog-content'})
        with patch.object(camera, 'focused_window', return_value=('unknown', None)), \
                patch.object(camera, 'preinstall_tree', return_value=(root, None)) as trees, \
                patch.object(camera, 'anr_owner_diagnostic', return_value={'category': 'unknown'}), \
                patch.object(camera, 'observe_recent_crash_events', return_value=[]), \
                patch('builtins.print') as emit, self.assertRaisesRegex(AssertionError, 'application crash or ANR'):
            camera.await_preinstall_launcher(self.now + 60)
        trees.assert_called_once_with(self.now + 60)
        self.assertIn('before APK installation', emit.call_args.args[0])
        self.assertNotIn('private-dialog-content', emit.call_args.args[0])

    def test_preinstall_boot_gaps_require_two_new_fresh_hierarchies(self):
        ready = 'launcher', ('com.android.launcher3', 'com.android.launcher3.Launcher', b'1')
        root = ET.tostring(self.launcher_tree())
        reports = (b'ERROR: null root node returned by UiTestAutomationBridge.\r\n',
                   b'ERROR: could not get idle state.\n', b'', None, b'', None, None)
        calls, replies, keys = [], [], []
        for i, report in enumerate(reports):
            key = f'{i:016x}'
            keys.append(key)
            path = '/data/local/tmp/syn443-launcher-' + key + '.xml'
            clean = ('shell', 'rm', '-f', path)
            calls.extend([('shell', 'getprop', 'ro.hardware'), clean, ('shell', 'uiautomator', 'dump', path),
                          ('shell', 'cat', path), clean])
            unavailable = subprocess.CalledProcessError(
                1, ['adb'], output=f'cat: {path}: No such file or directory\r\n'.encode('ascii'))
            replies.extend([b'ranchu', b'', report or b'', root if report is None else unavailable, b''])
        with patch.object(camera, 'focused_window', return_value=ready) as focus, \
                patch.object(camera, 'display_size', return_value=(100, 200)), \
                patch.object(camera.secrets, 'token_hex', side_effect=keys), \
                patch.object(camera, 'adb', side_effect=replies) as adb, patch('builtins.print') as emit:
            camera.await_preinstall_launcher(self.now + 60)
        self.assertEqual([call.args for call in adb.call_args_list], calls)
        self.assertEqual(focus.call_count, 2 * len(reports))
        self.assertEqual([call.args[0] for call in emit.call_args_list],
                         ['Pre-install launcher pending: ' + reason
                          for reason in ('null_root', 'not_idle', 'missing_file', 'missing_file')])

    def test_preinstall_never_reuses_xml_or_treats_adb_failures_as_boot(self):
        key = 'b' * 16
        path = '/data/local/tmp/syn443-launcher-' + key + '.xml'
        missing = f'cat: {path}: No such file or directory'.encode('ascii')
        idle = b'ERROR: could not get idle state.'
        def failed(message, code=1):
            return subprocess.CalledProcessError(code, ['adb'], output=message)
        for replies, reason in (
                ([b'', failed(b'cat: private-value: No such file or directory')], 'read_failed'),
                ([idle, failed(b'Permission denied')], 'read_failed'),
                ([idle, failed(missing, 2)], 'read_failed'),
                ([b'private-value', failed(missing)], 'unexpected_missing_file'),
                ([idle, ET.tostring(self.launcher_tree())], 'contradictory_dump'),
                ([b'', b'<hierarchy>'], 'invalid_xml'), ([b'', b'<old/>'], 'invalid_xml'),
                ([b'', b'x' * 1_048_577], 'read_oversized'),
                ([failed(b'private-value')], 'dump_failed'),
                ([subprocess.TimeoutExpired('private-value', 1)], 'dump_timeout'),
                ([OSError('private-value')], 'dump_transport')):
            with self.subTest(reason=reason), patch.object(camera.secrets, 'token_hex', return_value=key), \
                    patch.object(camera, 'adb', side_effect=[b'goldfish', b'', *replies, b'']) as adb, \
                    patch.object(camera, 'focused_window', return_value=('unknown', None)), \
                    self.assertRaisesRegex(AssertionError, reason) as failure:
                camera.await_preinstall_launcher(self.now + 60)
            self.assertNotIn('private-value', str(failure.exception))
            self.assertEqual(adb.call_args.args, ('shell', 'rm', '-f', path))
            self.assertEqual(adb.call_count, 3 + len(replies))

    def test_preinstall_system_error_is_fatal_even_without_an_xml_root(self):
        unlocked = b'mKeyguardShowing=false\n'
        ready = b'mCurrentFocus=Window{abc u0 com.android.launcher3/.Launcher}\n'
        for title in (b'Application Not Responding', b'Application Error', b'Application Crash'):
            window = b'mCurrentFocus=Window{bed u0 ' + title + b': private-value}\n'
            for before in (True, False):
                replies = ([b'mKeyguardShowing=true\n', window] if before else
                           [unlocked, ready, unlocked, ready + window])
                with self.subTest(title=title, before=before), \
                        patch.object(camera, 'adb', side_effect=replies), \
                        patch.object(camera, 'preinstall_tree', return_value=(None, 'not_idle')) as trees, \
                        patch('builtins.print') as emit, \
                        self.assertRaisesRegex(AssertionError, 'application crash or ANR') as failure:
                    camera.await_preinstall_launcher(self.now + 60)
                self.assertEqual(trees.call_count, 0 if before else 1)
                self.assertNotIn('private-value', str(failure.exception))
                emit.assert_not_called()

    def test_preinstall_missing_root_never_renews_the_deadline(self):
        with patch.object(camera, 'focused_window', return_value=('unknown', None)), \
                patch.object(camera, 'preinstall_tree', return_value=(None, 'null_root')), \
                patch('builtins.print') as emit, self.assertRaisesRegex(AssertionError, 'not ready: null_root'):
            camera.await_preinstall_launcher(self.now + 60)
        self.assertEqual(self.now, 60)
        emit.assert_called_once_with('Pre-install launcher pending: null_root', flush=True)
        with patch.object(camera, 'adb', return_value=b'ranchu') as adb:
            self.assertEqual(camera._preinstall_read(self.now + .25, 'hardware', 'shell', 'getprop', 'ro.hardware'),
                             b'ranchu')
            adb.assert_called_once_with('shell', 'getprop', 'ro.hardware', timeout=.25)
            with self.assertRaisesRegex(AssertionError, 'not ready: deadline'):
                camera._preinstall_read(self.now, 'hardware', 'shell', 'getprop', 'ro.hardware')
            self.assertEqual(adb.call_count, 1)

    def test_launcher_check_runs_once_before_installs_and_real_denial_still_follows(self):
        lines = (camera.ROOT / 'tools/run_emulator_tests.sh').read_text(encoding='utf-8').splitlines()
        wait = 'timeout 90s python3 tools/run_invitation_camera_permission.py --before-install'
        denial = 'python3 tools/run_invitation_camera_permission.py'
        self.assertEqual(1, lines.count(wait))
        self.assertEqual(1, lines.count(denial))
        self.assertLess(lines.index('adb -e shell wm dismiss-keyguard'), lines.index(wait))
        installs = [i for i, line in enumerate(lines) if line.startswith('adb -e install -r ')]
        self.assertLess(lines.index(wait), installs[0])
        self.assertLess(installs[1], lines.index(denial))
        self.assertLess(lines.index(denial), installs[2])

    def test_preexisting_system_error_fails_before_enrollment_launch(self):
        root = ET.Element('hierarchy')
        ET.SubElement(root, 'node', {'package': 'android', 'resource-id': 'android:id/aerr_wait'})
        with patch.dict(os.environ, GITHUB_ACTIONS='true', SYN443_CI_AVD='syn443-ci'), \
                patch.object(camera, 'adb', side_effect=[b'syn443-ci\nOK\n', b'ranchu', b'', b'']), \
                patch.object(camera, 'require_initial_camera_denied'), \
                patch.object(camera, 'installed_camera_state', return_value=(False, False)), \
                patch.object(camera, 'tree', return_value=root), \
                patch.object(camera, 'anr_owner_diagnostic', return_value={'category': 'unknown'}), \
                patch.object(camera, 'observe_recent_crash_events', return_value=[]), \
                patch.object(camera, 'start_enrollment') as launch, \
                patch.object(camera, 'tap') as tap, patch('builtins.print') as emit:
            with self.assertRaisesRegex(AssertionError, 'application crash or ANR'):
                camera.main()
            launch.assert_not_called()
            tap.assert_not_called()
            self.assertIn('before enrollment launch', emit.call_args.args[0])

    def test_only_disposable_ci_avd_can_enter_the_workflow(self):
        with patch.dict(os.environ, GITHUB_ACTIONS='false'), patch.object(camera, 'adb') as adb:
            with self.assertRaises(AssertionError):
                camera.main()
            adb.assert_not_called()
        with patch.dict(os.environ, GITHUB_ACTIONS='true', SYN443_CI_AVD='syn443-ci'), \
                patch.object(camera, 'adb', return_value=b'other\nOK\n') as adb:
            with self.assertRaises(AssertionError):
                camera.main()
            adb.assert_called_once_with('emu', 'avd', 'name')

    def test_only_unique_unlocked_primary_user_components_have_window_identity(self):
        unlocked = b'mKeyguardShowing=false\n'
        for package in sorted(camera.PERMISSION_OWNERS):
            for name in ('.permission.ui.GrantPermissionsActivity', package + '.permission.ui.GrantPermissionsActivity',
                         'com.android.permissioncontroller.permission.ui.GrantPermissionsActivity'):
                window = f'mCurrentFocus=Window{{f00 u0 {package}/{name}}}\n'.encode()
                with patch.object(camera, 'adb', side_effect=[unlocked, window]):
                    category, identity = camera.focused_window()
                self.assertEqual('permission', category)
                self.assertEqual((package, b'f00'), (identity[0], identity[2]))
        for name, category in (('io.syn443.android/.EnrollmentActivity', 'enrollment'),
                               ('io.syn443.android/io.syn443.android.EnrollmentActivity', 'enrollment'),
                               ('com.android.launcher3/.Launcher', 'launcher'),
                               ('com.google.android.apps.nexuslauncher/.NexusLauncherActivity', 'launcher')):
            window = f'mCurrentFocus=Window{{ab u0 {name}}}\n'.encode()
            with patch.object(camera, 'adb', side_effect=[unlocked, window]):
                self.assertEqual(category, camera.focused_window()[0])
        window = b'mCurrentFocus=Window{abc u0 com.android.permissioncontroller/.permission.ui.GrantPermissionsActivity}\n'
        for activity, report in (
            (b'', window), (b'mKeyguardShowing=true', window), (unlocked + b'mAodShowing=true', window),
            (unlocked, window + b'mKeyguardGoingAway=true'), (unlocked, window + window),
            (unlocked, window.replace(b'u0', b'u10')), (unlocked, window.replace(b'GrantPermissions', b'Other')),
            (unlocked, window.replace(b'com.android.', b'foreign.')), (unlocked, b'mCurrentFocus=null'),
            (unlocked, b'x' * 1_048_577),
        ):
            with patch.object(camera, 'adb', side_effect=[activity, report]):
                self.assertIsNone(camera.focused_window()[1])

    def test_display_reply_must_be_fresh_exact_and_from_test_apk(self):
        key = 'a' * 16
        with patch.object(camera.secrets, 'token_hex', return_value=key):
            for state in ('awake', 'asleep', 'off', 'locked'):
                reply = ('Result: Bundle[{result=' + key + '_' + state + '}]').encode()
                with patch.object(camera, 'adb', return_value=reply) as query:
                    self.assertEqual(state, camera.display_state())
                    query.assert_called_once_with('shell', 'content', 'call', '--uri',
                        'content://io.syn443.android.test.traffic', '--method', 'enrollmentDisplay',
                        '--arg', key, timeout=4)
            for bad in (b'', b'Result: Bundle[{result=0123456789abcdef_awake}]',
                        b'Result: Bundle[{result=aaaaaaaaaaaaaaaa_awake, extra=true}]',
                        b'Result: Bundle[{result=aaaaaaaaaaaaaaaa_unknown}]',
                        b'Result: Bundle[{result=invalid_display}]'):
                with patch.object(camera, 'adb', return_value=bad):
                    self.assertEqual('unavailable', camera.display_state())
            with patch.object(camera, 'adb', side_effect=subprocess.TimeoutExpired('test', 4)):
                self.assertEqual('unavailable', camera.display_state())

    def test_unconfirmed_primary_display_cannot_launch_enrollment(self):
        for state in ('asleep', 'off', 'locked', 'unavailable'):
            with patch.object(camera, 'display_state', return_value=state), self.assertRaisesRegex(
                    AssertionError, 'display_' + state):
                camera.start_enrollment(self.now + 1)

    def test_enrollment_waits_for_a_stable_awake_launcher_and_requires_exact_acknowledgment(self):
        launcher = 'launcher', ('com.android.launcher3', 'com.android.launcher3.Launcher', b'1')
        with patch.object(camera, 'display_state', side_effect=['asleep'] + ['awake'] * 3) as displays, \
                patch.object(camera, 'adb', return_value=b'Status: ok\r\n') as adb, \
                patch.object(camera, 'focused_window', side_effect=[('keyguard', None), launcher, launcher]):
            camera.start_enrollment(45)
            self.assertEqual(('shell', 'am', 'start', '-W'), adb.call_args.args[:4])
            self.assertEqual(4, displays.call_count)
            self.assertEqual(1, adb.call_count)
        for reply, category in ((b'Status: timeout\n', 'activity_timeout'),
                                (b'Status: private-token', 'unknown_status'),
                                (b'private-token', 'missing_status'),
                                (b'Status: ok\nStatus: ok\n', 'ambiguous_status'),
                                (b'Error: private-token\nStatus: ok\n', 'activity_error'),
                                (subprocess.TimeoutExpired('private-token', 1), 'command_timeout'),
                                (OSError('private-token'), 'command_failed')):
            with patch.object(camera, 'adb', side_effect=[reply]), patch.object(camera, 'await_launcher'), \
                    self.assertRaisesRegex(AssertionError, category) as error:
                camera.start_enrollment(45)
            self.assertNotIn('private-token', str(error.exception))

    def test_keyguard_requires_explicit_consistent_false_even_on_legacy_window_dump(self):
        unlocked = b'mKeyguardShowing=false, mAodShowing=false\n'
        focus = b'mCurrentFocus=Window{abc u0 com.android.launcher3/.uioverrides.QuickstepLauncher}\n'
        for activity, windows in ((b'', unlocked + focus), (unlocked, focus), (unlocked, unlocked + focus)):
            with patch.object(camera, 'adb', side_effect=[activity, windows]) as adb:
                self.assertEqual('launcher', camera.focused_window()[0])
                if not activity:
                    self.assertEqual(('shell', 'dumpsys', 'window'), adb.call_args.args)
        for invalid in (b'true', b'falsex', b'False', b'unknown', b'', b'false,private', b'false;'):
            with patch.object(camera, 'adb', side_effect=[unlocked, focus + b'mKeyguardShowing=' + invalid]):
                self.assertEqual(('keyguard', None), camera.focused_window())
        self.assertFalse(camera.unlocked(b'mKeyguardShowing=unknown', unlocked))
        self.assertFalse(camera.unlocked(b'mKeyguardShowing', unlocked))
        self.assertFalse(camera.unlocked(b'mAodShowing=false', focus))

    def test_locked_or_unrecognized_display_does_not_start_enrollment(self):
        for category in ('keyguard', 'ambiguous', 'foreign', 'permission', 'unknown'):
            with patch.object(camera, 'focused_window', return_value=(category, None)), \
                    patch.object(camera, 'display_state', return_value='awake') as state, \
                    self.assertRaisesRegex(AssertionError, 'display not ready'):
                camera.start_enrollment(self.now + 1)
            self.assertGreater(state.call_count, 0)

    @staticmethod
    def prompt(owner='com.android.permissioncontroller'):
        root = ET.Element('hierarchy', rotation='0')
        for name, text, bounds in (
            ('permission_message', 'Allow SYN443 to take pictures and record video?', '[10,20][80,60]'),
            ('permission_deny_button', 'Deny', '[10,120][80,160]'),
            ('permission_allow_foreground_only_button', 'While using the app', '[10,70][80,110]'),
        ):
            ET.SubElement(root, 'node', package=owner, text=text, enabled='true',
                          clickable='false' if name == 'permission_message' else 'true',
                          bounds=bounds, **{'resource-id': owner + ':id/' + name})
        return root

    def test_camera_must_be_visible_unambiguous_and_in_bounds(self):
        for bounds in ('[-1,2][3,4]', '[0,0][10,11]', '[0,0][11,10]', '[2,2][2,3]', '[0,4][2,3]', '0 0 1 1'):
            self.assertIsNone(camera.visible_bounds(ET.Element('node', bounds=bounds), (10, 10)))
        self.assertEqual((0, 0, 10, 10), camera.visible_bounds(ET.Element('node', bounds='[0,0][10,10]'), (10, 10)))
        for index, field, value in ((0, 'text', 'Allow SYN443x to use your camera?'),
                                    (0, 'text', 'Allow SYN443 to access your photos and videos?'),
                                    (0, 'visible-to-user', 'false'), (1, 'visible-to-user', 'false'),
                                    (1, 'resource-id', 'foreign:id/permission_deny_button'),
                                    (1, 'package', 'com.google.android.permissioncontroller')):
            root = self.prompt()
            root[index].set(field, value)
            self.assertIsNone(camera.camera_deny_target(list(root)))
        root = self.prompt()
        ET.SubElement(root, 'node', package='other')
        self.assertIsNone(camera.camera_deny_target(list(root)))
        google = self.prompt('com.google.android.permissioncontroller')
        for node in google:
            node.set('resource-id', node.get('resource-id').replace('com.google.', 'com.'))
        self.assertIs(google[1], camera.camera_deny_target(list(google)))

    def test_recent_crash_events_keep_only_fixed_categories_and_bounded_scope(self):
        def event(time, process):
            return (time + b'.999  660  700 I am_crash: [0,2468,' + process +
                    b',0,IllegalStateException,private-detail,/private/path,10,0]\n')
        events = (event(b'1699999880', b'io.syn443.android:engine') +
                  event(b'1699999995', b'private.example') +
                  event(b'1699999879', b'com.android.systemui') +
                  event(b'1700000001', b'io.syn443.android:controller') +
                  b'1700000000.999  660  700 I am_crash: [malformed]\n')
        self.assertEqual(['other', 'syn443_engine', 'unrecognized'],
                         camera.recent_crash_event_categories(events, 1700000000))
        self.assertEqual([], camera.recent_crash_event_categories(b'', 1700000000))
        self.assertEqual(['oversized'], camera.recent_crash_event_categories(b'x' * 1_048_577, 1700000000))

    def test_deny_requires_two_fresh_matching_observations_then_user_set(self):
        root = self.prompt()
        package = root[0].get('package')
        first = 'permission', (package, 'grant', b'abc')
        second = 'permission', (package, 'grant', b'def')
        windows = iter([first, ('keyguard', None), first, second, second])
        trace = []

        def permission():
            trace.append('pm')
            return False, 'tap' in trace

        def hierarchy():
            trace.append('tree')
            return root

        def focus():
            trace.append('focus')
            return next(windows)

        with patch.object(camera, 'tree', side_effect=hierarchy), \
                patch.object(camera, 'installed_camera_state', side_effect=permission), \
                patch.object(camera, 'focused_window', side_effect=focus), \
                patch.object(camera, 'display_size', side_effect=lambda: (trace.append('size'), (100, 200))[1]), \
                patch.object(camera, 'tap', side_effect=lambda _: trace.append('tap')) as tap:
            camera.deny_camera()
            tap.assert_called_once_with(root[1])
        self.assertEqual(['pm', 'size', 'tree', 'focus'] * 5 + ['tap', 'pm'], trace)

    def test_each_layout_change_requires_a_new_matching_pair(self):
        roots = [self.prompt() for _ in range(6)]
        # First change the display size, then move one control per observation.
        for start, index, bounds in ((2, 0, '[10,20][81,60]'), (3, 1, '[10,120][81,160]'),
                                     (4, 2, '[10,70][81,110]')):
            for root in roots[start:]:
                root[index].set('bounds', bounds)
        window = ('permission', (roots[0][0].get('package'), 'grant', b'1'))
        with patch.object(camera, 'tree', side_effect=roots), \
                patch.object(camera, 'display_size', side_effect=[(100, 200)] + [(101, 200)] * 5), \
                patch.object(camera, 'focused_window', return_value=window), \
                patch.object(camera, 'tap') as tap, \
                patch.object(camera, 'installed_camera_state', side_effect=lambda: (False, tap.called)):
            camera.deny_camera()
            tap.assert_called_once_with(roots[-1][1])

    def test_changed_or_foreign_display_cannot_receive_a_denial_tap(self):
        root = self.prompt()
        valid = root[1].get('bounds')
        owner = root[0].get('package')
        focused = 'permission', (owner, 'grant', b'1')
        for focus, bounds, rotation in (
            (('permission', ('com.google.android.permissioncontroller', 'grant', b'2')), valid, '0'),
            (('foreign', None), valid, '0'), (('keyguard', None), valid, '0'),
            (focused, '[10,120][101,160]', '0'), (focused, valid, '1'),
            (focused, '[10,55][80,68]', '0'),  # message overlaps the edge
            (focused, '[10,75][80,135]', '0'),  # allow button covers the center
        ):
            root[1].set('bounds', bounds)
            root.set('rotation', rotation)
            with patch.object(camera, 'tree', return_value=root), \
                    patch.object(camera, 'display_size', return_value=(100, 200)), \
                    patch.object(camera, 'installed_camera_state', return_value=(False, False)), \
                    patch.object(camera, 'focused_window', return_value=focus), \
                    self.assertRaisesRegex(AssertionError, 'taps=0') as error:
                camera.deny_camera()
            self.assertNotIn(owner, str(error.exception))
        camera.tap.assert_not_called()

    def test_pending_denial_polls_only_package_manager_and_never_retries_a_decision(self):
        root = self.prompt()
        window = ('permission', (root[0].get('package'), 'grant', b'1'))
        for granted in (False, True):
            states = [(False, False)] * 4 + [(granted, True)]
            with self.subTest(granted=granted), patch.object(camera, 'tree', side_effect=[root, root]), \
                    patch.object(camera, 'display_size', side_effect=[(100, 200)] * 2), \
                    patch.object(camera, 'focused_window', side_effect=[window, window]), \
                    patch.object(camera, 'installed_camera_state', side_effect=states), \
                    patch.object(camera, 'tap') as tap:
                if granted:
                    with self.assertRaisesRegex(AssertionError, 'Camera was granted'):
                        camera.deny_camera()
                else:
                    camera.deny_camera()
                tap.assert_called_once_with(root[1])

    def test_retry_uses_two_new_snapshots_after_pause_and_presses_current_deny_center(self):
        roots = [self.prompt() for _ in range(4)]
        for root in roots[2:]:
            root[1].set('bounds', '[21,130][86,171]')
        window = ('permission', (roots[0][0].get('package'), 'grant', b'1'))
        observed = []

        def hierarchy():
            observed.append(self.now)
            return roots[len(observed) - 1]

        with patch.object(camera, 'tree', side_effect=hierarchy), \
                patch.object(camera, 'display_size', return_value=(100, 200)), \
                patch.object(camera, 'focused_window', return_value=window), \
                patch.object(camera, 'adb') as adb, patch.object(camera, 'tap') as tap, \
                patch.object(camera, 'installed_camera_state', side_effect=lambda: (False, adb.called)):
            camera.deny_camera()
            tap.assert_called_once_with(roots[1][1])
            self.assertEqual(4, len(observed))
            self.assertGreaterEqual(observed[2] - observed[1], 2)
            adb.assert_called_once_with('shell', 'input', 'touchscreen', 'swipe',
                                        '53', '150', '53', '150', '100', timeout=3)

    def test_tap_limit_interval_user_decision_and_deadline_are_enforced(self):
        root = self.prompt()
        window = ('permission', (root[0].get('package'), 'grant', b'1'))
        taps = []
        sampled = []

        def observe(pressed, deadline):
            sampled.append(self.now)
            self.assertEqual(window[1], pressed[0])
            self.assertEqual(45, deadline)
            return 'same_ready'

        with patch.object(camera, 'last_press_observation', side_effect=observe), \
                patch.object(camera, 'tree', return_value=root) as tree, \
                patch.object(camera, 'focused_window', return_value=window) as focus, \
                patch.object(camera, 'display_size', return_value=(1080, 1920)) as sizes, \
                patch.object(camera, 'installed_camera_state', return_value=(False, False)) as state, \
                patch.object(camera, 'tap', side_effect=lambda _: taps.append(('tap', self.now))), \
                patch.object(camera, 'short_press', side_effect=lambda _: taps.append(('press', self.now))):
            with self.assertRaisesRegex(AssertionError, 'taps=3') as failure:
                camera.deny_camera()
            self.assertIn("changes=['first', 'same_ready', 'same_ready'], after_last=same_ready", str(failure.exception))
            self.assertEqual(['tap', 'press', 'tap'], [kind for kind, _ in taps])
            self.assertEqual(1, len(sampled))
            self.assertGreaterEqual(sampled[0] - taps[-1][1], 2)
            self.assertEqual((6, 6, 6), (sizes.call_count, tree.call_count, focus.call_count))
            times = [t for _, t in taps]
            self.assertTrue(all(2 <= later - earlier for earlier, later in zip(times, times[1:])))
            self.assertTrue(all(t < 45 for t in times))
            self.assertGreaterEqual(self.now, 45)
            taps.clear()
            focus.side_effect = lambda: (self.advance(23), window)[1]
            with self.assertRaisesRegex(AssertionError, 'taps=0'):
                camera.deny_camera()
            for decision in ((False, True), (True, True), (True, False)):
                state.return_value = decision
                with self.assertRaises(AssertionError):
                    camera.deny_camera()
            self.assertFalse(taps)

    def test_denial_changes_track_each_confirmed_press_without_window_or_layout_data(self):
        root = self.prompt()
        moved = self.prompt()
        moved[1].set('bounds', '[11,120][81,160]')
        package = root[0].get('package')
        first = ('permission', (package, 'grant', b'abc123'))
        second = ('permission', (package, 'grant', b'def456'))
        with patch.object(camera, 'tree', side_effect=[root] * 4 + [moved] * 2), \
                patch.object(camera, 'focused_window', side_effect=[first] * 2 + [second] * 4), \
                patch.object(camera, 'display_size', return_value=(100, 200)), \
                patch.object(camera, 'installed_camera_state', return_value=(False, False)), \
                patch.object(camera, 'tap') as tap, patch.object(camera, 'short_press') as press, \
                patch.object(camera, 'last_press_observation', return_value='unavailable') as sample, \
                self.assertRaisesRegex(AssertionError, 'taps=3') as failure:
            camera.deny_camera()
        self.assertEqual([root[1], moved[1]], [call.args[0] for call in tap.call_args_list])
        press.assert_called_once_with(root[1])
        sample.assert_called_once()
        self.assertEqual(second[1], sample.call_args.args[0][0])
        message = str(failure.exception)
        self.assertIn("changes=['first', 'window_changed', 'layout_changed'], after_last=unavailable", message)
        self.assertIn("dispatch_ms=[0, 0, 0]", message)
        for private in (package, 'abc123', 'def456', moved[1].get('bounds'), root[0].get('text')):
            self.assertNotIn(private, message)

    def test_final_camera_snapshot_has_no_input_or_decision_authority_and_cleans_up(self):
        root = self.prompt()
        package = root[0].get('package')
        window = package, 'grant', b'abc123'
        pressed = window, camera.camera_layout(list(root), root[1], (100, 200))
        self.assertEqual('no_budget', camera.last_press_observation(pressed, 17))
        camera.adb.assert_not_called()
        moved = self.prompt()
        moved[2].set('bounds', '[11,70][81,110]')
        unsafe = self.prompt()
        unsafe.set('rotation', '1')
        ready = ('permission', window)
        xml = ET.tostring(root)
        for data, focus, expected in (
                (xml, ready, 'same_ready'),
                (xml, ('permission', (package, 'grant', b'def456')), 'window_changed'),
                (ET.tostring(moved), ready, 'layout_changed'),
                (ET.tostring(unsafe), ready, 'unsafe_layout'),
                (b'<hierarchy/>', ready, 'no_target'),
                (xml, ('keyguard', None), 'wrong_window'),
                (xml, ('unavailable', None), 'unavailable'),
                (b'<private-window/>', ready, 'unavailable'),
                (b'private-invalid-xml', ready, 'unavailable'),
                (b'x' * 1_048_577, ready, 'unavailable'),
                (subprocess.TimeoutExpired('private-error', 1), ready, 'unavailable')):
            replies = [b'ranchu', b'Physical size: 100x200\n', b'', data, b'']
            with self.subTest(expected=expected), patch.object(camera, 'adb', side_effect=replies) as adb, \
                    patch.object(camera, 'focused_window', return_value=focus), \
                    patch.object(camera, 'installed_camera_state') as state, patch('builtins.print') as report:
                self.assertEqual(expected, camera.last_press_observation(pressed, 20))
                state.assert_not_called()
                report.assert_not_called()
                calls = adb.call_args_list
                path = calls[2].args[-1]
                self.assertRegex(path, r'^/data/local/tmp/syn443-denial-[0-9a-f]{16}\.xml$')
                self.assertEqual([('shell', 'getprop', 'ro.hardware'), ('shell', 'wm', 'size'),
                                  ('shell', 'uiautomator', 'dump', path), ('shell', 'cat', path),
                                  ('shell', 'rm', '-f', path)], [item.args for item in calls])
                self.assertEqual([1, 3, 5, 1, 1], [item.kwargs['timeout'] for item in calls])
        camera.tap.assert_not_called()

    def test_last_press_always_has_one_read_even_if_settling_crosses_input_deadline(self):
        root = self.prompt()
        window = ('permission', (root[0].get('package'), 'grant', b'1'))
        for final, error in (((False, True), None), ((False, False), 'taps=3.*pm_reads_after_last_tap=1'),
                             ((True, True), 'Camera was granted'), ((True, False), 'Camera was granted')):
            self.now = 0
            taps = []
            reads = []
            snapshots = []

            def focus():
                snapshots.append(self.now)
                if len(snapshots) == 6:
                    self.now = 44.9
                return window

            def decision():
                if len(taps) < 3:
                    return False, False
                reads.append(self.now)
                return final

            def press(_):
                taps.append(self.now)

            with self.subTest(final=final), patch.object(camera, 'tree', return_value=root), \
                    patch.object(camera, 'focused_window', side_effect=focus), \
                    patch.object(camera, 'display_size', return_value=(100, 200)), \
                    patch.object(camera, 'installed_camera_state', side_effect=decision), \
                    patch.object(camera, 'tap', side_effect=press), \
                    patch.object(camera, 'short_press', side_effect=press):
                if error:
                    with self.assertRaisesRegex(AssertionError, error):
                        camera.deny_camera()
                else:
                    camera.deny_camera()
                self.assertEqual((6, 3, 1), (len(snapshots), len(taps), len(reads)))
                self.assertEqual(44.9, taps[-1])
                self.assertGreaterEqual(reads[0], 45)

    def test_package_manager_answer_is_checked_if_read_straddles_input_deadline(self):
        root = self.prompt()
        window = ('permission', (root[0].get('package'), 'grant', b'1'))

        def decision():
            if tap.called:
                self.assertLess(self.now, 45)
                self.advance(1)
                return False, True
            return False, False

        def press(_):
            self.now = 44.4

        with patch.object(camera, 'tree', side_effect=[root, root]), \
                patch.object(camera, 'focused_window', return_value=window), \
                patch.object(camera, 'display_size', return_value=(100, 200)), \
                patch.object(camera, 'tap', side_effect=press) as tap, \
                patch.object(camera, 'installed_camera_state', side_effect=decision):
            camera.deny_camera()
        tap.assert_called_once_with(root[1])
        self.assertGreater(self.now, 45)

    def test_failed_denial_never_sends_back_to_a_foreign_or_locked_window(self):
        for focus in ('permission', 'keyguard', 'foreign', 'launcher'):
            with patch.dict(os.environ, GITHUB_ACTIONS='true', SYN443_CI_AVD='syn443-ci'), \
                    patch.object(camera, 'adb', side_effect=[b'syn443-ci\nOK\n', b'ranchu', b'', b'']) as adb, \
                    patch.object(camera, 'require_initial_camera_denied'), \
                    patch.object(camera, 'installed_camera_state', return_value=(False, False)), \
                    patch.object(camera, 'tree', return_value=ET.Element('hierarchy')), \
                    patch.object(camera, 'start_enrollment'), patch.object(camera, 'find_node'), \
                    patch.object(camera, 'tap'), patch.object(camera, 'focused_window', return_value=(focus, None)), \
                    patch.object(camera, 'display_state', return_value='awake'), \
                    patch('builtins.print') as report, \
                    patch.object(camera, 'deny_camera', side_effect=AssertionError('no denial')), \
                    self.assertRaisesRegex(AssertionError, 'no denial'):
                camera.main()
            report.assert_called_once_with(f'Camera terminal focus={focus}, display=awake', flush=True)
            self.assertFalse(any('KEYCODE_BACK' in call.args for call in adb.call_args_list))

    def test_both_alternatives_and_instrumented_denial_still_required_for_evidence(self):
        enrollment = ET.Element('hierarchy')
        for text, kind in (('Сканировать QR', 'android.widget.Button'), ('QR из фото', 'android.widget.Button'),
                           ('', 'android.widget.EditText')):
            ET.SubElement(enrollment, 'node', package=camera.PACKAGE, enabled='true',
                          bounds='[100,100][700,180]', text=text, **{'class': kind})
        for decision in ('granted', 'denied'):
            report = f'INSTRUMENTATION_RESULT: cameraPermission={decision}\nINSTRUMENTATION_CODE: -1\n'.encode()
            replies = [b'syn443-ci\nOK\n', b'ranchu', b'', b'', b'EnrollmentActivity', b'', report]
            with patch.dict(os.environ, GITHUB_ACTIONS='true', SYN443_CI_AVD='syn443-ci'), \
                    patch.object(camera, 'adb', side_effect=replies) as adb, \
                    patch.object(camera, 'require_initial_camera_denied'), \
                    patch.object(camera, 'installed_camera_state', return_value=(False, False)), \
                    patch.object(camera, 'tree', side_effect=[ET.Element('hierarchy')] + [enrollment] * 3) as trees, \
                    patch.object(camera, 'display_size', return_value=(1080, 1920)), \
                    patch.object(camera, 'focused_window', return_value=('enrollment', ('app', 'enroll', b'a'))), \
                    patch.object(camera, 'start_enrollment'), patch.object(camera, 'deny_camera') as deny, \
                    patch.object(camera, 'tap') as tap, patch.object(camera, 'ROOT'), \
                    patch.object(camera.ET.ElementTree, 'write') as evidence:
                if decision == 'denied':
                    camera.main()
                    evidence.assert_called_once()
                else:
                    with self.assertRaises(AssertionError):
                        camera.main()
                    evidence.assert_not_called()
                self.assertEqual(4, trees.call_count)
                tap.assert_called_once_with(enrollment[0])
                deny.assert_called_once()
                self.assertIn('KEYCODE_BACK', adb.call_args_list[-2].args)
                self.assertIn('observeCameraPermission', adb.call_args.args)
