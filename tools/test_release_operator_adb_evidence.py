from contextlib import redirect_stdout
import base64
import hashlib
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from run_release_operator_consent import (
    ControlError, InstallerOperator, assert_shell_writes_denied, await_grant, content_reply_class, denied,
    open_unconsented_release, package_provider_class,
    operator_screen_class, operator_ui_class, operator_ui_failure, press, verify_static_operator_transport,
)


def reply(stdout=b"", stderr=b"", returncode=0):
    return subprocess.CompletedProcess((), returncode, stdout, stderr)


PACKAGE_DUMP = b"""ContentProvider Authorities:
  [io.syn443.operator.read]:
    Provider{abc123 io.syn443.android/.vpn.OperatorReadProvider}

Packages:
  Package [io.syn443.android] (abc123):
    fixture=opaque-capture-marker
"""

PRIVATE_DENIAL = (
    b"Error while accessing provider:io.syn443.control\n"
    b"java.lang.SecurityException: Permission Denial: opening provider io.syn443.android.vpn.ControlProvider "
    b"from (null) (pid=1234, uid=2000) that is not exported from UID 10234\n"
    b"\tat android.os.Parcel.createExceptionOrNull(Parcel.java:41)\n"
    b"Caused by: android.os.RemoteException: Remote stack trace:\n"
    b"\tat com.android.server.am.ContentProviderHelper.getContentProviderImpl(ContentProviderHelper.java:42)\n"
)
READ_REJECTION = b"Result: Bundle[{ok=false, error=command_rejected}]\n"
STOPPED = {"schemaVersion": 1, "desiredOn": False, "generation": 0, "phase": "unknown", "engineActive": False}


NO_TIMING = {"schemaVersion": 1, "availability": "unavailable", "generation": None, "networkEpoch": None,
             "sentElapsedMs": None, "appliedElapsedMs": None}


def successful_read(data):
    return reply(b"Result: Bundle[{json=" + json.dumps(data, separators=(",", ":")).encode() + b", ok=true}]\n")


class ReleaseOperatorAdbEvidenceTest(unittest.TestCase):
    def test_operator_sources_use_binder_and_the_engine_only_registers_tun(self):
        verify_static_operator_transport(Path(__file__).resolve().parents[1])

    def test_static_operator_check_rejects_listener_apis_and_missing_entry_points(self):
        original = Path.read_text
        root = Path(__file__).resolve().parents[1]
        for provider in ("ControlProvider.kt", "OperatorReadProvider.kt"):
            for edit in (
                lambda _: "",
                lambda s: s.replace("Binder.getCallingUid()", "2000"),
                lambda s: "import java.net.ServerSocket as Endpoint\n" + s,
                lambda s: s + "\nval accepted = java.nio.channels.ServerSocketChannel.open()",
                lambda s: s + "\nfun bind() = android.system.Os.listen(fd, 1)",
                lambda s: s + "\nval endpoint = factory.createServerSocket(0)",
            ):
                def read(path, **kwargs):
                    text = original(path, **kwargs)
                    return edit(text) if path.name == provider else text
                with self.subTest(provider=provider), patch.object(Path, "read_text", read):
                    with self.assertRaisesRegex(AssertionError, "provider transport"):
                        verify_static_operator_transport(root)

    def test_static_operator_check_rejects_extra_or_substituted_native_inbounds(self):
        original = Path.read_text
        for edit in (
            lambda _: "",
            lambda s: s.replace("protocol/tun", "protocol/http"),
            lambda s: s.replace("tunin.RegisterInbound(ir)", "http.RegisterInbound(ir)"),
            lambda s: s.replace("tunin.RegisterInbound(ir)", "tunin.RegisterInbound(ir)\nregisterExtra(ir)"),
            lambda s: s.replace("box.Context(ctx, ir,", "box.Context(ctx, other,"),
        ):
            def read(path, **kwargs):
                text = original(path, **kwargs)
                return edit(text) if path.name == "engine.go" else text
            with patch.object(Path, "read_text", read):
                with self.assertRaisesRegex(AssertionError, "inbound registry"):
                    verify_static_operator_transport(Path(__file__).resolve().parents[1])

    def test_ui_observation_is_closed_bounded_and_ignores_foreign_targets(self):
        def hierarchy(package="io.syn443.android", bounds="[1,2][100,30]"):
            return ET.fromstring('<hierarchy><node package="' + package + '" text="Диагностический архив" '
                                 'bounds="' + bounds + '" resource-id="opaque-capture-marker"/></hierarchy>')
        good = hierarchy()
        self.assertEqual(operator_ui_class(good, "Диагностический архив", 1080, 1920),
                         {"hierarchy": "ready", "ownedNodes": 1, "target": "visible"})
        self.assertEqual(operator_ui_class(hierarchy("foreign.opaque"), "Диагностический архив", 1080, 1920)["target"], "absent")
        for bounds in ("[0,0][0,0]", "[-1,2][100,30]", "[1,2][2000,30]", "opaque-capture-marker"):
            self.assertEqual(operator_ui_class(hierarchy(bounds=bounds), "Диагностический архив", 1080, 1920)["target"], "clipped_or_empty")
        good.append(hierarchy()[0])
        self.assertEqual(operator_ui_class(good, "Диагностический архив", 1080, 1920)["target"], "ambiguous")
        huge = ET.Element("hierarchy")
        for _ in range(2049): ET.SubElement(huge, "node", {"text": "opaque-capture-marker"})
        self.assertEqual(operator_ui_class(huge, "x", 1, 1)["hierarchy"], "oversized")
        self.assertEqual(operator_ui_class(None, "x", 1, 1)["hierarchy"], "unavailable")

    def test_focus_screen_categories_never_emit_window_or_process_data(self):
        for suffix, expected in (
            (b"io.syn443.android/.MainActivity", "app_main"),
            (b"io.syn443.android/io.syn443.android.MainActivity", "app_main"),
            (b"io.syn443.android/.support.DiagnosticsActivity", "app_diagnostics"),
            (b"io.syn443.android/io.syn443.android.support.DiagnosticsActivity", "app_diagnostics"),
            (b"io.syn443.android/.Opaque", "app_other"),
            (b"com.android.systemui/.Opaque", "system_ui"),
            (b"NotificationShade", "system_ui"),
            (b"com.android.permissioncontroller/.Opaque", "permission_ui"),
            (b"foreign.opaque/.Opaque", "other_app"),
            (b"Application Not Responding: io.syn443.android:controller", "app_anr"),
            (b"Application Not Responding: com.android.settings", "settings_anr"),
            (b"Application Not Responding: foreign.opaque", "foreign_anr"),
        ):
            value = operator_screen_class(b" mCurrentFocus=Window{abc u0 " + suffix + b"}\n mKeyguardShowing=false\n", b" mWakefulness=Awake\n")
            self.assertEqual(value, {"focus": expected, "wakefulness": "awake", "keyguard": False})
        for wake in ("Asleep", "Dozing", "Dreaming"):
            self.assertEqual(operator_screen_class(None, ("mWakefulness=" + wake).encode())["wakefulness"], wake.lower())
        self.assertEqual(operator_screen_class(b"mCurrentFocus=null\nmKeyguardShowing=true", None)["keyguard"], True)
        ambiguous = operator_screen_class(b"mCurrentFocus=null\nmCurrentFocus=null\nmKeyguardShowing=true\nmKeyguardShowing=false", b"mWakefulness=Awake\nmWakefulness=Asleep")
        self.assertEqual(ambiguous, {"focus": "ambiguous", "wakefulness": "unknown", "keyguard": None})
        self.assertEqual(operator_screen_class(b"x" * 1_048_577, b"x" * 262_145),
                         {"focus": "unrecognized", "wakefulness": "unknown", "keyguard": None})
        self.assertNotIn("opaque", json.dumps(operator_screen_class(b"opaque-capture-marker", b"opaque-capture-marker")))

    def test_missing_control_preserves_nine_attempts_and_emits_only_failure_observation(self):
        empty = ET.fromstring('<hierarchy><node package="foreign.opaque" text="opaque-capture-marker"/></hierarchy>')
        output = io.StringIO()
        with patch("run_release_operator_consent.adb", return_value=b"Physical size: 1080x1920") as shell, \
                patch("run_release_operator_consent.tree", return_value=empty) as observe, \
                patch("run_release_operator_consent.tap") as tapped, \
                patch("run_release_operator_consent.time.sleep"), \
                patch("run_release_operator_consent.subprocess.run", side_effect=[
                    reply(b"mCurrentFocus=Window{abc u0 NotificationShade}\nopaque-capture-marker"), reply(b"mWakefulness=Asleep\n"),
                ]) as read, redirect_stdout(output):
            with self.assertRaisesRegex(AssertionError, "^Release diagnostics control did not appear$"):
                press("Диагностический архив")
        self.assertEqual(observe.call_count, 9)
        shell.assert_called_once_with("shell", "wm", "size")
        tapped.assert_not_called()
        self.assertEqual([c.args[0] for c in read.call_args_list], [
            ["adb", "-e", "shell", "dumpsys", "window"], ["adb", "-e", "shell", "dumpsys", "power"],
        ])
        self.assertTrue(all(c.kwargs == {"capture_output": True, "timeout": 4, "check": False} for c in read.call_args_list))
        self.assertNotIn("opaque", output.getvalue())
        self.assertEqual(json.loads(output.getvalue().removeprefix("Release operator UI evidence ")), {
            "control": "diagnostics", "lastHierarchy": {"hierarchy": "ready", "ownedNodes": 0, "target": "absent"},
            "currentScreen": {"focus": "system_ui", "wakefulness": "asleep", "keyguard": None},
            "attempts": ["unowned_hierarchy"] * 9,
        })

    @staticmethod
    def operator_tree(label="Диагностический архив", bounds="[40,400][650,520]", *, anchor=None):
        root = ET.Element("hierarchy")
        attrs = {"package": "io.syn443.android", "enabled": "true"}
        scroll = ET.SubElement(root, "node", **attrs, scrollable="true", bounds="[0,60][1080,1800]")
        if anchor:
            ET.SubElement(scroll, "node", **attrs, text=anchor, bounds="[10,350][900,400]")
        else:
            button = ET.SubElement(scroll, "node", **attrs, bounds=bounds, clickable="true")
            ET.SubElement(button, "node", **attrs, text=label, bounds=bounds, clickable="false")
        return root

    @staticmethod
    def operator_focus(activity=b".MainActivity", window=b"abc"):
        return b"mCurrentFocus=Window{" + window + b" u0 io.syn443.android/" + activity + b"}\n"

    def test_successful_press_requires_stable_owned_button_and_never_replays_a_tap(self):
        first = self.operator_tree(bounds="[40,500][650,620]")
        root = self.operator_tree()
        focused = self.operator_focus()
        output = io.StringIO()
        with patch("run_release_operator_consent.adb", side_effect=[
                b"Physical size: 1080x1920", focused, focused, self.operator_focus(window=b"def"),
                self.operator_focus(window=b"def")]) as shell, \
                patch("run_release_operator_consent.tree", side_effect=[first, root, root, root]) as observe, \
                patch("run_release_operator_consent.tap") as tapped, \
                patch("run_release_operator_consent.time.sleep"), \
                patch("run_release_operator_consent.subprocess.run") as read, redirect_stdout(output):
            press("Диагностический архив")
        self.assertEqual(observe.call_count, 4)
        self.assertTrue(all(c.args == ("shell", "dumpsys", "window", "displays") for c in shell.call_args_list[1:]))
        tapped.assert_called_once_with(root[0][0])
        read.assert_not_called()
        self.assertEqual(output.getvalue(), "")

    def test_invalid_ambiguous_mixed_or_disabled_controls_never_receive_input(self):
        for kind in ("mixed", "ambiguous", "disabled", "hidden", "unclickable", "empty", "oversized",
                     "negative", "malformed", "outside", "unknown", "no_scroll", "invalid_scroll"):
            root = self.operator_tree()
            button, child = root[0][0], root[0][0][0]
            if kind == "mixed":
                ET.SubElement(root[0], "node", package="com.android.systemui")
            elif kind == "ambiguous":
                root[0].append(self.operator_tree()[0][0])
            elif kind == "disabled":
                button.set("enabled", "false")
            elif kind == "hidden":
                root[0].set("visible-to-user", "false")
            elif kind == "unclickable":
                button.set("clickable", "false")
            elif kind == "empty":
                root.clear()
            elif kind == "oversized":
                for _ in range(2049):
                    ET.SubElement(root[0], "node", package="io.syn443.android")
            elif kind == "negative":
                button.set("bounds", "[-1,20][120,40]")
            elif kind == "malformed":
                child.set("bounds", "invalid[1,20][120,40]")
            elif kind == "outside":
                child.set("bounds", "[1,20][120,1940]")
            elif kind == "unknown":
                root = self.operator_tree(anchor="opaque-capture-marker")
            else:
                root = self.operator_tree(anchor="Secure Your Network")
                if kind == "no_scroll":
                    root[0].set("scrollable", "false")
                else:
                    root[0].set("bounds", "[-10,20][1080,1900]")
            with self.subTest(kind=kind), patch("run_release_operator_consent.tree", return_value=root) as observe, \
                    patch("run_release_operator_consent.adb", return_value=b"Physical size: 1080x1920") as shell, \
                    patch("run_release_operator_consent.tap") as tapped, \
                    patch("run_release_operator_consent.time.sleep"), \
                    patch("run_release_operator_consent.operator_ui_failure", return_value={}), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(AssertionError, "^Release diagnostics control did not appear$"):
                    press("Диагностический архив")
                self.assertEqual(observe.call_count, 9)
                shell.assert_called_once_with("shell", "wm", "size")
                tapped.assert_not_called()

    def test_foreign_anr_or_stale_focus_prevents_both_scroll_and_press(self):
        focus = self.operator_focus()
        foreign = b"mCurrentFocus=Window{abc u0 Application Not Responding: foreign.opaque}\n"
        for rejected in (foreign, focus + focus, focus + b"mKeyguardShowing=true", focus.replace(b"u0", b"u1"),
                         self.operator_focus(b".support.DiagnosticsActivity"), OSError("opaque-capture-marker")):
            with self.subTest(rejected=rejected), patch("run_release_operator_consent.adb", side_effect=[
                    b"Physical size: 1080x1920", rejected, focus, rejected, focus, focus]) as shell, \
                    patch("run_release_operator_consent.tree", side_effect=[
                        self.operator_tree(anchor="Secure Your Network"), *[self.operator_tree() for _ in range(4)]
                    ]) as observe, patch("run_release_operator_consent.tap") as tapped, \
                    patch("run_release_operator_consent.time.sleep"):
                press("Диагностический архив")
                self.assertEqual(observe.call_count, 5)
                self.assertFalse(any(c.args[:2] == ("shell", "input") for c in shell.call_args_list))
                tapped.assert_called_once()

    def test_recognized_scroll_and_consent_require_the_matching_activity(self):
        for label, anchor, activity, down in (
                ("Диагностический архив", "Вход в SYN443", b".MainActivity", False),
                ("Диагностический архив", "Конфигурация VPN", b".MainActivity", False),
                ("Диагностический архив", "Чат с администратором", b".MainActivity", False),
                ("Разрешить на 15 минут", "Собрать архив", b"io.syn443.android.support.DiagnosticsActivity", True),
                ("Отозвать доступ", "Доступ разрешён на ограниченное время.", b".support.DiagnosticsActivity", True),
                ("Отозвать доступ", "Статус для поддержки", b".support.DiagnosticsActivity", False)):
            focus = self.operator_focus(activity)
            visible = self.operator_tree(label)
            visible[0][0].remove(visible[0][0][0])
            visible[0][0].set("content-desc", label)
            with self.subTest(label=label), patch("run_release_operator_consent.adb", side_effect=[
                    b"Physical size: 1080x1920", focus, b"", focus, focus]) as shell, \
                    patch("run_release_operator_consent.tree", side_effect=[
                        self.operator_tree(anchor=anchor), visible, visible]) as observe, \
                    patch("run_release_operator_consent.tap", side_effect=TimeoutError) as tapped, \
                    patch("run_release_operator_consent.time.sleep"):
                with self.assertRaises(TimeoutError):
                    press(label)
                self.assertEqual(observe.call_count, 3)
                gestures = [c.args for c in shell.call_args_list if c.args[:2] == ("shell", "input")]
                self.assertEqual(len(gestures), 1)
                self.assertEqual(gestures[0][2], "swipe")
                self.assertEqual(int(gestures[0][4]) > int(gestures[0][6]), down)
                tapped.assert_called_once_with(visible[0][0])

    def test_consent_reveals_clipped_button_and_waits_for_a_stable_label_before_one_tap(self):
        label = "Разрешить на 15 минут"
        focus = self.operator_focus(b".support.DiagnosticsActivity")
        for edge, forward in (("[40,1780][650,1800]", True), ("[40,60][650,84]", False)):
            clipped = self.operator_tree(label, edge)
            moving = self.operator_tree(label)
            moving[0][0][0].set("bounds", "[80,410][440,450]")
            stable = self.operator_tree(label)
            stable[0][0][0].set("bounds", "[80,460][440,510]")
            with self.subTest(edge=edge), patch("run_release_operator_consent.adb", side_effect=[
                    b"Physical size: 1080x1920", focus, b"", focus, focus, focus]) as shell, \
                    patch("run_release_operator_consent.tree", side_effect=[clipped, moving, stable, stable]) as observe, \
                    patch("run_release_operator_consent.tap") as tapped, patch("run_release_operator_consent.time.sleep"):
                press(label)
                self.assertEqual(observe.call_count, 4)
                gestures = [c.args for c in shell.call_args_list if c.args[:2] == ("shell", "input")]
                self.assertEqual(len(gestures), 1)
                self.assertEqual(gestures[0][2], "swipe")
                self.assertEqual(int(gestures[0][4]) > int(gestures[0][6]), forward)
                tapped.assert_called_once_with(stable[0][0][0])

    def test_consent_reveals_inset_touch_target_before_two_fresh_frames(self):
        focus = self.operator_focus(b".support.DiagnosticsActivity")
        for label, bounds, text, forward in (
            ("Разрешить на 15 минут", "[40,1710][650,1830]", "[80,1740][440,1790]", True),
            ("Отозвать доступ", "[40,20][650,140]", "[80,70][440,120]", False),
            ("Разрешить на 15 минут", "[40,1620][650,1740]", "[80,1650][440,1700]", True),
        ):
            edge = self.operator_tree(label, bounds)
            edge[0][0][0].set("bounds", text)
            stable = self.operator_tree(label)
            with self.subTest(label=label, forward=forward), patch("run_release_operator_consent.adb", side_effect=[
                    b"Physical size: 1080x1920", focus, focus, b"", focus, focus]) as shell, \
                    patch("run_release_operator_consent.tree", side_effect=[stable, edge, stable, stable]) as observe, \
                    patch("run_release_operator_consent.tap") as tapped, patch("run_release_operator_consent.time.sleep"):
                press(label)
            self.assertEqual(observe.call_count, 4)
            gestures = [c.args for c in shell.call_args_list if c.args[:2] == ("shell", "input")]
            self.assertEqual(len(gestures), 1)
            self.assertEqual(gestures[0][2], "swipe")
            self.assertEqual(int(gestures[0][4]) > int(gestures[0][6]), forward)
            tapped.assert_called_once_with(stable[0][0])

    def test_consent_visible_rejections_report_only_closed_frame_categories(self):
        label = "Разрешить на 15 минут"
        frames = [self.operator_tree(label) for _ in range(9)]
        for frame in frames:
            frame[0].set("resource-id", "opaque-capture-marker")
        frames[0][0][0].set("enabled", "false")
        frames[1][0][0].set("clickable", "false")
        frames[2][0].set("clickable", "true")
        frames[3][0][0].set("bounds", "[40,1750][650,1850]")
        frames[3][0][0][0].set("bounds", "[80,1800][440,1830]")
        frames[4][0][0].set("bounds", "[40,1750][650,1850]")
        frames[4][0][0][0].set("bounds", "[10,1760][440,1780]")
        frames[5][0][0].set("bounds", "[40,1700][650,1840]")
        frames[5][0][0][0].set("bounds", "[80,1740][440,1790]")
        ET.SubElement(frames[5][0], "node", package="io.syn443.android", clickable="true", bounds="[40,1720][650,1780]")
        frames[6][0].append(self.operator_tree(anchor="opaque-capture-marker")[0])
        ET.SubElement(frames[7][0], "node", package="foreign.opaque")
        ET.SubElement(frames[8][0], "node", package="io.syn443.android", text="Отозвать доступ")
        output = io.StringIO()
        with patch("run_release_operator_consent.adb", return_value=b"Physical size: 1080x1920") as shell, \
                patch("run_release_operator_consent.tree", side_effect=frames) as observe, \
                patch("run_release_operator_consent.tap") as tapped, patch("run_release_operator_consent.time.sleep"), \
                patch("run_release_operator_consent._operator_screen", return_value={}), redirect_stdout(output):
            with self.assertRaisesRegex(AssertionError, "did not appear"):
                press(label)
        tapped.assert_not_called()
        self.assertEqual(observe.call_count, 9)
        shell.assert_called_once_with("shell", "wm", "size")
        self.assertEqual(json.loads(output.getvalue().removeprefix("Release operator UI evidence ")), {
            "control": "grant", "lastHierarchy": {"hierarchy": "ready", "ownedNodes": 2, "target": "visible"},
            "currentScreen": {},
            "attempts": ["consent_disabled_or_hidden", "no_enabled_button", "ambiguous_button",
                         "outside_viewport", "unowned_label", "overlapping_button", "ambiguous_scroll",
                         "unowned_hierarchy", "consent_ambiguous"],
        })

    def test_consent_evidence_distinguishes_focus_rejections_and_unstable_frames(self):
        label = "Разрешить на 15 минут"
        frames = [self.operator_tree(label) for _ in range(9)]
        frames[0][0][0].set("bounds", "[40,1710][650,1830]")
        frames[0][0][0][0].set("bounds", "[80,1740][440,1790]")
        frames[7][0][0][0].set("bounds", "[80,410][440,470]")
        focus = self.operator_focus(b".support.DiagnosticsActivity")
        changed = self.operator_focus(b".support.DiagnosticsActivity", window=b"def")
        output = io.StringIO()
        with patch("run_release_operator_consent.adb", side_effect=[
                b"Physical size: 1080x1920", self.operator_focus(), focus + focus,
                b"mCurrentFocus=Window{abc u0 Application Not Responding: foreign.opaque}\n",
                focus + b"mKeyguardShowing=true", OSError("opaque-capture-marker"), focus, changed, changed,
                focus.replace(b"u0", b"u1")]) as shell, \
                patch("run_release_operator_consent.tree", side_effect=frames) as observe, \
                patch("run_release_operator_consent.tap") as tapped, patch("run_release_operator_consent.time.sleep"), \
                patch("run_release_operator_consent._operator_screen", return_value={}), redirect_stdout(output):
            with self.assertRaisesRegex(AssertionError, "did not appear"):
                press(label)
        self.assertEqual(observe.call_count, 9)
        self.assertEqual(shell.call_count, 10)
        self.assertFalse(any(c.args[:2] == ("shell", "input") for c in shell.call_args_list))
        tapped.assert_not_called()
        data = json.loads(output.getvalue().removeprefix("Release operator UI evidence "))
        self.assertEqual(data["attempts"], [
            "focus_mismatch", "focus_not_unique", "focus_blocked", "focus_locked", "focus_unavailable",
            "candidate", "window_changed", "geometry_changed", "focus_mismatch",
        ])
        self.assertNotIn("opaque", output.getvalue())

    def test_consent_never_touches_conflicting_actions_or_unowned_hit_areas(self):
        label = "Разрешить на 15 минут"
        for conflict in ("Отозвать доступ", "Проверить доступ", "Доступ разрешён на ограниченное время.",
                         "Не удалось проверить доступ.", "overlap", "outside", "scroll_button", "mixed"):
            root = self.operator_tree(label)
            if conflict == "outside":
                root[0][0][0].set("bounds", "[60,530][400,570]")
            elif conflict == "scroll_button":
                root[0].set("clickable", "true")
            elif conflict == "mixed":
                ET.SubElement(root[0], "node", package="foreign.opaque")
            else:
                ET.SubElement(root[0], "node", package="io.syn443.android", text=conflict,
                              clickable="true" if conflict == "overlap" else "false", bounds="[40,400][650,520]")
            with self.subTest(conflict=conflict), patch("run_release_operator_consent.tree", return_value=root), \
                    patch("run_release_operator_consent.adb", return_value=b"Physical size: 1080x1920") as shell, \
                    patch("run_release_operator_consent.tap") as tapped, patch("run_release_operator_consent.time.sleep"), \
                    patch("run_release_operator_consent.operator_ui_failure", return_value={}), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(AssertionError, "did not appear"):
                    press(label)
                tapped.assert_not_called()
                shell.assert_called_once_with("shell", "wm", "size")

    def test_consent_timeout_reports_only_closed_observations_without_replaying_input(self):
        denial = reply(b"Result: Bundle[{ok=false, error=local_consent_required}]\n")
        focused = self.operator_focus(b".support.DiagnosticsActivity") + b"opaque-capture-marker\n"
        for enabled, retained, label, action, observed in (
                (True, False, "Разрешить на 15 минут", "grant", "grant"),
                (True, False, "Отозвать доступ", "grant", "revoke"),
                (True, False, "Разрешить на 15 минут", "grant", "disabled_or_hidden"),
                (True, False, "Проверить доступ", "grant", "unavailable"),
                (False, False, "Отозвать доступ", "revoke", "revoke"),
                (True, True, "Проверить доступ", "retained", "inspect")):
            client = InstallerOperator("emulator-5554", 12, local_read=True)
            root = self.operator_tree(label)
            root[0].set("content-desc", "opaque-capture-marker")
            if observed == "disabled_or_hidden":
                root[0][0].set("enabled", "false")
            observation = AssertionError("opaque-capture-marker") if observed == "unavailable" else root
            output = io.StringIO()
            with self.subTest(action=action, observed=observed), \
                    patch("run_release_operator_consent.subprocess.run", side_effect=[
                        denial if enabled else successful_read(STOPPED), reply(focused), reply(b"mWakefulness=Awake\n"),
                        reply(b"device\n"), reply(PACKAGE_DUMP)]) as run, \
                    patch("run_release_operator_consent.tree", side_effect=[observation]) as read, \
                    patch("run_release_operator_consent.time.monotonic", side_effect=[0, 0, 12]), \
                    patch("run_release_operator_consent.time.sleep"), patch("run_release_operator_consent.adb") as shell, \
                    patch("run_release_operator_consent.tap") as tap, redirect_stdout(output):
                with self.assertRaisesRegex(AssertionError, "^Release did not acknowledge the local consent change$"):
                    await_grant(client, enabled, after_foreign_uid=retained)
            self.assertEqual(run.call_count, 5)
            self.assertEqual(sum("content" in c.args[0] for c in run.call_args_list), 1)
            read.assert_called_once_with()
            shell.assert_not_called()
            tap.assert_not_called()
            data = json.loads(output.getvalue().removeprefix("Release operator consent evidence "))
            self.assertEqual(data, {
                "check": action, "consentControl": observed,
                "lastStatus": "local_consent_required" if enabled else "read_allowed",
                "currentScreen": {"focus": "app_diagnostics", "keyguard": None, "wakefulness": "awake"},
                "provider": {"adbOnlineAtReadback": True, "releaseProvider": "registered",
                             "contentReply": {"exitOk": True, "bundleMarker": True, "response": "bundle"}},
            })

    def test_consent_status_alone_acknowledges_and_transport_failures_are_not_retried(self):
        client = InstallerOperator("emulator-5554", 12, local_read=True)
        denied_read = reply(b"Result: Bundle[{ok=false, error=local_consent_required}]\n")
        with patch("run_release_operator_consent.subprocess.run", side_effect=[
                denied_read, successful_read(STOPPED), successful_read(STOPPED), denied_read,
                reply(stderr=b"error: device offline", returncode=1)]) as run, \
                patch("run_release_operator_consent.time.sleep"), patch("run_release_operator_consent.tree") as read, \
                patch("run_release_operator_consent.tap") as tap, redirect_stdout(io.StringIO()) as output:
            self.assertEqual(await_grant(client, True), STOPPED)
            self.assertIsNone(await_grant(client, False))
            with self.assertRaises(ControlError):
                await_grant(client, True)
            self.assertEqual(run.call_count, 5)
            read.assert_not_called()
            tap.assert_not_called()
            self.assertEqual(output.getvalue(), "")

    def test_unavailable_diagnostic_reads_remain_unknown_without_a_retry(self):
        with patch("run_release_operator_consent.subprocess.run", side_effect=[
            subprocess.TimeoutExpired("opaque-capture-marker", 4), OSError("opaque-capture-marker"),
        ]) as read:
            value = operator_ui_failure(None, "opaque-capture-marker", 1080, 1920)
        self.assertEqual(read.call_count, 2)
        self.assertEqual(value["currentScreen"], {"focus": "unrecognized", "wakefulness": "unknown", "keyguard": None})
        self.assertEqual(value["control"], "unknown"); self.assertNotIn("opaque", json.dumps(value))

    def test_closed_classifications_ignore_opaque_command_output(self):
        for value, reason, bundle in (
            (reply(b"Result: Bundle[{opaque-capture-marker}]"), "bundle", True),
            (reply(b"Result: null"), "no_result", False),
            (reply(b"No result found."), "no_result", False),
            (reply(stderr=b"android.os.DeadObjectException: opaque-capture-marker"), "dead_object", False),
            (reply(b"Could not find provider: io.syn443.operator.read"), "provider_not_found", False),
            (reply(stderr=b"adb: device offline", returncode=1), "transport_error", False),
            (reply(stderr=b"adb: device 'opaque-capture-marker' not found", returncode=1), "transport_error", False),
            (reply(b"opaque-capture-marker"), "missing_bundle", False),
            (reply(stderr=b"x" * 32_769), "oversized", None),
        ):
            with self.subTest(reason=reason):
                self.assertEqual(content_reply_class(value), {
                    "response": reason, "bundleMarker": bundle, "exitOk": value.returncode == 0,
                })

    def test_registration_requires_the_exact_authority_and_own_component(self):
        self.assertEqual(package_provider_class(reply(PACKAGE_DUMP)), "registered")
        self.assertEqual(package_provider_class(reply(PACKAGE_DUMP.replace(b".vpn.OperatorReadProvider", b".Wrong"))),
                         "not_recognized")
        self.assertEqual(package_provider_class(reply(PACKAGE_DUMP.replace(b"ContentProvider Authorities:", b"Others:"))),
                         "not_recognized")
        self.assertEqual(package_provider_class(reply(b"Unable to read package")), "unknown")
        self.assertEqual(package_provider_class(None), "unknown")

    def test_first_unconsented_transport_failure_is_not_retried(self):
        output = io.StringIO()
        client = InstallerOperator("emulator-5554", 12, local_read=True)
        with patch("run_release_operator_consent.subprocess.run", side_effect=[
            reply(stderr=b"android.os.DeadObjectException: opaque-capture-marker"),
            reply(b"device\n"),
            reply(PACKAGE_DUMP),
        ]) as run, redirect_stdout(output):
            with self.assertRaisesRegex(AssertionError, "Unconsented status returned adb_failed"):
                denied(client)
        self.assertEqual([call.args[0][3:] for call in run.call_args_list], [
            ["shell", "content", "call", "--uri", "content://io.syn443.operator.read", "--method", "status"],
            ["get-state"],
            ["shell", "dumpsys", "package", "io.syn443.android"],
        ])
        evidence = output.getvalue()
        self.assertNotIn("opaque-capture-marker", evidence)
        self.assertNotIn("emulator-5554", evidence)
        self.assertEqual(json.loads(evidence.removeprefix("Release operator ADB evidence ")), {
            "adbOnlineAtReadback": True, "releaseProvider": "registered",
            "contentReply": {"exitOk": True, "bundleMarker": False, "response": "dead_object"},
        })

    def test_exact_denials_do_not_trigger_any_extra_adb_operations(self):
        output = io.StringIO()
        client = InstallerOperator("emulator-5554", 12, local_read=True)
        with patch("run_release_operator_consent.subprocess.run",
                   return_value=reply(b"Result: Bundle[{ok=false, error=local_consent_required}]\n")) as run:
            with redirect_stdout(output):
                denied(client)
        self.assertEqual(run.call_count, 11)
        methods = [c.args[0][c.args[0].index("--method")+1] for c in run.call_args_list]
        self.assertCountEqual(methods, ["status", "capabilities", "logs", "overlay-status", "overlay-health", "routes-status",
                                        "auth-status", "config-render", "routes-cooldown-status", "routes-stability-status",
                                        "network-apply-status"])
        self.assertEqual(run.call_args_list[-1].args[0][-1], "network-apply-status")
        self.assertTrue(all(call.args[0][3:6] == ["shell", "content", "call"] for call in run.call_args_list))
        self.assertEqual(output.getvalue(), "")

    def test_first_denial_follows_explicit_unconsented_activity_launch(self):
        client = InstallerOperator("emulator-5554", 12, local_read=True)
        with patch("run_release_operator_consent.adb", side_effect=[b"", b"", b"Status: ok\n"]) as shell, \
                patch("run_release_operator_consent.subprocess.run",
                      return_value=reply(b"Result: Bundle[{ok=false, error=local_consent_required}]\n")) as content:
            open_unconsented_release(client)
        self.assertEqual([call.args for call in shell.call_args_list], [
            ("shell", "input", "keyevent", "KEYCODE_WAKEUP"),
            ("shell", "wm", "dismiss-keyguard"),
            ("shell", "am", "start", "-W", "-n", "io.syn443.android/.MainActivity"),
        ])
        self.assertEqual(content.call_count, 11)
        attempts = [c.args[0][c.args[0].index("--method")+1] for c in content.call_args_list]
        self.assertEqual(attempts.count("overlay-health"), 1)
        with patch("run_release_operator_consent.adb", side_effect=[b"", b"", b"Status: timeout\n"]), \
                patch("run_release_operator_consent.subprocess.run") as content:
            with self.assertRaises(AssertionError):
                open_unconsented_release(client)
        content.assert_not_called()

    def test_release_shell_probes_reach_both_providers_and_preserve_stopped_generation(self):
        client = InstallerOperator("emulator-5554", 12, local_read=True)
        unavailable = successful_read({"schemaVersion": 1, "availability": "unavailable"})
        responses = [successful_read(NO_TIMING)]
        for index in range(4):
            responses.extend([reply(READ_REJECTION if index % 2 else b"Result: Bundle[{error=command_rejected, ok=false}]"),
                              reply(stderr=PRIVATE_DENIAL, returncode=index % 2), successful_read(STOPPED)])
        responses.append(unavailable)
        with patch("run_release_operator_consent.subprocess.run", side_effect=responses) as run:
            assert_shell_writes_denied(client, STOPPED)
        calls = [c.args[0] for c in run.call_args_list]
        self.assertEqual(len(calls), len(responses))
        self.assertTrue(all(c[:7] == ["adb", "-s", "emulator-5554", "shell", "content", "call", "--uri"] for c in calls))
        read, private = "content://io.syn443.operator.read", "content://io.syn443.control"
        self.assertEqual(calls[0][7:], [read, "--method", "network-apply-status"])
        self.assertEqual(calls[-1][7:], [read, "--method", "config-render"])
        for index, method in enumerate(("connect", "import", "import-file", "config-apply-file")):
            public_call, private_call, check = calls[1+index*3:4+index*3]
            self.assertEqual(public_call[7:10], [read, "--method", method])
            self.assertEqual(private_call[7:], [private, *public_call[8:]])
            self.assertEqual(check[7:], [read, "--method", "status"])
        profile = base64.b64decode(calls[4][-1], validate=True)
        self.assertEqual(json.loads(profile), {"outbounds": [{"type": "direct", "tag": "fixture"}],
                                               "route": {"final": "fixture"}})
        self.assertRegex(calls[10][-1], "^none:" + hashlib.sha256(profile).hexdigest() + ":[0-9a-f]{32}$")

    def test_release_write_refusal_requires_exact_receipts_without_retries_or_raw_output(self):
        client = InstallerOperator("emulator-5554", 12, local_read=True)
        timing = successful_read(NO_TIMING)
        prefix = [timing, reply(READ_REJECTION), reply(stderr=PRIVATE_DENIAL), successful_read(STOPPED)]
        for before, cases in (
            ([], [successful_read({"schemaVersion": 1, "availability": "current"}),
                  successful_read({"schemaVersion": 1, "availability": "unavailable"}),
                  successful_read(dict(NO_TIMING, generation=1)), reply(READ_REJECTION)]),
            (prefix, [reply(READ_REJECTION, returncode=1), reply(READ_REJECTION, b"device offline"),
                      reply(READ_REJECTION * 2), reply(b"Result: Bundle[{ok=false, error=local_consent_required}]"),
                      reply(b"Result: Bundle[{ok=true, json=opaque-capture-marker, ok=false}]"),
                      reply(b"Result: Bundle[{ok=false, error=command_rejected, json=opaque-capture-marker}]"),
                      subprocess.TimeoutExpired("opaque-capture-marker", 12)]),
            (prefix + [reply(READ_REJECTION)], [
                reply(), reply(READ_REJECTION), reply(stderr=b"Could not find provider: io.syn443.control"),
                reply(stderr=PRIVATE_DENIAL.replace(b"uid=2000", b"uid=20001")),
                reply(stderr=PRIVATE_DENIAL.replace(b".ControlProvider", b".WrongProvider")),
                reply(stderr=PRIVATE_DENIAL + b"opaque-capture-marker"),
                reply(stderr=PRIVATE_DENIAL * 2), reply(READ_REJECTION, PRIVATE_DENIAL),
                reply(stderr=PRIVATE_DENIAL, returncode=255),
            ]),
        ):
            for result in cases:
                with self.subTest(step=len(before)), patch("run_release_operator_consent.subprocess.run",
                                                           side_effect=before + [result]) as run, redirect_stdout(io.StringIO()) as out:
                    with self.assertRaises(AssertionError) as err:
                        assert_shell_writes_denied(client, STOPPED)
                    self.assertNotIn("opaque-capture-marker", str(err.exception) + out.getvalue())
                    self.assertEqual(run.call_count, len(before) + 1)

    def test_release_write_refusal_rejects_changes_to_vpn_state_and_invalid_generations(self):
        client = InstallerOperator("emulator-5554", 12, local_read=True)
        for change in ({"generation": 1}, {"generation": False}, {"desiredOn": True}, {"phase": "Off"},
                       {"engineActive": True}, {"engineActive": None}):
            with self.subTest(change=change), patch("run_release_operator_consent.subprocess.run", side_effect=[
                successful_read(NO_TIMING),
                reply(READ_REJECTION), reply(stderr=PRIVATE_DENIAL), successful_read(dict(STOPPED, **change)),
            ]) as run:
                with self.assertRaisesRegex(AssertionError, "release (VPN state|state not confirmed)"):
                    assert_shell_writes_denied(client, STOPPED)
                self.assertEqual(run.call_count, 4)


if __name__ == "__main__":
    unittest.main()
