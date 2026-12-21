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
    InstallerOperator, assert_shell_writes_denied, content_reply_class, denied, open_unconsented_release, package_provider_class,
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
        self.assertEqual(len([c for c in shell.call_args_list if c.args[:3] == ("shell", "input", "swipe")]), 9)
        self.assertEqual(shell.call_count, 10)
        tapped.assert_not_called()
        self.assertEqual([c.args[0] for c in read.call_args_list], [
            ["adb", "-e", "shell", "dumpsys", "window"], ["adb", "-e", "shell", "dumpsys", "power"],
        ])
        self.assertTrue(all(c.kwargs == {"capture_output": True, "timeout": 4, "check": False} for c in read.call_args_list))
        self.assertNotIn("opaque", output.getvalue())
        self.assertEqual(json.loads(output.getvalue().removeprefix("Release operator UI evidence ")), {
            "control": "diagnostics", "lastHierarchy": {"hierarchy": "ready", "ownedNodes": 0, "target": "absent"},
            "currentScreen": {"focus": "system_ui", "wakefulness": "asleep", "keyguard": None},
        })

    def test_successful_press_performs_no_extra_observation_or_navigation(self):
        root = ET.fromstring('<hierarchy><node package="io.syn443.android" text="Диагностический архив" bounds="[1,2][100,30]"/></hierarchy>')
        output = io.StringIO()
        with patch("run_release_operator_consent.adb", return_value=b"Physical size: 1080x1920") as shell, \
                patch("run_release_operator_consent.tree", return_value=root) as observe, \
                patch("run_release_operator_consent.tap") as tapped, \
                patch("run_release_operator_consent.subprocess.run") as read, redirect_stdout(output):
            press("Диагностический архив")
        self.assertEqual(shell.call_count, 1); self.assertEqual(observe.call_count, 1)
        tapped.assert_called_once_with(root[0]); read.assert_not_called(); self.assertEqual(output.getvalue(), "")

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
