from contextlib import redirect_stdout
import io
import json
import subprocess
import unittest
from unittest.mock import patch

from run_release_operator_consent import (
    InstallerOperator, content_reply_class, denied, open_unconsented_release, package_provider_class,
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


class ReleaseOperatorAdbEvidenceTest(unittest.TestCase):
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
        self.assertEqual(run.call_count, 6)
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
        self.assertEqual(content.call_count, 6)
        with patch("run_release_operator_consent.adb", side_effect=[b"", b"", b"Status: timeout\n"]), \
                patch("run_release_operator_consent.subprocess.run") as content:
            with self.assertRaises(AssertionError):
                open_unconsented_release(client)
        content.assert_not_called()


if __name__ == "__main__":
    unittest.main()
