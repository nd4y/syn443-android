"""Source/receipt checks only; actual APK migration runs in the hosted AVD."""
import ast
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from prepare_root_rotation_fixture import main, profiles

ROOT = Path(__file__).resolve().parents[1]
OUTCOME = ("io.syn443.android.EnrolledVpn", "enrolledApkRootRotationRetainsBindingAndRejectsRetiredInvitation")


def decode(raw):
    return json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))


class ShapePublisher:
    """Shape stub only. Actual hosted keys/signatures are supplied by Publisher."""
    def __init__(self, name):
        self.spki = name

    def signed_document(self, header, body):
        def encoded(value):
            return base64.urlsafe_b64encode(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).decode().rstrip("=")
        return encoded(header) + "." + encoded(body) + "." + base64.urlsafe_b64encode(bytes(64)).decode().rstrip("=")


class RootRotationFixtureTest(unittest.TestCase):
    def test_profile_pair_has_adjacent_roots_identical_dual_payload_and_preserved_service(self):
        old, new = map(decode, profiles(*(ShapePublisher(key) for key in ("old", "next", "policy")), 1_800_000_000))
        self.assertEqual({"schemaVersion", "anchor", "service"}, set(old))
        self.assertEqual({"schemaVersion", "anchor", "service", "upgrade"}, set(new))
        self.assertEqual((1, 2), (old["schemaVersion"], new["schemaVersion"]))
        self.assertEqual(old["anchor"], new["upgrade"]["previousAnchor"])
        self.assertEqual(old["anchor"]["epoch"] + 1, new["anchor"]["epoch"])
        proof = new["upgrade"]["rotation"]
        previous, following = (proof[part].split(".") for part in ("previous", "next"))
        self.assertEqual(previous[1], following[1])
        self.assertEqual(old["anchor"]["id"], decode(previous[0])["kid"])
        self.assertEqual(new["anchor"]["id"], decode(following[0])["kid"])
        transition = decode(previous[1])
        self.assertEqual((old["anchor"]["id"], new["anchor"]["id"], new["anchor"]["spki"]),
                         (transition["from"], transition["to"], transition["spki"]))
        self.assertEqual(86400, transition["expires"] - transition["issuedAt"])
        self.assertEqual(transition["issuedAt"], transition["notBefore"])
        old_service, new_service = (decode(profile["service"].split(".")[1]) for profile in (old, new))
        self.assertEqual((2, 3), (old_service.pop("revision"), new_service.pop("revision")))
        self.assertEqual((1, 2), (old_service.pop("rootEpoch"), new_service.pop("rootEpoch")))
        self.assertEqual(old_service, new_service)
        self.assertEqual({"policy-ci": "policy"}, new_service["roots"])

    def test_nonhosted_prepare_rejects_before_creating_files_keys_or_builds(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}), \
                patch("prepare_root_rotation_fixture.Publisher") as publisher, \
                patch("prepare_root_rotation_fixture.subprocess.run") as process:
            target = Path(directory) / "fixture"
            with self.assertRaises(ValueError):
                main(target, Path(directory) / "missing-manifest.json")
            self.assertFalse(target.exists())
            publisher.assert_not_called()
            process.assert_not_called()

    def test_failed_build_closes_all_ephemeral_keys_and_restores_output_selector(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "tools/prepare_root_rotation_fixture.py"
            apk = root / "app/build/outputs/apk/debug/app-debug.apk"
            apk.parent.mkdir(parents=True)
            metadata = apk.with_name("output-metadata.json")
            apk.write_bytes(b"original-apk")
            metadata.write_bytes(b"original-selector")
            manifest = root / "sealed.json"
            manifest.write_text("{}", encoding="utf-8")
            closed = []

            class OwnedPublisher(ShapePublisher):
                def __init__(self):
                    super().__init__("shape-only")

                def close(self):
                    closed.append(self)

            def fail_build(*args, **kwargs):
                apk.write_bytes(b"partial-other-apk")
                metadata.write_bytes(b"partial-other-selector")
                raise RuntimeError("synthetic build failure")

            with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "ANDROID_HOME": str(root)}), \
                    patch("prepare_root_rotation_fixture.__file__", str(script)), \
                    patch("prepare_root_rotation_fixture.signer_digest", return_value="public-signer"), \
                    patch("prepare_root_rotation_fixture.Publisher", OwnedPublisher), \
                    patch("prepare_root_rotation_fixture.profiles", return_value=("old-public", "new-public")), \
                    patch("prepare_root_rotation_fixture.subprocess.run", side_effect=fail_build), \
                    self.assertRaises(RuntimeError):
                main(root / "pair", manifest)
            self.assertEqual(b"original-apk", apk.read_bytes())
            self.assertEqual(b"original-selector", metadata.read_bytes())
            self.assertEqual(3, len({id(key) for key in closed}))
            self.assertFalse((root / "pair/upgrade.json").exists())

    def test_named_gate_rejects_missing_skipped_failed_duplicate_foreign_and_extra_results(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "syn443-root-rotation-private/result.xml"
            report.parent.mkdir()

            def check(rows):
                doc = ET.Element("testsuite", tests=str(len(rows)), failures="0", errors="0", skipped="0")
                for owner, name, status in rows:
                    case = ET.SubElement(doc, "testcase", classname=owner, name=name)
                    if status:
                        ET.SubElement(case, status)
                ET.ElementTree(doc).write(report)
                with patch.dict(os.environ, {"RUNNER_TEMP": directory}), \
                        patch.object(sys, "argv", ["check_test_evidence.py", "root-rotation"]), contextlib.redirect_stdout(io.StringIO()):
                    runpy.run_path(str(ROOT / "tools/check_test_evidence.py"))

            valid = (*OUTCOME, None)
            check([valid])
            for rows in ([], [(*OUTCOME, "failure")], [(*OUTCOME, "error")], [(*OUTCOME, "skipped")],
                         [valid, valid], [("io.syn443.foreign.EnrolledVpn", OUTCOME[1], None)],
                         [(OUTCOME[0], "renamedCase", None)], [valid, (OUTCOME[0], "unexpectedCase", None)],
                         [valid, ("foreign.Extra", "unexpectedCase", None)]):
                with self.subTest(rows=rows), self.assertRaises(AssertionError):
                    check(rows)

    def test_hosted_gate_runs_after_real_pair_install_and_before_identity_readback(self):
        source = (ROOT / "tools/run_enrolled_vpn.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        upgrade = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "check_enrolled_upgrade")
        calls = [(node.lineno, ast.unparse(node)) for node in ast.walk(upgrade) if isinstance(node, ast.Call)]
        install = next(line for line, text in calls if text.startswith("adb('install', '-r'"))
        migrate = next(line for line, text in calls if text == "root_rotation_phase('migrate')")
        reopen = next(line for line, text in calls if text == "root_rotation_phase('reopen')")
        refresh = next(line for line, text in calls if text.startswith("call('policy-refresh'"))
        self.assertTrue(install < migrate < reopen < refresh)
        self.assertIn("assert binding() == original and fixture.registrations == 1", source)
        target = (ROOT / "app/src/androidTest/kotlin/io/syn443/android/RootRotationFixture.kt").read_text(encoding="utf-8")
        self.assertIn('Class.forName("io.syn443.android.BuildConfig", true, context.classLoader)', target)
        self.assertNotIn('BootstrapTrust.installationProfile(BuildConfig.INSTALLATION_PROFILE)', target)
        self.assertIn("BootstrapTrustStore(context)", target)
        self.assertNotIn("testProfile=", target)
        self.assertNotIn("testAnchor=", target)
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("bash tools/run_root_rotation_acceptance.sh", workflow)
        runner = (ROOT / "tools/run_root_rotation_acceptance.sh").read_text(encoding="utf-8")
        self.assertIn("python3 tools/verify_upgrade_fixture.py verify", runner)
        self.assertIn("python3 tools/check_test_evidence.py root-rotation", runner)


if __name__ == "__main__":
    unittest.main()
