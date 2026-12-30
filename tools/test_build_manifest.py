import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from build_manifest import AAR, ABIS, APKS, INPUTS, apk_record, build_record, native_members


class BuildManifestTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = "a" * 40
        self.prepare_files(self.root)

    @staticmethod
    def prepare_files(root):
        for relative, package in APKS:
            path = root / relative
            path.parent.mkdir(parents=True)
            with zipfile.ZipFile(path, "w") as apk:
                for abi in ABIS:
                    apk.writestr(f"lib/{abi}/libgojni.so", abi.encode())
            version = 0 if package.endswith(".test") else 64
            path.with_name("output-metadata.json").write_text(json.dumps({
                "applicationId": package, "elements": [
                    {"versionCode": version, "versionName": "0.1.0" if version else "", "outputFile": path.name}
                ],
            }), encoding="utf-8")
        aar = root / AAR
        aar.parent.mkdir(parents=True)
        with zipfile.ZipFile(aar, "w") as archive:
            for abi in ABIS:
                archive.writestr(f"jni/{abi}/libgojni.so", abi.encode())
        for relative in (*INPUTS, Path("dependency-inventory.txt")):
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("synthetic", encoding="utf-8")
        patch_hash = hashlib.sha256((root / "native/patches/sing.patch").read_bytes()).hexdigest()
        (root / "native/engine-lock.json").write_text(
            json.dumps({"sources": {"sing": {"patchSha256": patch_hash}}}), encoding="utf-8")

    def record(self):
        with patch("build_manifest.subprocess.check_output", side_effect=[self.source + "\n", b"?? dependency-inventory.txt\n"]):
            return build_record(self.root, self.source, 123, 2)

    def test_debug_apk_substitution_fails_for_each_abi_before_publication(self):
        for changed in ABIS:
            with self.subTest(changed=changed):
                with zipfile.ZipFile(self.root / APKS[0][0], "w") as apk:
                    for abi in ABIS:
                        payload = abi.encode() + (b"-changed" if abi == changed else b"")
                        apk.writestr(f"lib/{abi}/libgojni.so", payload)
                with self.assertRaisesRegex(ValueError, "Debug APK differs"):
                    self.record()

    def test_manifest_rejects_sing_patch_substitution_on_the_apk_runner(self):
        (self.root / "native/patches/sing.patch").write_bytes(b"unexpected")
        with self.assertRaisesRegex(ValueError, "unreviewed sing patch"):
            self.record()

    def test_records_exact_files_and_primary_native_members(self):
        root, source = self.root, self.source
        record = self.record()
        self.assertEqual(record["sourceCommit"], source)
        self.assertEqual((record["actionsRun"], record["actionsAttempt"]), (123, 2))
        self.assertEqual(len(record["artifacts"]), 4)
        self.assertTrue({"native/engine-lock.json", "native/patches/sing.patch", "native/bridge/go.mod",
                         "native/bridge/go.sum"}.issubset(record["sourceInputs"]))
        self.assertEqual(record["artifacts"][APKS[1][0].as_posix()]["versionCode"], 0)
        for path in (*INPUTS, AAR, APKS[0][0], APKS[1][0]):
            expected = hashlib.sha256((root / path).read_bytes()).hexdigest()
            actual = (record["artifacts"] | record["sourceInputs"])[path.as_posix()]["sha256"]
            self.assertEqual(actual, expected)
        for target in ("engineAar", "debugApk"):
            self.assertEqual(record["nativeLibraries"][target],
                             {abi: hashlib.sha256(abi.encode()).hexdigest() for abi in ABIS})
        self.assertNotIn(str(root), json.dumps(record))
        with self.assertRaises(ValueError):
            apk_record(root, APKS[0][0], "io.syn443.wrong")

    def test_dirty_wrong_or_unidentified_source_is_rejected(self):
        for responses in (["b" * 40 + "\n"], ["a" * 40 + "\n", b"M  tracked.txt"],
                          ["a" * 40 + "\n", b"?? injected.kt"],
                          ["a" * 40 + "\n", b"?? .control-inventory/\n?? dependency-inventory.txt\n"]):
            with patch("build_manifest.subprocess.check_output", side_effect=responses):
                with self.assertRaises(ValueError):
                    build_record(Path("."), "a" * 40, 123, 1)
        with self.assertRaises(ValueError):
            build_record(Path("."), "unresolved", 123, 1)

    def test_missing_native_member_does_not_publish_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "synthetic.aar"
            with zipfile.ZipFile(path, "w") as aar:
                aar.writestr("jni/arm64-v8a/libgojni.so", "sample")
            with self.assertRaises(ValueError):
                native_members(path, "jni")
