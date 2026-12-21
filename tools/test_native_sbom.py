import copy
import hashlib
import tempfile
from pathlib import Path
import unittest

from check_native import BRIDGE, LOCAL_MODULES, check_go_modules
from native_sbom import documents, source_versions
from test_overlay_engine_inventory import GO, INFO


class NativeSbomTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.native = Path(temp.name)
        self.patches = self.native / "patches"
        self.patches.mkdir()
        self.lock = {"sources": {}}
        (self.patches / "http2-compat.patch").write_bytes(b"compat")
        self.lock["compatibilityPatchSha256"] = hashlib.sha256(b"compat").hexdigest()
        for directory in ["bridge", *LOCAL_MODULES.values()]:
            work = self.native / "build" / directory
            work.mkdir(parents=True)
            (work / "go.mod").write_bytes(b"resolved")
            (work / "go.sum").write_bytes(b"sums")
            if directory in ("bridge", "engine-netbird", "routegraph"):
                tracked = self.native / directory
                tracked.mkdir()
                (tracked / "go.mod").write_bytes(b"resolved")
                (tracked / "go.sum").write_bytes(b"sums")
                (work / "engine.go").write_bytes(directory.encode())
            else:
                (self.patches / (directory + ".patch")).write_bytes(b"change")
                self.lock["sources"][directory] = {
                    "base": "b" * 40, "revision": "c" * 40,
                    "license": "test notice", "patchSha256": hashlib.sha256(b"change").hexdigest(),
                }
        modules = check_go_modules(INFO, GO)
        self.inventory = {abi: {"modules": copy.deepcopy(modules), "sha256": key * 64}
                          for abi, key in (("arm64-v8a", "a"), ("x86_64", "b"))}

    def docs(self):
        sources = source_versions(self.native, self.lock)
        return dict(documents(self.inventory, sources, "d" * 40, "e" * 64, GO))

    def test_actual_replacements_and_library_digests_are_bound_per_abi(self):
        self.inventory["x86_64"]["modules"]["example.org/one"] = {
            "version": "v1.1.0", "replacement": {"name": "example.org/two", "version": "v1.2.0"},
        }
        docs = self.docs()
        self.assertEqual(self.docs(), docs)
        for abi, doc in docs.items():
            self.assertEqual((doc["bomFormat"], doc["specVersion"]), ("CycloneDX", "1.6"))
            bridge = doc["metadata"]["component"]
            self.assertEqual(bridge["name"], BRIDGE)
            self.assertEqual(bridge["hashes"], [{"alg": "SHA-256", "content": self.inventory[abi]["sha256"]}])
            p = {pair["name"]: pair["value"] for pair in bridge["properties"]}
            self.assertEqual(p["syn443:working-go.mod"], p["syn443:tracked-go.mod"])
            self.assertEqual(p["syn443:working-go.sum"], p["syn443:tracked-go.sum"])
            deps = {entry["bom-ref"]: entry for entry in doc["components"]}
            self.assertTrue(set(LOCAL_MODULES).issubset(deps))
            if abi == "x86_64":
                self.assertEqual(deps["example.org/one"]["name"], "example.org/two")
                self.assertEqual(deps["example.org/one"]["version"], "v1.2.0")
            else:
                self.assertNotIn("example.org/one", deps)

    def test_bridge_lock_drift_after_binding_blocks_inventory(self):
        for directory in ("build/bridge", "bridge"):
            for name in ("go.mod", "go.sum"):
                path = self.native / directory / name
                original = path.read_bytes()
                with self.subTest(directory=directory, name=name):
                    path.write_bytes(original + b"changed")
                    with self.assertRaisesRegex(ValueError, "Bridge dependencies differ"):
                        self.docs()
                    path.write_bytes(original)
        self.assertEqual(2, len(self.docs()))

    def test_module_version_changes_only_when_its_inputs_change(self):
        def versions():
            return {entry["name"]: entry["version"] for entry in self.docs()["arm64-v8a"]["components"]}

        before = versions()
        (self.native / "build/engine-netbird/engine.go").write_bytes(b"updated")
        after = versions()
        self.assertEqual([key for key in after if before[key] != after[key]], ["io.syn443/engine-netbird"])
        (self.patches / "http2-compat.patch").write_bytes(b"new")
        with self.assertRaises(ValueError):
            self.docs()
        self.lock["compatibilityPatchSha256"] = hashlib.sha256(b"new").hexdigest()
        updated = versions()
        self.assertEqual([key for key in after if updated[key] != after[key]], ["github.com/sagernet/sing-box"])

    def test_missing_inputs_or_unexpected_build_path_cannot_be_published(self):
        item = self.inventory.pop("arm64-v8a")
        with self.assertRaises(ValueError):
            self.docs()
        self.inventory["arm64-v8a"] = item
        item["modules"]["/some/build/path"] = {"version": "v1.0.0"}
        with self.assertRaises(ValueError):
            self.docs()
        del item["modules"]["/some/build/path"]
        (self.native / "build/bridge/go.sum").unlink()
        with self.assertRaises(ValueError):
            self.docs()
