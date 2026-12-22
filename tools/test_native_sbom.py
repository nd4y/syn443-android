import copy
import hashlib
import json
import tempfile
from pathlib import Path
import unittest

from check_native import BRIDGE, LOCAL_MODULES, check_go_modules
from native_sbom import documents, source_versions
from test_native_workspace import BRIDGE_MOD, SING_PIN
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
            module = BRIDGE_MOD.encode() if directory == "bridge" else b"resolved"
            (work / "go.mod").write_bytes(module)
            (work / "go.sum").write_bytes(b"sums")
            if directory in ("bridge", "engine-netbird", "routegraph"):
                tracked = self.native / directory
                tracked.mkdir()
                (tracked / "go.mod").write_bytes(module)
                (tracked / "go.sum").write_bytes(b"sums")
                (work / "engine.go").write_bytes(directory.encode())
            else:
                (self.patches / (directory + ".patch")).write_bytes(b"change")
                self.lock["sources"][directory] = {
                    "base": "b" * 40, "revision": "c" * 40,
                    "license": "test notice", "patchSha256": hashlib.sha256(b"change").hexdigest(),
                }
        self.lock["sources"]["sing"].update(SING_PIN)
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
            sing = deps["github.com/sagernet/sing"]
            attrs = {pair["name"]: pair["value"] for pair in sing["properties"]}
            self.assertEqual(attrs["syn443:moduleId"], "sing")
            self.assertEqual(attrs["syn443:requestedVersion"], "v0.8.10")
            self.assertEqual(attrs["syn443:base"], SING_PIN["base"])
            self.assertEqual(attrs["syn443:declaredRevision"], SING_PIN["revision"])
            self.assertEqual(attrs["syn443:patch"], self.lock["sources"]["sing"]["patchSha256"])
            self.assertEqual(attrs["syn443:licenseNotice"], SING_PIN["license"])
            self.assertRegex(sing["version"], "^src-[0-9a-f]{64}$")
            self.assertEqual(len(deps), len(doc["components"]))
            self.assertEqual(set(deps), set(self.inventory[abi]["modules"]))
            if abi == "x86_64":
                self.assertEqual(deps["example.org/one"]["name"], "example.org/two")
                self.assertEqual(deps["example.org/one"]["version"], "v1.2.0")
            else:
                self.assertNotIn("example.org/one", deps)

    def test_provenance_binds_both_sboms_to_manifest_and_release(self):
        from build_manifest import describe
        from check_native_provenance import verify

        self.inventory["x86_64"]["modules"]["example.org/arch"] = {"version": "v1.0.0"}
        self.lock["go"] = GO.removeprefix("go")
        (self.native / "engine-lock.json").write_text(json.dumps(self.lock))
        aar = self.native / "build/engine.aar"
        aar.write_bytes(b"fixture")
        inputs = {"native/" + name: describe(self.native / name) for name in ("engine-lock.json", "bridge/go.mod", "bridge/go.sum")}
        libs = {abi: data["sha256"] for abi, data in self.inventory.items()}
        source = "d" * 40
        manifest = dict(schemaVersion=1, sourceCommit=source, actionsRun=23, actionsAttempt=2,
                        sourceInputs=inputs, artifacts={"native/build/engine.aar": describe(aar)},
                        nativeLibraries={"engineAar": libs, "debugApk": dict(libs)})
        release = dict(schemaVersion=1, sourceCommit=source, kind="unsigned-release-input",
                       nativeLibraries=dict(libs), engineLock=inputs["native/engine-lock.json"])
        directory = self.native / "sbom"
        directory.mkdir()
        args = self.native, directory, manifest, source, 23, 2
        sources = source_versions(self.native, self.lock)
        docs = dict(documents(self.inventory, sources, source, describe(aar)["sha256"], self.lock["go"]))
        with self.assertRaises(ValueError):
            verify(*args)
        for abi, doc in docs.items():
            (directory / (abi + ".cdx.json")).write_text(json.dumps(doc))
        verify(*args)
        verify(*args, release)
        for changed in (dict(release, sourceCommit="a" * 40), dict(release, engineLock={}),
                        dict(release, nativeLibraries={**libs, "x86_64": libs["arm64-v8a"]})):
            with self.assertRaises(ValueError):
                verify(*args, changed)
        with self.assertRaises(ValueError):
            verify(*args[:-1], 3)
        for abi, doc in docs.items():
            path = directory / (abi + ".cdx.json")
            original = path.read_bytes()
            meta = doc["metadata"]
            bridge = meta["component"]
            for row in [*meta["properties"], *bridge["properties"]]:
                if row["name"] not in ("syn443:source", "syn443:abi", "syn443:aarSha256", "syn443:go",
                                       "syn443:working-go.mod", "syn443:tracked-go.sum"):
                    continue
                old, row["value"] = row["value"], "wrong"
                path.write_text(json.dumps(doc))
                with self.subTest(abi=abi, field=row["name"]), self.assertRaises(ValueError):
                    verify(*args, release)
                row["value"] = old
            for changed in (original.replace(libs[abi].encode(), b"0" * 64),
                            original.replace(bridge["version"].encode(), b"src-" + b"0" * 64),
                            original.replace(b'"version": 1', b'"version": 1, "version": 1', 1),
                            json.dumps(dict(doc, components=doc["components"] * 2)).encode(),
                            json.dumps(dict(doc, metadata=dict(meta, properties=meta["properties"] * 2))).encode()):
                path.write_bytes(changed)
                with self.subTest(abi=abi), self.assertRaises(ValueError):
                    verify(*args, release)
            path.write_bytes(original)
        manifest["nativeLibraries"]["debugApk"]["x86_64"] = libs["arm64-v8a"]
        with self.assertRaises(ValueError):
            verify(*args)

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

    def test_sing_must_remain_the_reviewed_replacement_in_both_linked_libraries(self):
        for abi in self.inventory:
            modules = self.inventory[abi]["modules"]
            name = "github.com/sagernet/sing"
            original = modules[name]
            for wrong in ({"version": "v0.8.10"}, {**original, "version": "v0.8.11"},
                          {**original, "local": "sing-box"}, {**original, "replacement": {"version": "v0.8.10"}}):
                modules[name] = wrong
                with self.subTest(abi=abi, module=wrong), self.assertRaises(ValueError):
                    self.docs()
            modules[name] = original

    def test_sing_patch_changes_only_the_linked_sing_source_version(self):
        before = self.docs()
        (self.patches / "sing.patch").write_bytes(b"updated")
        with self.assertRaisesRegex(ValueError, "Unexpected engine patch"):
            self.docs()
        self.lock["sources"]["sing"]["patchSha256"] = hashlib.sha256(b"updated").hexdigest()
        for abi, doc in self.docs().items():
            previous = {entry["name"]: entry["version"] for entry in before[abi]["components"]}
            changed = [entry["name"] for entry in doc["components"] if previous[entry["name"]] != entry["version"]]
            self.assertEqual(changed, ["github.com/sagernet/sing"])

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
