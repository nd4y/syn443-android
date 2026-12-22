"""Synthetic file trees and process replies only. Never invoke Go or Git here."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from check_local_engine_sources import MODULES, VECTORS, tracked_digest, verify


class LocalEngineSourcesTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.native = self.root / "native"
        self.work = self.native / "build"
        self.head = {}
        for module in MODULES:
            for name, data in (("engine.go", b"package  engine\n"), ("engine_test.go", b"package  engine\n"),
                               ("go.mod", ("module " + module).encode())):
                self.source(f"native/{module}/{name}", data)
                formatted = data if module == "routegraph" else data.replace(b"  ", b" ")
                self.write(self.work / module / name, formatted)
        self.source("native/bridge/go.sum", b"sums")
        self.write(self.work / "bridge/go.sum", b"sums")
        self.source("native/engine-netbird/UPSTREAM.md", b"notice")
        self.write(self.work / "engine-netbird/UPSTREAM.md", b"notice")
        for name in VECTORS:
            self.source(name, name.encode())
            self.write(self.work / "bridge/testdata" / Path(name).name, name.encode())
        self.source("native/engine-lock.json", b'{"go":"1.26.12","sources":{}}')
        self.version = "go1.26.12"
        self.formatted = set()
        output = patch("check_local_engine_sources.subprocess.check_output", side_effect=self.output)
        run = patch("check_local_engine_sources.subprocess.run", side_effect=self.gofmt)
        self.output_calls, self.run_calls = output.start(), run.start()
        self.addCleanup(output.stop)
        self.addCleanup(run.stop)

    @staticmethod
    def write(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def source(self, relative, data):
        self.head[relative] = data
        self.write(self.root / relative, data)

    def output(self, args, **kwargs):
        if args[0] == "go":
            self.assertEqual(args, ["go", "env", "GOVERSION", "GOROOT"])
            self.assertEqual(kwargs["env"]["GOTOOLCHAIN"], "local")
            return f"{self.version}\n{self.root}\n"
        self.assertEqual(args[:4], ["git", "--no-replace-objects", "-C", str(self.root)])
        ids = {f"{i:040x}".encode(): name for i, name in enumerate(self.head, start=1)}
        if args[4] == "ls-tree":
            self.assertEqual(args[5:9], ["-rz", "--full-tree", "HEAD", "--"])
            self.assertEqual(set(args[9:]), {"native/bridge", "native/engine-netbird", "native/routegraph",
                                            "native/engine-lock.json", *VECTORS})
            return b"".join(b"100644 blob " + key + b"\t" + name.encode() + b"\0" for key, name in ids.items())
        self.assertEqual(args[4:], ["cat-file", "--batch"])
        result = bytearray()
        for key in kwargs["input"].splitlines():
            data = self.head[ids[key]]
            result.extend(key + b" blob %d\n" % len(data) + data + b"\n")
        return bytes(result)

    def gofmt(self, args, **kwargs):
        self.assertEqual(args[:2], [str(self.root / "bin/gofmt"), "-w"])
        self.assertTrue(kwargs["check"])
        for arg in args[2:]:
            path = Path(arg)
            self.assertNotIn(self.root, path.parents)
            self.formatted.add((path.parent.name, path.name))
            path.write_bytes(path.read_bytes().replace(b"  ", b" "))

    def test_only_independent_copies_of_the_two_formatted_modules_change(self):
        verify(self.root)
        self.assertEqual(self.formatted, {(module, name) for module in ("bridge", "engine-netbird")
                                         for name in ("engine.go", "engine_test.go")})
        self.assertEqual((self.native / "bridge/engine.go").read_bytes(), b"package  engine\n")
        self.assertEqual((self.work / "bridge/engine.go").read_bytes(), b"package engine\n")
        # Normalizing the observed files too would mask this change.
        (self.work / "bridge/engine.go").write_bytes(b"package  engine\n")
        with self.assertRaisesRegex(ValueError, "Working module"):
            verify(self.root)

    def test_changes_to_production_tests_dependencies_and_names_are_rejected(self):
        for module in MODULES:
            for name in ("engine.go", "engine_test.go", "go.mod", "go.sum"):
                with self.subTest(module=module, name=name):
                    path = self.work / module / name
                    original = path.read_bytes() if path.exists() else None
                    path.write_bytes(b"changed")
                    with self.assertRaisesRegex(ValueError, "Working module"):
                        verify(self.root)
                    if original is None:
                        path.unlink()
                    else:
                        path.write_bytes(original)
            path = self.work / module / "engine.go"
            path.rename(path.with_name("renamed.go"))
            with self.assertRaisesRegex(ValueError, "Working module"):
                verify(self.root)
            path.with_name("renamed.go").rename(path)
        (self.work / "bridge/go.sum").unlink()
        with self.assertRaisesRegex(ValueError, "Working module"):
            verify(self.root)

    def test_matching_edits_in_both_trees_still_require_the_committed_blobs(self):
        for directory in (self.native, self.work):
            (directory / "routegraph/engine.go").write_bytes(b"package  forged\n")
        with self.assertRaisesRegex(ValueError, "input differs from HEAD"):
            verify(self.root)
        self.run_calls.assert_not_called()

    def test_extra_source_cannot_be_smuggled_into_both_copies_or_hidden_in_build(self):
        for directory in (self.native, self.work):
            (directory / "bridge/ignored.go").write_bytes(b"package engine\n")
        with self.assertRaisesRegex(ValueError, "inventory differs from HEAD"):
            verify(self.root)
        for directory in (self.native, self.work):
            (directory / "bridge/ignored.go").unlink()
        for name in ("unexpected.syso", "extra.s", ".hidden.go", "sub/other.go"):
            with self.subTest(name=name):
                path = self.work / "engine-netbird" / name
                self.write(path, b"extra")
                with self.assertRaisesRegex(ValueError, "Unexpected local module input"):
                    verify(self.root)
                path.unlink()

    def test_testdata_and_notice_are_covered_and_no_other_fixture_is_allowed(self):
        testdata = self.work / "bridge/testdata"
        fixtures = [testdata / Path(item).name for item in VECTORS]
        for path in [*fixtures, self.work / "engine-netbird/UPSTREAM.md"]:
            data = path.read_bytes()
            path.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "Working module"):
                verify(self.root)
            path.write_bytes(data)
        (testdata / "unreviewed.json").write_bytes(b"extra")
        with self.assertRaisesRegex(ValueError, "Working module"):
            verify(self.root)

    def test_toolchain_mismatch_and_local_module_relabelled_as_upstream_fail(self):
        self.version = "go1.27.5"
        with self.assertRaisesRegex(ValueError, "toolchain"):
            verify(self.root)
        self.version = "go1.26.12"
        self.source("native/engine-lock.json", b'{"go":"1.26.12","sources":{"engine-netbird":{}}}')
        with self.assertRaisesRegex(ValueError, "upstream"):
            verify(self.root)
        self.run_calls.assert_not_called()

    def test_hardlinked_copy_is_not_independent(self):
        dest = self.work / "routegraph/engine.go"
        dest.unlink()
        dest.hardlink_to(self.native / "routegraph/engine.go")
        with self.assertRaisesRegex(ValueError, "independent regular"):
            verify(self.root)

    def test_tracked_digest_needs_neither_git_nor_formatted_build_output(self):
        native = self.root / "minimal"
        for module in MODULES:
            directory = native / module
            files = {"engine.go": b"package  example\n", "go.mod": b"module example"}
            for name, data in files.items():
                self.write(directory / name, data)
            initial = tracked_digest(native, module)
            self.write(directory / "engine_test.go", b"ignored")
            self.assertEqual(initial, tracked_digest(native, module))
            files["go.sum"] = b"sums"
            self.write(directory / "go.sum", files["go.sum"])
            hashes = {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}
            canonical = json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()
            expected = hashlib.sha256(canonical).hexdigest()
            self.assertEqual(expected, tracked_digest(native, module))
            self.assertNotEqual(initial, expected)
            (directory / "engine.go").write_bytes(b"package example\n")
            self.assertNotEqual(expected, tracked_digest(native, module))
            (directory / "engine.go").unlink()
            with self.assertRaisesRegex(ValueError, "Incomplete"):
                tracked_digest(native, module)
        with self.assertRaisesRegex(ValueError, "Unknown"):
            tracked_digest(native, "../bridge")
        self.output_calls.assert_not_called()
        self.run_calls.assert_not_called()


if __name__ == "__main__":
    unittest.main()
