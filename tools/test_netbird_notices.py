"""Exercise the source and asset boundary with a disposable local Git fixture."""
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from check_netbird_notices import verify


class NetBirdNoticeTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.src = self.root / "checkout"
        self.src.mkdir()
        self.assets = self.root / "app/src/main/assets/licenses"
        self.assets.mkdir(parents=True)
        self.lock = self.root / "native/engine-lock.json"
        self.lock.parent.mkdir()
        self.git("init", "--quiet", "--initial-branch=main")
        for i, part in enumerate(("", "management", "signal", "relay", "combined")):
            name = "LICENSE.md" if i % 2 else "LICENSE"
            src = self.src / part / name
            src.parent.mkdir(exist_ok=True)
            data = ("Synthetic notice for " + (part or "root") + "\n").encode()
            src.write_bytes(data)
            asset = "netbird-" + part + ".txt" if part else "netbird.txt"
            (self.assets / asset).write_bytes(data)
        self.git("add", ".")
        self.git("commit", "-qm", "Synthetic dependency")
        self.head = self.git("rev-parse", "HEAD")
        self.pin(self.head, self.head)

    def git(self, *args):
        return subprocess.check_output([
            "git", "-c", "user.name=Test", "-c", "user.email=fixture@users.noreply.github.com",
            "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-C", str(self.src), *args,
        ], text=True).strip()

    def pin(self, base, revision):
        self.lock.write_text(json.dumps({"sources": {"netbird": {
            "base": base, "revision": revision,
        }}}), encoding="utf-8")

    def reject(self):
        with self.assertRaises(ValueError):
            verify(self.root, self.src)

    def test_all_originals_match_before_the_module_build(self):
        verify(self.root, self.src)
        script = (Path(__file__).resolve().parents[1] / "native/build_engine.sh").read_text()
        gate = 'python3 "$root/tools/check_netbird_notices.py" "$work/netbird"'
        self.assertEqual(1, script.splitlines().count(gate))
        self.assertLess(script.index("git','-C',str(target),'apply','--binary'"), script.index(gate))
        self.assertLess(script.index(gate), script.index('cp -R "$root/native/engine-netbird"'))

    def test_missing_or_transposed_packaged_notice(self):
        asset = self.assets / "netbird-relay.txt"
        asset.write_bytes((self.assets / "netbird-signal.txt").read_bytes())
        self.reject()
        asset.unlink()
        self.reject()

    def test_matching_patched_and_packaged_bytes_cannot_replace_the_original(self):
        for path in (self.src / "combined/LICENSE", self.assets / "netbird-combined.txt"):
            path.write_bytes(b"replacement")
        self.reject()

    def test_distinct_pin_or_a_new_checkout_rejected_even_if_notices_match(self):
        other = "0" * 40
        for base, revision in ((self.head, other), (other, self.head), (other, other)):
            with self.subTest(base=base, revision=revision):
                self.pin(base, revision)
                self.reject()
        self.pin(self.head, self.head)
        self.git("commit", "-qm", "Next revision", "--allow-empty")
        self.reject()

    def test_duplicate_license_candidate_is_not_unambiguous(self):
        (self.src / "LICENSE.md").write_bytes((self.src / "LICENSE").read_bytes())
        self.git("add", "LICENSE.md")
        self.git("commit", "-qm", "Duplicate notice")
        head = self.git("rev-parse", "HEAD")
        self.pin(head, head)
        self.reject()

    @unittest.skipIf(os.name == "nt", "Symlink fixture runs on the Linux CI host")
    def test_byte_identical_symlinks_are_not_regular_notices(self):
        for path in (self.src / "management/LICENSE.md", self.assets / "netbird.txt"):
            with self.subTest(directory=path.parent.name):
                other = path.with_suffix(".copy")
                path.rename(other)
                path.symlink_to(other)
                self.reject()
                path.unlink()
                other.rename(path)
