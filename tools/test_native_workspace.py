import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from check_native_workspace import prepare


class NativeWorkspaceTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.native = self.root / 'native'
        self.work = self.native / 'build'
        patches = self.native / 'patches'
        patches.mkdir(parents=True)
        self.patches = {}
        sources = {}
        for name in ('sing-box', 'netbird', 'utls', 'net', 'amneziawg-go', 'http2-compat'):
            data = b'' if name == 'utls' else name.encode()
            self.patches[name] = data
            (patches / (name + '.patch')).write_bytes(data)
            sources[name] = {'base': '1' * 40, 'patchSha256': hashlib.sha256(data).hexdigest()}
        self.lock = {'go': '1.2.3', 'gomobile': 'v1.2.3', 'sources': sources,
                     'compatibilityPatchSha256': sources.pop('http2-compat')['patchSha256']}
        self.path = self.native / 'engine-lock.json'
        self.path.write_text(json.dumps(self.lock))

    def prepare(self):
        return prepare(self.native, 'go1.2.3', 'v1.2.3')

    def test_only_verified_patch_bytes_are_returned_and_workspace_is_single_use(self):
        work, sources, patches = self.prepare()
        self.assertEqual(self.work, work)
        self.assertEqual([], list(work.iterdir()))
        self.assertEqual(self.lock['sources'], sources)
        with self.assertRaisesRegex(ValueError, 'fresh checkout'):
            self.prepare()
        (self.native / 'patches/sing-box.patch').write_bytes(b'changed')
        self.assertEqual(self.patches, patches)

    def test_existing_checkout_and_file_are_preserved_and_rejected(self):
        marker = self.work / 'sing-box/.git/HEAD'
        marker.parent.mkdir(parents=True)
        marker.write_bytes(b'previous checkout')
        with self.assertRaisesRegex(ValueError, 'fresh checkout'):
            self.prepare()
        old = self.root / 'old'
        self.work.rename(old)
        self.work.write_bytes(b'occupied')
        with self.assertRaisesRegex(ValueError, 'fresh checkout'):
            self.prepare()
        self.assertEqual(b'occupied', self.work.read_bytes())
        self.assertEqual(b'previous checkout', (old / 'sing-box/.git/HEAD').read_bytes())

    def test_redirect_to_an_existing_checkout_is_rejected(self):
        old = self.root / 'old'
        marker = old / 'sing-box/.git/HEAD'
        marker.parent.mkdir(parents=True)
        marker.write_bytes(b'previous checkout')
        try:
            self.work.symlink_to(old, target_is_directory=True)
        except OSError as error:
            if sys.platform == 'win32' and getattr(error, 'winerror', None) == 1314:
                self.skipTest('Requires Windows symlink privilege, mandatory on Linux CI')
            raise
        with self.assertRaisesRegex(ValueError, 'fresh checkout'):
            self.prepare()
        self.assertTrue(self.work.is_symlink())
        self.assertEqual(b'previous checkout', marker.read_bytes())

    def test_every_patch_is_checked_even_under_optimized_python(self):
        for name, original in self.patches.items():
            with self.subTest(patch=name):
                path = self.native / 'patches' / (name + '.patch')
                path.write_bytes(original + b'x')
                result = subprocess.run(
                    [sys.executable, '-B', '-O', '-c',
                     'from check_native_workspace import prepare; from pathlib import Path; '
                     'import sys; prepare(Path(sys.argv[1]), "go1.2.3", "v1.2.3")', str(self.native)],
                    cwd=Path(__file__).resolve().parent, capture_output=True, timeout=10)
                self.assertNotEqual(0, result.returncode)
                self.assertIn(b'Native patch differs from engine-lock.json', result.stderr)
                self.assertFalse(self.work.exists())
                path.write_bytes(original)

    def test_versions_source_names_commit_and_duplicate_pins_are_checked_before_creation(self):
        for go, mobile in [('go1.2.4', 'v1.2.3'), ('go1.2.3', 'v1.2.4')]:
            with self.assertRaises(ValueError):
                prepare(self.native, go, mobile)
        lock = json.dumps(self.lock)
        for bad in (lock.replace('"netbird"', '"../other"'), lock.replace('1' * 40, 'HEAD'),
                    '{"go":"1.2.3",' + lock[1:]):
            self.path.write_text(bad)
            with self.assertRaises(ValueError):
                self.prepare()
        self.assertFalse(self.work.exists())
        self.assertFalse((self.root / 'other').exists())

    def test_native_recipe_stages_fuzz_format_and_dependency_changes_only_in_build(self):
        script = (Path(__file__).resolve().parents[1] / 'native/build_engine.sh').read_text()
        subprocess.run(['bash', '-n'], input=script.encode('utf-8'), check=True)
        self.assertLess(script.index('prepare(root, go,'), script.index("'fetch'"))
        self.assertIn('cd "$work/graph-tests/native/routegraph"', script)
        self.assertIn('cp "$root/contracts/v1/route-graph-vectors.json" "$work/graph-tests/contracts/v1/"', script)
        self.assertIn('gofmt -w "$work"/engine-netbird/*.go', script)
        self.assertNotIn('gofmt -w "$root"', script)
        self.assertNotIn('go mod tidy', script)
        self.assertNotIn('go get ', script)
        self.assertIn('go list -mod=readonly -m', script)
        self.assertIn('cmp "$root/native/bridge/go.mod" "$work/bridge/go.mod"', script)
        self.assertIn('cmp "$root/native/bridge/go.sum" "$work/bridge/go.sum"', script)
        self.assertEqual(script.splitlines().count('require_bridge_lock'), 3)
        self.assertIn('\nrequire_bridge_lock\ngomobile bind -target=', script)
        self.assertIn('\nrequire_bridge_lock\nrequire_clean_source', script)
        self.assertNotIn('cp go.mod go.sum "$root', script)
        self.assertLess(script.index('gomobile bind -target='), script.rindex('require_clean_source'))
