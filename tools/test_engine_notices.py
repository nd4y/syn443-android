import hashlib
from pathlib import Path
import tempfile
import unittest

from engine_notices import NOTICES, notice_attributes


class EngineNoticesTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.main = self.root / 'app/src/main'
        self.licenses = self.main / 'assets/licenses'
        self.licenses.mkdir(parents=True)
        for name in NOTICES:
            (self.main / name).write_bytes(name.encode() + b'\r\n')

    def test_exact_apk_paths_and_unmodified_bytes_are_hashed_without_git(self):
        self.assertEqual(8, len(set(NOTICES)))
        expected = {'notice:' + name: hashlib.sha256(name.encode() + b'\r\n').hexdigest() for name in NOTICES}
        self.assertEqual(expected, notice_attributes(self.root))
        name = NOTICES[0]
        changed = name.encode() + b'\n'
        (self.main / name).write_bytes(changed)
        expected['notice:' + name] = hashlib.sha256(changed).hexdigest()
        self.assertEqual(expected, notice_attributes(self.root))

    def test_missing_extra_empty_and_nonregular_notices_are_rejected(self):
        extra = self.licenses / 'additional.txt'
        extra.write_bytes(b'not in the inventory')
        with self.assertRaises(ValueError):
            notice_attributes(self.root)
        extra.unlink()
        for name in NOTICES:
            with self.subTest(name=name):
                entry = self.main / name
                original = entry.read_bytes()
                entry.unlink()
                with self.assertRaises(ValueError):
                    notice_attributes(self.root)
                entry.mkdir()
                with self.assertRaises(ValueError):
                    notice_attributes(self.root)
                entry.rmdir()
                for data in (b'', b' \t\r\n'):
                    entry.write_bytes(data)
                    with self.assertRaises(ValueError):
                        notice_attributes(self.root)
                entry.write_bytes(original)

    def test_identical_bytes_through_file_or_parent_symlinks_are_rejected(self):
        for entry in (self.main / NOTICES[0], self.licenses, self.main / 'assets', self.root / 'app'):
            original = self.root / 'original'
            entry.rename(original)
            try:
                entry.symlink_to(original, target_is_directory=original.is_dir())
            except OSError as error:
                if getattr(error, 'winerror', None) == 1314:
                    self.skipTest('Windows symlink privilege unavailable')
                raise
            with self.subTest(entry=entry.name), self.assertRaises(ValueError):
                notice_attributes(self.root)
            entry.unlink()
            original.rename(entry)
