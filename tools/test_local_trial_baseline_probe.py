from pathlib import Path
import re
import shutil
import tempfile
import unittest
from local_trial_baseline_probe import OWNER, ROOTS, PREFIX, strip_capture, verify, verify_source


class LocalTrialBaselineProbeGateTest(unittest.TestCase):
    def fixture(self, directory):
        source = Path(__file__).resolve().parent.parent
        root = Path(directory)
        for name in (PREFIX + 'TunnelService.kt', PREFIX + 'LocalTrialBaselineProbe.kt',
                     'app/src/androidTest/kotlin/io/syn443/android/LocalTrialBaselineProbeTest.kt'):
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / name, target)
        return root, [(OWNER, name) for name in ROOTS]

    def test_exact_outcomes_reject_missing_foreign_duplicate_and_substituted_roots(self):
        with tempfile.TemporaryDirectory() as directory:
            root, rows = self.fixture(directory)
            verify(root, rows)
            for missing in rows:
                rest = [row for row in rows if row != missing]
                for changed in (rest, rest + [('Foreign', missing[1])], rows + [missing]):
                    with self.assertRaises(AssertionError):
                        verify(root, changed)

    def test_source_inventory_rejects_removed_renamed_and_extra_tests(self):
        with tempfile.TemporaryDirectory() as directory:
            root, rows = self.fixture(directory)
            file = root / 'app/src/androidTest/kotlin/io/syn443/android/LocalTrialBaselineProbeTest.kt'
            source = file.read_text()
            for changed in (source.replace('@Test', '//', 1), source.replace(next(iter(ROOTS)), 'substitute'),
                            source + '\n@Test fun extra() {}'):
                file.write_text(changed)
                with self.assertRaises(AssertionError):
                    verify(root, rows)

    def test_uninstalled_capture_rejects_new_callers_and_replacement_effects(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _ = self.fixture(directory)
            verify_source(root)
            other = root / 'app/src/main/kotlin/Accidental.kt'
            for text in ('fun run() = service.localTrialBaselineProbe()', 'val owner: LocalTrialBaselineProbe? = null'):
                other.write_text(text)
                with self.assertRaises(AssertionError):
                    verify_source(root)
            other.unlink()
            service = root / (PREFIX + 'TunnelService.kt')
            source = service.read_text()
            for text in ('bindService(', 'adjustCheckpoint(', 'policies.begin(', '.checkRoutes('):
                service.write_text(source.replace('val initial = checkNotNull(context())', text))
                with self.assertRaises(AssertionError):
                    verify_source(root)

    def test_existing_gates_and_baseline_only_named_scope_remain_additive(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        self.assertIn('verify_local_trial_baseline_probe(root, identities)', source)
        self.assertIn('verify_local_trial_components(root, mode, identities)', source)
        self.assertIn('ASSIGNED_ROUTE_HOST_REQUIRED', source)
        self.assertIn('ASSIGNED_ROUTE_BRIDGE_REQUIRED', source)
        self.assertGreaterEqual(int(re.search(r'elif mode=="emulator":.*?minimum=(\d+)', source, re.S).group(1)), 535)
        self.assertEqual(10, len(ROOTS))
        self.assertIn('test_*.py', (root / '.github/workflows/ci.yml').read_text())


if __name__ == '__main__':
    unittest.main()
