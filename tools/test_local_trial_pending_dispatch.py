from pathlib import Path
import tempfile
import unittest
from local_trial_pending_dispatch import OWNER, METHOD, verify


class LocalTrialPendingDispatchGateTest(unittest.TestCase):
    def fixture(self, directory):
        root = Path(directory)
        file = root / 'core/identity/src/test/kotlin/io/syn443/identity/LocalTrialPendingDispatchTest.kt'
        file.parent.mkdir(parents=True)
        file.write_text('@Test fun ' + METHOD + '() {}', encoding='utf-8')
        return root, file

    def test_exact_outcome_rejects_missing_substituted_and_duplicate_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _ = self.fixture(directory)
            verify(root, [(OWNER, METHOD)])
            for rows in ([], [('Other', METHOD)], [(OWNER, 'other')], [(OWNER, METHOD)] * 2):
                with self.assertRaises(AssertionError):
                    verify(root, rows)

    def test_source_inventory_cannot_drop_or_add_roots_silently(self):
        with tempfile.TemporaryDirectory() as directory:
            root, file = self.fixture(directory)
            original = file.read_text()
            for source in ('', original.replace(METHOD, 'other'), original + original):
                file.write_text(source)
                with self.assertRaises(AssertionError):
                    verify(root, [(OWNER, METHOD)])

    def test_identity_gate_is_additive_and_preserves_existing_component_coverage(self):
        root = Path(__file__).resolve().parent.parent
        verify(root, [(OWNER, METHOD)])
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        self.assertIn('verify_local_trial_pending_dispatch(root, identities)', source)
        self.assertIn('verify_local_trial_components(root, mode, identities)', source)
        self.assertIn('verify_local_trial_baseline_probe(root, identities)', source)
        self.assertIn('minimum=249', source)
        self.assertIn('test_*.py', (root / '.github/workflows/ci.yml').read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
