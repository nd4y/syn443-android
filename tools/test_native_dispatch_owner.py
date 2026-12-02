from pathlib import Path
import tempfile
import unittest
from native_dispatch_owner import OWNER, METHODS, EMULATOR, verify, verify_emulator


class NativeDispatchOwnerGateTest(unittest.TestCase):
    def fixture(self, directory):
        root = Path(directory)
        file = root / 'core/host-lifecycle/src/test/kotlin/io/syn443/host/NativeDispatchOwnerTest.kt'
        file.parent.mkdir(parents=True)
        file.write_text('\n'.join('@Test fun ' + name + '() {}' for name in sorted(METHODS)), encoding='utf-8')
        return root, file

    def test_exact_outcomes_reject_missing_foreign_and_duplicate_roots(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _ = self.fixture(directory)
            rows = [(OWNER, name) for name in sorted(METHODS)]
            verify(root, rows)
            for changed in (rows[:-1], [('Other', name) for _, name in rows], rows + rows[:1],
                            rows[:-1] + [(OWNER, 'replacement')]):
                with self.assertRaises(AssertionError):
                    verify(root, changed)

    def test_source_inventory_cannot_silently_remove_or_add_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            root, file = self.fixture(directory)
            original = file.read_text()
            for changed in ('', original + '\n@Test fun extra() {}', original + original):
                file.write_text(changed)
                with self.assertRaises(AssertionError):
                    verify(root, [(OWNER, name) for name in METHODS])

    def test_hosted_gate_is_additive_and_keeps_pending_and_native_lifecycle_evidence(self):
        root = Path(__file__).resolve().parent.parent
        verify(root, [(OWNER, name) for name in METHODS])
        evidence = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        self.assertIn('verify_native_dispatch_owner(root, identities)', evidence)
        self.assertIn('verify_native_dispatch_emulator(root, identities)', evidence)
        self.assertIn('verify_renewed_activation(root, mode, identities)', evidence)
        self.assertIn('signedMandatoryIncumbentPrecedesAnotherGroupsOptionalTurnWithoutExtraStarts', evidence)
        self.assertIn('minimum=23', evidence)
        build = (root / 'core/host-lifecycle/build.gradle.kts').read_text(encoding='utf-8')
        self.assertIn('minimum = "0.95"', build)
        self.assertIn('minimum = "0.90"', build)
        workflow = (root / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        self.assertIn(':core:host-lifecycle:check', workflow)
        self.assertIn('test_*.py', workflow)

    def test_actual_handshake_retirement_cannot_be_replaced_by_a_pure_or_other_outcome(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root / 'app/src/androidTest/kotlin/io/syn443/android/VpnLifecycleTest.kt'
            file.parent.mkdir(parents=True)
            file.write_text('@Test fun ' + EMULATOR[1] + '() {}')
            verify_emulator(root, [EMULATOR])
            for rows in ([], [('Other', EMULATOR[1])], [(EMULATOR[0], 'other')], [EMULATOR] * 2):
                with self.assertRaises(AssertionError):
                    verify_emulator(root, rows)
            file.write_text('')
            with self.assertRaises(AssertionError):
                verify_emulator(root, [EMULATOR])


if __name__ == '__main__':
    unittest.main()
