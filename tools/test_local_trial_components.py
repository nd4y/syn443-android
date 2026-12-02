from pathlib import Path
import tempfile
import re
import unittest
from local_trial_components import ROOTS, COVERAGE, verify, verify_uninstalled


class LocalTrialComponentsTest(unittest.TestCase):
    def fixture(self, root):
        for owner, names in ROOTS.items():
            prefix = 'app/src/androidTest' if '.android.' in owner else 'core/identity/src/test'
            file = root / prefix / 'kotlin' / (owner.replace('.', '/') + '.kt')
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text('\n'.join('@Test fun ' + n + '() {}' for n in sorted(names)), encoding='utf-8')
        report = root / 'coverage.xml'
        report.write_text('<report>' + ''.join('<class name="' + c.replace('.', '/') +
            '"><counter type="LINE" covered="90" missed="10"/></class>' for c in sorted(COVERAGE)) + '</report>')
        return [(owner, name) for owner, names in ROOTS.items() for name in names], report

    def test_exact_roots_and_real_class_coverage_are_mandatory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rows, report = self.fixture(root)
            for mode in ('identity', 'emulator'):
                verify(root, mode, rows, report)
            owner = 'io.syn443.identity.LocalTrialAdmissionTest'
            for missing in ROOTS[owner]:
                with self.assertRaises(AssertionError):
                    verify(root, 'identity', [row for row in rows if row != (owner, missing)], report)
            with self.assertRaises(AssertionError):
                verify(root, 'emulator', rows + [next(row for row in rows if '.android.' in row[0])], report)
            original = report.read_text()
            report.write_text(original.replace('covered="90" missed="10"', 'covered="89" missed="11"', 1))
            with self.assertRaises(AssertionError):
                verify(root, 'identity', rows, report)
            report.write_text('<report/>')
            with self.assertRaises(AssertionError):
                verify(root, 'identity', rows, report)

    def test_source_renames_and_silent_extra_cases_cannot_weaken_the_gate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rows, report = self.fixture(root)
            for owner in ROOTS:
                mode = 'emulator' if '.android.' in owner else 'identity'
                prefix = 'app/src/androidTest' if mode == 'emulator' else 'core/identity/src/test'
                file = root / prefix / 'kotlin' / (owner.replace('.', '/') + '.kt')
                original = file.read_text()
                for altered in (original.replace('@Test', '//', 1), original + '\n@Test fun extra() {}', original + '\n' + original):
                    file.write_text(altered)
                    with self.assertRaises(AssertionError):
                        verify(root, mode, rows, report)
                file.write_text(original)
            with self.assertRaises(AssertionError):
                verify(root, 'other', rows, report)

    def test_existing_floors_and_additive_component_invocation_are_preserved(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        self.assertIn('minimum=249', source)
        self.assertGreaterEqual(int(re.search(r'elif mode=="emulator":.*?minimum=(\d+)', source, re.S).group(1)), 524)
        self.assertIn('verify_local_trial_components(root, mode, identities)', source)
        self.assertIn("test_*.py", (root / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
        self.assertEqual(28, sum(map(len, ROOTS.values())))

    def test_scope_has_no_ordinary_path_or_ui_caller_and_rejects_new_installation(self):
        root = Path(__file__).resolve().parent.parent
        verify_uninstalled(root)
        with tempfile.TemporaryDirectory() as temp:
            fake = Path(temp)
            path = fake / 'app/src/main/kotlin/Unsafe.kt'
            path.parent.mkdir(parents=True)
            for name in ('LocalTrialAdmission', 'LocalTrialPlan', 'LocalTrialSupervisor', 'LocalTrialJournal',
                         'LocalTrialReservation', 'LocalTrialReservationStore'):
                path.write_text('val accidental = ' + name, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_uninstalled(fake)

    def test_each_added_reservation_outcome_is_required_without_substitution(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rows, report = self.fixture(root)
            for owner in ('io.syn443.android.LocalTrialReservationStoreTest',
                          'io.syn443.identity.LocalTrialSupervisorTest'):
                mode = 'emulator' if '.android.' in owner else 'identity'
                for missing in ROOTS[owner]:
                    retained = [row for row in rows if row != (owner, missing)]
                    with self.assertRaises(AssertionError):
                        verify(root, mode, retained, report)
                    with self.assertRaises(AssertionError):
                        verify(root, mode, retained + [('OtherOwner', missing)], report)


if __name__ == '__main__':
    unittest.main()
