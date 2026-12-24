from pathlib import Path
import tempfile
import unittest

from renewed_activation_evidence import ROOTS, VPN, verify, verify_source


class RenewedActivationEvidenceTest(unittest.TestCase):
    root = Path(__file__).resolve().parent.parent

    def test_each_exact_positive_and_negative_outcome_is_required(self):
        for mode, (_, owner, names) in ROOTS.items():
            rows = [(owner, name) for name in names]
            verify(self.root, mode, rows)
            for missing in rows:
                retained = [row for row in rows if row != missing]
                for altered in (retained, retained + [('foreign.Owner', missing[1])], rows + [missing]):
                    with self.assertRaises(AssertionError):
                        verify(self.root, mode, altered)
        with self.assertRaises(AssertionError):
            verify(self.root, 'host', [])

    def test_source_capture_and_final_owner_time_fences_cannot_be_removed(self):
        files = [VPN + 'TunnelService.kt', VPN + 'LoginController.kt',
                 'core/identity/src/main/kotlin/io/syn443/identity/Assignments.kt', VPN + 'AssignedPolicyRuntime.kt']
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in files:
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text((self.root / path).read_text(encoding='utf-8'), encoding='utf-8')
            verify_source(root)
            for path, old, new in (
                (files[0], 'if(synthetic)null else policies.pendingActivationReport(reportHash)', 'null'),
                (files[0], 'replaceWifiWake: Boolean = false', 'replaceWifiWake: Boolean = true'),
                (files[0], 'fromTick: Boolean = false', 'fromTick: Boolean = true'),
                (files[0], 'epoch==currentEpoch && boundGeneration==generation', 'true'),
                (files[1], '&& canCommit() &&', '&&'),
                (files[1], 'quiet=true,refreshOverlays=false', 'quiet=false,refreshOverlays=true'),
            ):
                target = root / path
                original = target.read_text(encoding='utf-8')
                self.assertIn(old, original)
                target.write_text(original.replace(old, new, 1), encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(root)
                target.write_text(original, encoding='utf-8')

    def test_existing_floors_and_both_hosted_modes_remain_mandatory(self):
        source = (self.root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        self.assertIn('minimum=249', source)
        self.assertIn('minimum=562', source)
        self.assertIn('if mode in ("identity", "emulator"):', source)
        self.assertIn('verify_renewed_activation(root, mode, identities)', source)
        self.assertIn("test_*.py", (self.root / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
        self.assertEqual(8, sum(len(row[2]) for row in ROOTS.values()))


if __name__ == '__main__':
    unittest.main()
