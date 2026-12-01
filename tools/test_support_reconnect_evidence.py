"""Closed source/outcome/coverage gates for the isolated informational suggestion."""
import ast
from pathlib import Path
import re
import tempfile
import unittest

from coverage_evidence import verify_classes


class SupportReconnectEvidenceTest(unittest.TestCase):
    def gate(self):
        root = Path(__file__).resolve().parent.parent
        tree = ast.parse((root/'tools/check_test_evidence.py').read_text(encoding='utf-8'))
        assignment, = [node for node in tree.body if isinstance(node, ast.Assign) and
                       any(isinstance(target, ast.Name) and target.id == 'RECONNECT_SUGGESTION_REQUIRED'
                           for target in node.targets)]
        required = ast.literal_eval(assignment.value)
        block, = [node for node in tree.body if isinstance(node, ast.If) and
                  ast.unparse(node.test) == 'mode in RECONNECT_SUGGESTION_REQUIRED']
        code = compile(ast.fix_missing_locations(ast.Module(body=[block], type_ignores=[])), '<closed-reconnect-gate>', 'exec')
        return root, required, code

    def coverage(self, root, classes, covered=9, missed=1, empty=False):
        path = root/'core/policy/build/reports/jacoco/test/jacocoTestReport.xml'
        path.parent.mkdir(parents=True, exist_ok=True)
        rows = ''.join('<class name="'+name.replace('.Companion', '$Companion').replace('.', '/')+'">'+
                       ('' if empty else f'<counter type="LINE" covered="{covered}" missed="{missed}"/>')+'</class>' for name in classes)
        path.write_text('<report><package name="io/syn443/policy">'+rows+'</package></report>', encoding='utf-8')
        return path

    def test_exact_reconnect_roots_cannot_be_dropped_renamed_or_forged(self):
        root, required, code = self.gate()
        self.assertEqual({'policy', 'emulator'}, set(required))
        for mode, (owner, source, names) in required.items():
            self.assertEqual(5, len(names))
            expected = {(owner, name) for name in names}
            original = (root/source).read_text(encoding='utf-8')
            with tempfile.TemporaryDirectory() as directory:
                target = Path(directory)
                path = target/source
                path.parent.mkdir(parents=True)
                path.write_text(original, encoding='utf-8')
                self.coverage(target, {'io.syn443.policy.VerifiedSupportReconnectPermit',
                                       'io.syn443.policy.VerifiedSupportReconnectPermit.Companion'})
                def check(identities):
                    exec(code, dict(mode=mode, RECONNECT_SUGGESTION_REQUIRED=required,
                                    identities=identities, root=target, re=re))
                check(expected)
                for missing in expected:
                    for invalid in (expected-{missing}, expected-{missing}|{('foreign.'+owner, missing[1])}):
                        with self.assertRaises(AssertionError):
                            check(invalid)
                for changed in (original.replace(names[0], 'renamedSyntheticCase'),
                                original.replace(names[0], names[1]),
                                re.sub(r'@Test\s+(?=fun\s+'+re.escape(names[0])+r'\b)', '', original, count=1),
                                original+'\n@Test fun unexpectedSyntheticCase() {}\n'):
                    self.assertNotEqual(original, changed)
                    path.write_text(changed, encoding='utf-8')
                    with self.assertRaises(AssertionError):
                        check(expected)

    def test_real_reconnect_verifier_requires_nonempty_ninety_percent_coverage(self):
        _, required, code = self.gate()
        classes = {'io.syn443.policy.VerifiedSupportReconnectPermit', 'io.syn443.policy.VerifiedSupportReconnectPermit.Companion'}
        owner, source, names = required['policy']
        original = (Path(__file__).resolve().parent.parent/source).read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root/source
            path.parent.mkdir(parents=True)
            path.write_text(original, encoding='utf-8')
            def check():
                exec(code, dict(mode='policy', RECONNECT_SUGGESTION_REQUIRED=required,
                                identities={(owner, name) for name in names}, root=root, re=re))
            for actual, covered, missed, empty in ((classes, 8, 2, False), (classes, 0, 0, False),
                                                  (classes, 9, 1, True), (set(), 9, 1, False)):
                self.coverage(root, actual, covered, missed, empty)
                with self.assertRaises(AssertionError):
                    check()
            report = self.coverage(root, classes)
            verify_classes(report, classes)
            check()


if __name__ == '__main__':
    unittest.main()
