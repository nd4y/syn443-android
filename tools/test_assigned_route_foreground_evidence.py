import ast
from pathlib import Path
import re
import tempfile
import unittest


class AssignedRouteForegroundEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parent.parent
        source = self.root / 'tools/check_test_evidence.py'
        tree = ast.parse(source.read_text(encoding='utf-8'))
        name = 'ASSIGNED_ROUTE_FOREGROUND_REQUIRED'
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
        block, = [node for node in tree.body if isinstance(node, ast.If) and
                  any(isinstance(child, ast.Name) and child.id == name for child in ast.walk(node))]
        self.names = ast.literal_eval(declaration.value)
        self.assertEqual([10, 5], [len(value) for value in self.names.values()])
        self.expected = {('io.syn443.android.' + owner, method)
                         for owner, methods in self.names.items() for method in methods}
        self.gate = compile(ast.Module(body=[declaration, block], type_ignores=[]), str(source), 'exec')

    def check(self, identities, root=None):
        exec(self.gate, {'root': root or self.root, 'mode': 'emulator', 're': re, 'identities': identities})

    def test_every_exact_request_and_journal_outcome_is_mandatory(self):
        self.check(self.expected)
        for missing in self.expected:
            for substitute in (None, ('foreign.' + missing[0], missing[1]), (missing[0], 'renamedOutcome')):
                observed = self.expected - {missing}
                if substitute:
                    observed.add(substitute)
                with self.assertRaises(AssertionError):
                    self.check(observed)

    def test_source_drift_cannot_hide_missing_execution(self):
        prefix = Path('app/src/androidTest/kotlin/io/syn443/android')
        sources = {prefix / (owner + '.kt'): sorted(names)[0] for owner, names in self.names.items()}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in sources:
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).write_text((self.root / path).read_text(encoding='utf-8'), encoding='utf-8')
            for path, method in sources.items():
                original = (self.root / path).read_text(encoding='utf-8')
                for changed in (original.replace(method, 'renamedOutcome'),
                                re.sub(r'@Test\s+(?=fun\s+' + re.escape(method) + r'\b)', '', original, count=1),
                                original + '\n@Test fun ' + method + '() {}\n'):
                    (root / path).write_text(changed, encoding='utf-8')
                    with self.assertRaises(AssertionError):
                        self.check(self.expected, root)
                (root / path).write_text(original, encoding='utf-8')


if __name__ == '__main__':
    unittest.main()
