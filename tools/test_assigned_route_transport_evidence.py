import ast
from pathlib import Path
import re
import tempfile
import unittest


class AssignedRouteTransportEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parent.parent
        source = self.root / 'tools/check_test_evidence.py'
        tree = ast.parse(source.read_text(encoding='utf-8'))
        name = 'ASSIGNED_ROUTE_TRANSPORT_REQUIRED'
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
        block, = [node for node in tree.body if isinstance(node, ast.If) and
                  any(isinstance(child, ast.Name) and child.id == name for child in ast.walk(node))]
        self.names = ast.literal_eval(declaration.value)
        self.assertEqual(11, len(self.names))
        self.owner = 'io.syn443.identity.SupportRouteDiagnosticTransportTest'
        self.tls = ('io.syn443.identity.BoundedHttpTest', 'supportRouteDiagnosticFenceStopsBothPathsAtBothActualTlsWriteBoundaries')
        self.expected = {(self.owner, name) for name in self.names} | {self.tls}
        self.gate = compile(ast.Module(body=[declaration, block], type_ignores=[]), str(source), 'exec')

    def check(self, identities, root=None):
        exec(self.gate, {'root': root or self.root, 'mode': 'identity', 're': re, 'identities': identities})

    def test_all_exact_transport_and_tls_outcomes_are_mandatory(self):
        self.check(self.expected)
        for missing in self.expected:
            for substitute in (None, ('foreign.' + missing[0], missing[1]), (missing[0], 'renamedOutcome')):
                observed = self.expected - {missing}
                if substitute:
                    observed.add(substitute)
                with self.assertRaises(AssertionError):
                    self.check(observed)

    def test_source_rename_duplicate_or_removed_annotation_cannot_hide_missing_execution(self):
        prefix = Path('core/identity/src/test/kotlin/io/syn443/identity')
        sources = {prefix / 'SupportRouteDiagnosticTransportTest.kt': sorted(self.names)[0],
                   prefix / 'BoundedHttpTest.kt': self.tls[1]}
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
