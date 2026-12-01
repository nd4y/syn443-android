import ast
from pathlib import Path
import re
import tempfile
import unittest
from coverage_evidence import verify_classes


class OptionalFeasibilityEvidenceTest(unittest.TestCase):
    def gate(self):
        root = Path(__file__).resolve().parent.parent
        tree = ast.parse((root / 'tools/check_test_evidence.py').read_text(encoding='utf-8'))
        blocks = [node for node in tree.body if isinstance(node, ast.If) and any(
            isinstance(item, ast.Assign) and any(isinstance(target, ast.Name) and
                target.id == 'optional_feasibility_required' for target in item.targets)
            for item in node.body)]
        self.assertEqual(1, len(blocks))
        self.assertEqual('jvm', ast.literal_eval(blocks[0].test.comparators[0]))
        declaration = next(item for item in blocks[0].body if isinstance(item, ast.Assign))
        methods = ast.literal_eval(declaration.value)
        self.assertEqual(9, len(methods))
        code = compile(ast.Module(body=blocks[0].body, type_ignores=[]), '<optional-feasibility-gate>', 'exec')
        owner = 'io.syn443.decision.AdaptiveOptionalFeasibilityTest'
        identities = {(owner, method) for method in methods}
        return root, code, methods, identities

    def test_exact_nine_outcomes_and_two_coverage_classes_are_additive(self):
        root, code, _, identities = self.gate()
        calls = []
        scope = {'root': root, 're': re, 'identities': list(identities),
                 'verify_classes': lambda path, names: calls.append((path, names))}
        exec(code, scope.copy())
        self.assertEqual([(root / 'core/decision/build/reports/jacoco/test/jacocoTestReport.xml', {
            'io.syn443.decision.AdaptiveOptionalFeasibility',
            'io.syn443.decision.AdaptiveOptionalFeasibility.FixedSchedule',
        })], calls)
        for missing in identities:
            for replacement in (None, ('foreign.Test', missing[1]), (missing[0], 'unrelatedRoot')):
                altered = identities - {missing}
                if replacement is not None:
                    altered.add(replacement)
                with self.assertRaises(AssertionError):
                    exec(code, {**scope, 'identities': list(altered)})

    def test_renamed_duplicate_unannotated_or_extra_source_root_fails(self):
        root, code, methods, identities = self.gate()
        relative = Path('core/decision/src/test/kotlin/io/syn443/decision/AdaptiveOptionalFeasibilityTest.kt')
        original = (root / relative).read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory() as directory:
            fixture_root = Path(directory)
            target = fixture_root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            scope = {'root': fixture_root, 're': re, 'identities': list(identities), 'verify_classes': lambda *args: None}
            for name in methods:
                unannotated = re.sub(r'@Test\s+(?=fun\s+' + re.escape(name) + r'\b)', '', original, count=1)
                for changed in (original.replace(name, 'renamedRoot'), unannotated,
                                original + '\n@Test fun ' + name + '() {}\n',
                                original + '\n@Test fun extraRoot() {}\n'):
                    target.write_text(changed, encoding='utf-8')
                    with self.assertRaises(AssertionError):
                        exec(code, scope.copy())
            target.write_text(original, encoding='utf-8')
            exec(code, scope.copy())

    def test_missing_or_undercovered_feasibility_class_cannot_pass(self):
        root, code, _, identities = self.gate()
        calls = []
        exec(code, {'root': root, 're': re, 'identities': list(identities),
                    'verify_classes': lambda path, names: calls.append(names)})
        required = calls[0]
        def report(names, covered=10, missed=0):
            return '<report><package name="synthetic">' + ''.join(
                '<class name="' + name + '"><counter type="LINE" covered="' + str(covered) +
                '" missed="' + str(missed) + '"/></class>' for name in names) + '</package></report>'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'coverage.xml'
            path.write_text(report(required), encoding='utf-8')
            verify_classes(path, required)
            for altered in [report(required, 8, 2)] + [report(required - {name}) for name in required]:
                path.write_text(altered, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_classes(path, required)


if __name__ == '__main__':
    unittest.main()
