import ast
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock

from local_trial_contract import LOCKED, ORIGINAL_SOURCE, SOURCE, verify_contract, verify_interop


class LocalTrialContractTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parent.parent
        self.source = (self.root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        tree = ast.parse(self.source)
        block, = [node for node in tree.body if isinstance(node, ast.If) and any(
            isinstance(child, ast.Name) and child.id == 'local_trial_required' for child in ast.walk(node))]
        self.gate = compile(ast.Module(body=[block], type_ignores=[]), '<local-trial-gate>', 'exec')
        self.files = ('core/policy/src/test/kotlin/io/syn443/policy/LocalTrialPermitTest.kt',
                      'core/policy/src/test/kotlin/io/syn443/policy/LocalTrialGoInteropTest.kt')
        self.required = [(Path(path).stem, name) for path in self.files for name in re.findall(
            r'@Test\s+fun\s+(\w+)', (self.root / path).read_text(encoding='utf-8'))]
        self.assertEqual(7, len(set(self.required)))

    def check(self, identities, root=None, mode='policy'):
        scope = dict(root=root or self.root, re=re, mode=mode, identities=identities, minimum=31)
        with mock.patch('coverage_evidence.verify_classes') as coverage:
            exec(self.gate, scope)
            self.assertEqual(31, scope['minimum'])
            if mode == 'policy':
                coverage.assert_called_once()
                self.assertEqual({'io.syn443.policy.VerifiedLocalTrialPermit', 'io.syn443.policy.VerifiedLocalTrialPermit.Companion',
                                  'io.syn443.policy.LocalTrialBinding'}, coverage.call_args.args[1])
            else:
                coverage.assert_not_called()

    def outcomes(self):
        return [('io.syn443.policy.' + owner, method) for owner, method in self.required]

    def copy(self, root, names):
        for name in names:
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((self.root / name).read_bytes())

    def test_exact_cp_bytes_hash_domains_and_all36_cases_are_pinned(self):
        self.assertEqual(36, verify_contract(self.root))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.copy(root, ['contracts/lock.json', *('contracts/v1/' + name for name in LOCKED)])
            self.assertEqual(36, verify_contract(root))
            lock = root / 'contracts/lock.json'
            original = lock.read_bytes()
            for name in LOCKED:
                value = json.loads(original)
                value['files'][name] = '0' * 64
                lock.write_text(json.dumps(value), encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_contract(root)
                value = json.loads(original)
                value['files']['wrong-' + name] = value['files'].pop(name)
                lock.write_text(json.dumps(value), encoding='utf-8')
                with self.assertRaises(KeyError):
                    verify_contract(root)
            lock.write_bytes(original)
            schema = root / 'contracts/v1/local-trial.schema.json'
            value = json.loads(schema.read_text(encoding='utf-8'))
            value['$defs']['trial']['additionalProperties'] = True
            schema.write_text(json.dumps(value), encoding='utf-8')
            value = json.loads(original)
            import hashlib
            value['files'][schema.name] = hashlib.sha256(schema.read_bytes()).hexdigest()
            lock.write_text(json.dumps(value), encoding='utf-8')
            with self.assertRaises(AssertionError):
                verify_contract(root)

    def test_every_regular_and_real_go_outcome_is_mandatory_without_changing_old_floors(self):
        outcomes = self.outcomes()
        self.check(outcomes)
        self.check([], mode='identity')
        for missing in outcomes:
            rest = [item for item in outcomes if item != missing]
            for substitute in ([], [('foreign.' + missing[0], missing[1])], [(missing[0], 'renamedRoot')]):
                with self.assertRaises(AssertionError):
                    self.check(rest + substitute)
        self.assertRegex(self.source, r'elif mode=="policy":\n(?:    [^\n]*\n)*?    minimum=31\n')
        self.assertIn('core/policy/build/test-results/localTrialInteropTest', self.source)

    def test_go_and_regular_source_renaming_unannotated_extra_and_duplicate_roots_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.copy(root, self.files)
            self.check(self.outcomes(), root)
            for path in self.files:
                source = root / path
                original = source.read_text(encoding='utf-8')
                method = re.findall(r'@Test\s+fun\s+(\w+)', original)[0]
                no_annotation = re.sub(r'@Test\s+(?=fun\s+' + re.escape(method) + r'\b)', '', original, count=1)
                for changed in (original.replace(method, 'renamedRoot'), no_annotation,
                                original + '\n@Test fun extraRoot() {}\n', original + '\n@Test fun ' + method + '() {}\n'):
                    source.write_text(changed, encoding='utf-8')
                    with self.assertRaises(AssertionError):
                        self.check(self.outcomes(), root)
                source.write_text(original, encoding='utf-8')

    def test_existing_hosted_lane_requires_new_real_go_producer_and_public_only_output(self):
        verify_interop(self.root)
        names = ('tools/prepare-operation-wire-conformance.sh', 'tools/local-trial-go-fixture.go.txt',
                 'core/policy/build.gradle.kts', '.github/workflows/ci.yml', self.files[1])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.copy(root, names)
            verify_interop(root)
            for name, before, after in (
                (names[0], SOURCE, '0' * 40),
                (names[0], ORIGINAL_SOURCE, '0' * 40),
                (names[0], 'cd "$SYN443_OPERATION_OWNED/trial-source"', 'cd "$SYN443_OPERATION_OWNED/source"'),
                (names[0], "-run '^TestLocalTrialGoInteropSpecimen$'", "-run '^TestUnrelatedSpecimen$'"),
                (names[0], 'export SYN443_LOCAL_TRIAL_INTEROP_OUTPUT', 'export SYN443_UNRELATED_OUTPUT'),
                (names[1], 'O_WRONLY|os.O_CREATE|os.O_EXCL', 'O_WRONLY|os.O_CREATE'),
                (names[1], '`json:"policyPublic"`', '`json:"privateKey"`'),
                (names[1], 'x509.MarshalPKIXPublicKey', 'x509.MarshalPKCS8PrivateKey'),
                (names[2], 'exclude("**/LocalTrialGoInteropTest.class")', ''),
                (names[3], ':core:policy:localTrialInteropTest ', ''),
            ):
                path = root / name
                original = path.read_text(encoding='utf-8')
                self.assertIn(before, original)
                path.write_text(original.replace(before, after), encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_interop(root)
                path.write_text(original, encoding='utf-8')

    def test_original_conformance_producers_and_final_status_cleanup_are_preserved(self):
        script = (self.root / 'tools/prepare-operation-wire-conformance.sh').read_text(encoding='utf-8')
        self.assertIn("-run '^TestSupportStatusGoInteropSpecimen$'", script)
        self.assertIn('bash tools/test_enrollment.sh --measurement-scope', script)
        self.assertIn('go run -mod=readonly ./cmd/layer-fixture --operations', script)
        self.assertIn('trap cleanup_operation_conformance EXIT', script)
        self.assertIn('trap \'exit 143\' TERM', script)
        self.assertTrue(script.endswith('set +e\n"$@"\nstatus=$?\nset -e\nexit "$status"\n'))


if __name__ == '__main__':
    unittest.main()
