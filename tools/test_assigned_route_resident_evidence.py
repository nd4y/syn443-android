import ast
from pathlib import Path
import re
import tempfile
import unittest


def source_fences(login, tunnel, resident):
    entry = login.split('internal fun residentAssignedRoute(', 1)[1].split('internal fun isolatedForTest', 1)[0]
    assert 'instance?.attachAssignedRouteDiagnostic(owner, input)' in entry
    assert not any(value in entry for value in ('get(context)', 'recover(', 'start(', 'LoginController('))
    attachment = login.split('internal fun attachAssignedRouteDiagnostic(', 1)[1].split('private fun prepareResidentAssignedRoute', 1)[0]
    assert 'getCallingUid() != android.os.Process.myUid()' in attachment
    assert 'LoginPhase.POLICY_CACHED' in attachment and 'diagnosticUnlocked()' in attachment
    assert not any(value in attachment for value in ('journal.read', 'journal.snapshot', 'journal.commit', 'DeviceKey.', 'PhysicalIdentityRoute.capture', 'LifecycleAccess.resident'))
    prepare = login.split('private fun prepareResidentAssignedRoute(', 1)[1].split('/** Only called under', 1)[0]
    assert 'data.session == session' in prepare and 'journal.captureDiagnosticFence(login)' in prepare
    assert 'session.session.deviceId == login.deviceId' in prepare
    assert 'session.session.generation == login.sessionGeneration' in prepare
    assert 'Clock(currentBoot, elapsed())' in prepare and 'Clock(boot(), elapsed())' not in prepare
    assert 'hot() && request.available()' in prepare
    locked = prepare.split('synchronized(commands) {', 1)[1].split('}', 1)[0]
    assert 'require(hot() && workerEpoch == epoch && activeScope == null)' in locked
    assert not any(value in locked for value in ('authorize()', 'current(login)', 'journal.', 'engine.authorize', 'request.close'))
    engine = tunnel.split('private fun captureAssignedRouteDiagnosticEngine(', 1)[1].split('/** Explicit preview', 1)[0]
    hot = engine.split('fun current():', 1)[1].split('fun authorized()', 1)[0]
    assert 'Recovery.current(store.checkpoint(), captured.scope.intent)' in engine
    assert not any(value in hot for value in ('store.', 'Recovery.', 'prepareAssignedRouteCheck', 'bindService', 'startService'))
    assert 'val live = if (expected == null) ::current else ::authorized' in engine
    close = resident.split('override fun close()', 1)[1]
    assert close.index('retired(this)') < close.index('binding.getAndSet(null)')
    assert 'main.post { request.close() }' in close


class AssignedRouteResidentEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parent.parent
        source = self.root / 'tools/check_test_evidence.py'
        tree = ast.parse(source.read_text(encoding='utf-8'))
        name = 'ASSIGNED_ROUTE_RESIDENT_REQUIRED'
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
        block, = [node for node in tree.body if isinstance(node, ast.If) and
                  any(isinstance(child, ast.Name) and child.id == name for child in ast.walk(node))]
        self.names = ast.literal_eval(declaration.value)
        self.assertEqual([8, 2], [len(value) for value in self.names.values()])
        self.expected = {('io.syn443.android.' + owner, method)
                         for owner, methods in self.names.items() for method in methods}
        self.gate = compile(ast.Module(body=[declaration, block], type_ignores=[]), str(source), 'exec')

    def check(self, identities, root=None):
        exec(self.gate, {'root': root or self.root, 'mode': 'emulator', 're': re, 'identities': identities})

    def test_all_ten_exact_hosted_outcomes_are_required(self):
        self.check(self.expected)
        for missing in self.expected:
            for substitute in (None, ('foreign.' + missing[0], missing[1]), (missing[0], 'renamedOutcome')):
                observed = self.expected - {missing}
                if substitute:
                    observed.add(substitute)
                with self.assertRaises(AssertionError):
                    self.check(observed)

    def test_missing_renamed_or_duplicate_test_source_cannot_pass(self):
        prefix = Path('app/src/androidTest/kotlin/io/syn443/android')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for owner in self.names:
                path = prefix / (owner + '.kt')
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).write_text((self.root / path).read_text(encoding='utf-8'), encoding='utf-8')
            for owner, names in self.names.items():
                path = prefix / (owner + '.kt')
                original = (self.root / path).read_text(encoding='utf-8')
                for method in names:
                    for changed in (original.replace(method, 'renamedOutcome'),
                                    re.sub(r'@Test\s+(?=fun\s+' + re.escape(method) + r'\b)', '', original, count=1),
                                    original + '\n@Test fun ' + method + '() {}\n'):
                        (root / path).write_text(changed, encoding='utf-8')
                        with self.assertRaises(AssertionError):
                            self.check(self.expected, root)
                    (root / path).write_text(original, encoding='utf-8')

    def test_private_caller_keeps_durable_reads_outside_hot_fences(self):
        prefix = self.root / 'app/src/main/kotlin/io/syn443/android/vpn'
        inputs = [(prefix / name).read_text(encoding='utf-8') for name in
                  ('LoginController.kt', 'TunnelService.kt', 'AssignedRouteResidentOwner.kt')]
        source_fences(*inputs)
        mutations = [
            (0, 'instance?.attachAssignedRouteDiagnostic(owner, input)', 'get(context).attachAssignedRouteDiagnostic(owner, input)'),
            (0, 'data.session == session', 'true'),
            (0, 'Clock(currentBoot, elapsed())', 'Clock(boot(), elapsed())'),
            (0, 'require(hot() && workerEpoch == epoch && activeScope == null)', 'authorize()'),
            (1, 'fun current(): Boolean = attached()', 'fun current(): Boolean = store.checkpoint().desiredOn && attached()'),
            (2, 'main.post { request.close() }', 'request.close()'),
        ]
        for index, before, after in mutations:
            changed = inputs.copy()
            self.assertIn(before, changed[index])
            changed[index] = changed[index].replace(before, after, 1)
            with self.assertRaises(AssertionError):
                source_fences(*changed)


if __name__ == '__main__':
    unittest.main()
