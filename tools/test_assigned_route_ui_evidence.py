import ast
from pathlib import Path
import re
import tempfile
import unittest


def source_fences(provider, panel, bridge, controls):
    opening = provider.split('if (method in AssignedRouteForegroundBridge.methods)', 1)
    assert len(opening) == 2
    branch = opening[1].split('if (method == "operator-read-access")', 1)[0]
    assert 'initializeUnlocked()' not in opening[0].split('override fun call', 1)[1]
    assert 'caller == Process.myUid()' in branch and '2000' not in branch
    assert 'input.keySet() ==' in branch and 'as? Long' in branch
    assert 'initializeUnlocked' not in branch and 'LoginController.get' not in branch
    assert 'BackHandler(owner != null)' in panel and 'previous?.leaveForeground()' in panel
    assert 'Lifecycle.Event.ON_PAUSE' in panel and 'Lifecycle.Event.ON_STOP' in panel
    assert 'onDispose { owner?.leaveForeground(); work?.cancel();' in panel
    assert 'minOf(deadline, cutoff)' in panel and 'require(next.revision >= view.revision)' in panel
    assert 'val selected = owner ?: return@LaunchedEffect' in panel
    assert 'if (owner !== selected || !visible || !selected.foreground.get())' in panel
    assert 'LoginController.residentAssignedRoute(owner, input)' in bridge
    assert 'revision != current.revision || current.resident.working()' in bridge
    assert 'it.id == id && it.owner === owner' in bridge
    assert 'current.resident.runChoice()' in bridge and 'current.resident.sendChoice()' in bridge
    assert 'observations' in bridge and not any(value in bridge for value in ('body()', 'native.', 'startService', 'recover('))
    assert 'AssignedRouteDiagnosticPanel(lifecycle)' in controls
    assert controls.index('if (detailsOpen) {') < controls.index('AssignedRouteDiagnosticPanel(lifecycle)')


class AssignedRouteUiEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parent.parent
        source = self.root / 'tools/check_test_evidence.py'
        tree = ast.parse(source.read_text(encoding='utf-8'))
        name = 'ASSIGNED_ROUTE_UI_REQUIRED'
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
        block, = [node for node in tree.body if isinstance(node, ast.If) and
                  any(isinstance(child, ast.Name) and child.id == name for child in ast.walk(node))]
        self.names = ast.literal_eval(declaration.value)
        self.assertEqual([9, 4], [len(value) for value in self.names.values()])
        self.expected = {('io.syn443.android.' + owner, method)
                         for owner, methods in self.names.items() for method in methods}
        self.gate = compile(ast.Module(body=[declaration, block], type_ignores=[]), str(source), 'exec')

    def check(self, identities, root=None):
        exec(self.gate, {'root': root or self.root, 'mode': 'emulator', 're': re, 'identities': identities})

    def test_each_thirteen_exact_ui_and_bridge_outcome_is_mandatory(self):
        self.check(self.expected)
        for missing in self.expected:
            for substitute in (None, ('foreign.' + missing[0], missing[1]), (missing[0], 'renamedOutcome')):
                observed = self.expected - {missing}
                if substitute:
                    observed.add(substitute)
                with self.assertRaises(AssertionError):
                    self.check(observed)

    def test_source_rename_annotation_removal_and_duplication_cannot_mask_missing_ui(self):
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

    def test_same_uid_early_bridge_and_owned_ui_have_no_initialization_fallback(self):
        root = self.root / 'app/src/main/kotlin/io/syn443/android'
        inputs = [(root / name).read_text(encoding='utf-8') for name in
                  ('vpn/ControlProvider.kt', 'support/AssignedRouteDiagnosticPanel.kt',
                   'vpn/AssignedRouteForegroundBridge.kt', 'vpn/VpnControls.kt')]
        source_fences(*inputs)
        mutations = [
            (0, 'require(caller == Process.myUid())\n                val input', 'initializeUnlocked()\n                val input'),
            (1, 'previous?.leaveForeground()', 'previous?.finishSend()'),
            (1, 'minOf(deadline, cutoff)', 'cutoff'),
            (1, 'require(next.revision >= view.revision)', 'require(true)'),
            (2, 'it.id == id && it.owner === owner', 'it.id == id'),
            (2, 'revision != current.revision || current.resident.working()', 'current.resident.working()'),
        ]
        for index, before, after in mutations:
            changed = inputs.copy()
            self.assertIn(before, changed[index])
            changed[index] = changed[index].replace(before, after, 1)
            with self.assertRaises(AssertionError):
                source_fences(*changed)


if __name__ == '__main__':
    unittest.main()
