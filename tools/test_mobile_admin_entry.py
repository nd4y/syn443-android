import ast
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parent.parent
ENTRY = 'io.syn443.android.AdminPanelEntryTest'
CONTROLLER = 'io.syn443.android.LoginControllerTest'
REQUIRED = {
    (ENTRY, 'compactPanelChoiceRequiresOneExplicitDestinationAndSupportsCancel'),
    (ENTRY, 'panelChoiceCannotOutliveAccessSessionVisitOrComposition'),
    (ENTRY, 'authorizedHomeActionOpensExactCustomTabAndSeparateLoginKeepsNativeRoute'),
    (ENTRY, 'ordinaryAccountAndLostGrantGenerationForegroundOrCompositionNeverLaunchLatePanel'),
    (ENTRY, 'busyDuplicateDeniedAndUnavailableBrowserNeverRetryOrFallback'),
    (CONTROLLER, 'expiredAdministrativeGrantCannotLaunchOfflineOrSurviveExplicitDenial'),
}


class MobileAdminEntryEvidenceTest(unittest.TestCase):
    def inventory(self):
        source = (ROOT / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        rows = []
        for statement in ast.parse(source).body:
            if isinstance(statement, ast.Assign) and any(
                    isinstance(target, ast.Name) and target.id == 'ADMIN_BROWSER_REQUIRED'
                    for target in statement.targets):
                rows.extend(ast.literal_eval(statement.value))
            elif isinstance(statement, ast.AugAssign) and isinstance(statement.target, ast.Name) \
                    and statement.target.id == 'ADMIN_BROWSER_REQUIRED':
                self.assertIsInstance(statement.op, ast.Add)
                rows.extend(ast.literal_eval(statement.value))
        return source, rows

    def test_six_actual_outcomes_are_required_with_all_six_prior_browser_roots(self):
        source, rows = self.inventory()
        self.assertEqual(len(rows), len(set(rows)))
        self.assertTrue(REQUIRED <= set(rows))
        self.assertEqual(len(set(rows) - REQUIRED), 6)
        self.assertIn('assert set(ADMIN_BROWSER_REQUIRED) <= set(identities)', source)
        self.assertIn('if mode=="emulator":', source.split('ADMIN_BROWSER_REQUIRED +=', 1)[1].split(
            '# Signed administrative discovery', 1)[0])

    def test_required_methods_exist_in_the_actual_android_classes(self):
        _, rows = self.inventory()
        for class_name, method in rows:
            file = ROOT / ('app/src/androidTest/kotlin/' + class_name.replace('.', '/') + '.kt')
            methods = re.findall(r'@Test\s+fun\s+(\w+)\s*\(', file.read_text(encoding='utf-8'))
            self.assertEqual(methods.count(method), 1, (class_name, method))
        entry_source = (ROOT / 'app/src/androidTest/kotlin/io/syn443/android/AdminPanelEntryTest.kt').read_text(encoding='utf-8')
        self.assertEqual(set(re.findall(r'@Test\s+fun\s+(\w+)\s*\(', entry_source)),
                         {method for owner, method in REQUIRED if owner == ENTRY})


if __name__ == '__main__':
    unittest.main()
