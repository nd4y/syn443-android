"""The additive native readout gate cannot replace old floors or named roots."""
import ast
from pathlib import Path
import re
import tempfile
import unittest


class AdminActivationEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parent.parent
        self.source = (self.root / "tools/check_test_evidence.py").read_text(encoding="utf-8")
        tree = ast.parse(self.source)
        block, = [node for node in tree.body if isinstance(node, ast.If) and any(
            isinstance(child, ast.Name) and child.id == "admin_activation_required" for child in ast.walk(node))]
        self.gate = compile(ast.Module(body=[block], type_ignores=[]), "<activation-evidence>", "exec")
        self.path = Path("app/src/androidTest/kotlin/io/syn443/android/AdminActivationReadoutTest.kt")
        self.kotlin = (self.root / self.path).read_text(encoding="utf-8")
        names = re.findall(r"@Test\s+fun\s+(\w+)", self.kotlin)
        self.assertEqual(8, len(set(names)))
        self.required = [("io.syn443.android.AdminActivationReadoutTest", name) for name in names]

    def check(self, identities, root=None, mode="emulator"):
        scope = dict(root=root or self.root, mode=mode, identities=identities, re=re, minimum=531)
        exec(self.gate, scope)
        self.assertEqual(531, scope["minimum"])

    def test_each_named_outcome_is_required_without_changing_any_historical_floor(self):
        self.check(self.required)
        self.check([], mode="identity")
        for case in self.required:
            others = [item for item in self.required if item != case]
            for replacement in ([], [("foreign." + case[0], case[1])], [(case[0], "renamedCase")]):
                with self.assertRaises(AssertionError):
                    self.check(others + replacement)
            with self.assertRaises(AssertionError):
                self.check(self.required + [case])
        self.assertRegex(self.source, r'elif mode=="emulator":\n(?:    [^\n]*\n)*?    minimum=524\n')

    def test_source_renaming_unannotated_duplicate_and_extra_cases_cannot_satisfy_gate(self):
        method = self.required[0][1]
        no_annotation = re.sub(r"@Test\s+(?=fun\s+" + re.escape(method) + r"\b)", "", self.kotlin, count=1)
        self.assertNotEqual(self.kotlin, no_annotation)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / self.path
            target.parent.mkdir(parents=True)
            target.write_text(self.kotlin, encoding="utf-8")
            self.check(self.required, root)
            for changed in (self.kotlin.replace(method, "renamedCase"), no_annotation,
                            self.kotlin + "\n@Test fun " + method + "() {}\n",
                            self.kotlin + "\n@Test fun extraCase() {}\n"):
                target.write_text(changed, encoding="utf-8")
                with self.assertRaises(AssertionError):
                    self.check(self.required, root)


if __name__ == "__main__":
    unittest.main()
