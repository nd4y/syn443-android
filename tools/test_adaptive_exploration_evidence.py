import ast
from pathlib import Path
import re
import tempfile
import unittest


class AdaptiveExplorationEvidenceTest(unittest.TestCase):
    def gate(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        blocks = [node for node in ast.parse(source).body if isinstance(node, ast.If) and any(
            isinstance(item, ast.Assign) and any(isinstance(target, ast.Name) and
                target.id == 'optional_exploration_required' for target in item.targets)
            for item in node.body)]
        self.assertEqual(1, len(blocks))
        declaration = next(item for item in blocks[0].body if isinstance(item, ast.Assign))
        names = ast.literal_eval(declaration.value)
        code = compile(ast.Module(body=blocks[0].body, type_ignores=[]), '<optional-exploration-gate>', 'exec')
        identities = {(owner, name) for owner, methods in names.items() for name in methods}
        self.assertEqual(8, len(identities))
        return root, code, names, identities

    def test_complete_actual_inventory_passes_and_each_missing_or_foreign_root_fails(self):
        root, code, names, identities = self.gate()
        scope = {'root': root, 're': re, 'identities': list(identities)}
        exec(code, scope.copy())
        self.assertEqual({'io.syn443.android.AdaptiveExplorationDelayTest': 3,
                          'io.syn443.android.ManagedAdaptiveRoutesTest': 5},
                         {owner: len(methods) for owner, methods in names.items()})
        for missing in identities:
            for replacement in (None, ('foreign.Test', missing[1]), (missing[0], 'unrelatedRoot')):
                altered = identities - {missing}
                if replacement is not None:
                    altered.add(replacement)
                with self.assertRaises(AssertionError):
                    exec(code, {**scope, 'identities': list(altered)})

    def test_renamed_duplicate_or_unannotated_source_root_cannot_satisfy_the_gate(self):
        root, code, names, identities = self.gate()
        with tempfile.TemporaryDirectory() as directory:
            fixture_root = Path(directory)
            for owner in names:
                relative = Path('app/src/androidTest/kotlin') / (owner.replace('.', '/') + '.kt')
                target = fixture_root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text((root / relative).read_text(encoding='utf-8'), encoding='utf-8')
            scope = {'root': fixture_root, 're': re, 'identities': list(identities)}
            exec(code, scope.copy())
            for owner, methods in names.items():
                target = fixture_root / 'app/src/androidTest/kotlin' / (owner.replace('.', '/') + '.kt')
                original = target.read_text(encoding='utf-8')
                for name in methods:
                    removed_annotation = re.sub(r'@Test\s+(?=fun\s+' + re.escape(name) + r'\b)', '', original, count=1)
                    for altered in (original.replace(name, 'renamedRoot'), removed_annotation,
                                    original + '\n@Test fun ' + name + '() {}\n'):
                        target.write_text(altered, encoding='utf-8')
                        with self.assertRaises(AssertionError):
                            exec(code, scope.copy())
                    target.write_text(original, encoding='utf-8')

    def test_optional_delay_keeps_first_and_empty_page_cadence_and_existing_required_roots(self):
        root, _, _, _ = self.gate()
        source = (root / 'app/src/main/kotlin/io/syn443/android/vpn/ManagedAdaptiveRoutes.kt').read_text(encoding='utf-8')
        self.assertIn('if(changed || group.exploreAt==0L)group.exploreAt=maxOf(now+300_000,work.optionalExploreAt ?: 0L)', source)
        self.assertIn('group.exploreAt=now+300_000\n            return minOf(group.exploreAt,maxOf(now,group.measuredAt+maintenanceCadence))', source)
        self.assertEqual(1, source.count('AdaptiveExplorationDelay.afterHandoff('))
        admitted = source[source.index('private fun admitted('):source.index('private fun deferRejectedHandoff(')]
        self.assertLess(admitted.index('if(!handedOff)'), admitted.index('AdaptiveExplorationDelay.afterHandoff('))
        self.assertIn('if(work.explore) {\n            val deadline=AdaptiveExplorationDelay.afterHandoff(', admitted)
        self.assertIn('group.improvementPath?.id==work.path.id', admitted)
        self.assertLess(admitted.index('val continuedExploreAt='), admitted.index('group.forceCheck=false'))
        self.assertIn('!group.urgentRecheck && !group.forceCheck && group.failure==null', admitted)
        gate = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        for name in ('emptyReservePageKeepsIncumbentFreshAndResumesFromItsCursor',
                     'sparseRecoveryFindsTheLastEligibleHopWithoutForceOrExtraNetworkProbes',
                     'sharedControllerBudgetRetainsRoutineReserveAndRollingHourAcrossNativeRecreation',
                     'sixteenGroupsRetainFairProgressRoutineReserveAndHourlyDebtAcrossRebind',
                     'originalAndCurrentLeaseDeadlinesFenceWaitingGrant'):
            self.assertIn(name, gate)
        self.assertRegex(gate, r'elif mode=="emulator":\n(?:    [^\n]*\n)*?    minimum=524\n')


if __name__ == '__main__':
    unittest.main()
