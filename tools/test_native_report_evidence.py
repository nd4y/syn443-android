import json
from pathlib import Path
import unittest

from check_native_report_evidence import (
    MODULE, BRIDGE, MODULE_ROOTS, BRIDGE_ROOTS, ROSTER_ROOT, report_sources, source_bindings, verify,
)

ROSTER_TESTS = tuple(f'{ROSTER_ROOT}/{case}' for case in ('target-retained', 'target-removed', 'oversized-tail'))


class NativeReportEvidenceTest(unittest.TestCase):
    def sources(self):
        root = Path(__file__).resolve().parent.parent
        return report_sources(root)

    def rows(self):
        rows = []
        for package, roots in ((MODULE, MODULE_ROOTS), (BRIDGE, BRIDGE_ROOTS)):
            rows.append({'Action': 'start', 'Package': package})
            for name in sorted(roots):
                rows.append({'Action': 'run', 'Package': package, 'Test': name})
                if name == ROSTER_ROOT:
                    for case in ROSTER_TESTS:
                        rows.extend({'Action': action, 'Package': package, 'Test': case} for action in ('run', 'pass'))
                rows.append({'Action': 'pass', 'Package': package, 'Test': name})
            rows.append({'Action': 'pass', 'Package': package})
        return rows

    def verify(self, rows):
        return verify([json.dumps(row) for row in rows], *self.sources())

    def test_actual_roots_are_source_bound_and_both_packages_complete(self):
        self.assertEqual({MODULE: 63, BRIDGE: 11}, self.verify(self.rows()))
        module, bridge = self.sources()
        with self.assertRaises(AssertionError):
            source_bindings(module.replace(next(iter(MODULE_ROOTS)), 'TestSubstituted'), bridge)

    def test_resolver_cache_assignment_and_transport_paths_are_required_for_netbird(self):
        for name in (
            'TestOverlayExchangeUsesCurrentAssignment',
            'TestOverlayLookupUsesCurrentAssignment',
            'TestManagedNamesHonorsExactTTLAndUnknownAddresses',
            'TestManagedNamesReplacesAnswersAndSeparatesFamilies',
            'TestManagedNamesRejectsStaleOwnerAndResponses',
            'TestManagedNamesResetRequiresFreshAnswer',
            'TestManagedNamesRejectsConflictingLiveAssignments',
            'TestManagedNamesConcurrentQueriesAndReset',
            'TestManagedNamesBoundsCanonicalChainLifetime',
            'TestManagedNamesEnforcesQueryAndAddressLimits',
            'TestManagedNamesValidatesReplyAndSeparatesFamilies',
            'TestManagedTransportSharesOnlyPeerAssignments',
            'TestManagedTransportFencesInterruptedExchange',
            'TestManagedTransportIgnoresServiceAndLocalQueries',
            'TestManagedTransportRequiresLiveAssignmentGuard',
            'TestRemoteDNSPreservesTransportLifecycle',
            'TestRemoteDNSPublishesOnlyTUNAnswersAcrossAliases',
            'TestRemoteDNSRejectsInterruptedAnswers',
            'TestRemoteDNSRejectsMissingOrLocalOwner',
        ):
            self.assertIn(name, MODULE_ROOTS)
            rows = self.rows()
            for candidate in (
                [row for row in rows if row.get('Test') != name],
                [dict(row, Package=BRIDGE) if row.get('Test') == name else row for row in rows],
            ):
                with self.assertRaises(AssertionError):
                    self.verify(candidate)

    def test_remote_resolvers_bind_the_bridge_and_protocol_inventory(self):
        for name in (
            'TestManagedDNSOwnerRequiresExclusiveManagedPath',
            'TestManagedDNSOwnerRejectsAmbiguousGraphs',
            'TestManagedDNSOwnerAgreesOnUnicodeTagBoundaries',
            'TestManagedDNSOwnerBoundsNestedGroups',
            'TestManagedDNSOwnerShadowsEarlierContexts',
            'TestManagedDNSRemoteRegistryAcrossProtocols',
        ):
            self.assertIn(name, BRIDGE_ROOTS)
            rows = self.rows()
            for candidate in (
                [row for row in rows if row.get('Test') != name],
                [dict(row, Package=MODULE) if row.get('Test') == name else row for row in rows],
            ):
                with self.assertRaises(AssertionError):
                    self.verify(candidate)

    def test_roster_limit_binds_literal_table_to_subtests(self):
        module, bridge = self.sources()
        prefix, name, body = module.partition('func ' + ROSTER_ROOT + '(')
        self.assertTrue(name)
        for old, new in (('"oversized-tail"', '"target-retained"'),
                         ('"target-removed"', '"changed" /* "target-removed" */'),
                         ('t.Run(kind,', 't.Run("kind",')):
            with self.subTest(replacement=new), self.assertRaises(AssertionError):
                source_bindings(prefix + name + body.replace(old, new, 1), bridge)

    def test_roster_limit_requires_each_leaf_once_before_root_passes(self):
        for case in ROSTER_TESTS:
            for change in ('missing', 'duplicate', 'missing-pass', 'fail', 'skip', 'error'):
                rows = self.rows()
                index = next(i for i, row in enumerate(rows) if row.get('Test') == case)
                if change == 'missing':
                    del rows[index:index + 2]
                elif change == 'duplicate':
                    rows[index:index] = rows[index:index + 2]
                elif change == 'missing-pass':
                    del rows[index + 1]
                else:
                    rows[index + 1]['Action'] = change
                with self.subTest(case=case, change=change), self.assertRaises(AssertionError):
                    self.verify(rows)

    def test_roster_limit_rejects_foreign_or_substituted_leaves(self):
        for change in ('foreign', 'substitute', 'extra', 'nested', 'late'):
            rows = self.rows()
            index = next(i for i, row in enumerate(rows) if row.get('Test') == ROSTER_TESTS[-1])
            pair = rows[index:index + 2]
            if change == 'foreign':
                for row in pair:
                    row['Package'] = BRIDGE
            elif change == 'late':
                rows[index:index + 3] = [rows[index + 2], *pair]
            elif change == 'substitute':
                for row in pair:
                    row['Test'] = ROSTER_ROOT + '/replacement'
            else:
                suffix = '#01' if change == 'extra' else '/nested'
                rows[index + 2:index + 2] = [dict(row, Test=row['Test'] + suffix) for row in pair]
            with self.subTest(change=change), self.assertRaises(AssertionError):
                self.verify(rows)

    def test_missing_local_service_owner_or_late_result_is_not_a_pass(self):
        for name in ('TestLocalServiceRequiresUniqueCurrentPeer', 'TestLocalServiceRetiresLateDialWithJob'):
            with self.subTest(name=name):
                with self.assertRaises(AssertionError):
                    self.verify([r for r in self.rows() if r.get('Test') != name])

    def test_interrupted_setup_and_dispatch_storage_are_mandatory(self):
        for name in ('TestInterruptedSetupRecoversSamePeer', 'TestInterruptedSetupDistinguishesDenialAndStorage',
                     'TestRegistrationAttemptLifecycle', 'TestRegistrationAttemptCompatibility',
                     'TestRegistrationAttemptRejectsDamagedRecord', 'TestRegistrationAttemptRechecksIdentity'):
            with self.subTest(name=name), self.assertRaises(AssertionError):
                self.verify([r for r in self.rows() if r.get('Test') != name])

    def test_recovery_only_registration_cannot_be_omitted(self):
        for name in (
            'TestLocalRecoveryEvidenceRequiresExclusiveBinding',
            'TestLocalRecoveryEvidenceRequiresExistingOwner',
            'TestLocalRecoveryEvidenceRestoresOnlyAfterLiveStart',
            'TestLocalRecoveryEvidenceFencesMarkerLossDuringStart',
        ):
            with self.subTest(name=name), self.assertRaises(AssertionError):
                self.verify([r for r in self.rows() if r.get('Test') != name])

    def test_completed_start_and_lost_callback_must_be_exercised(self):
        for name in ('TestManagedRestartBeforeControllerProofSkipsSetup',
                     'TestManagedStopDuringSuccessfulStartKeepsKeylessRecovery'):
            with self.subTest(name=name):
                rows = [r for r in self.rows() if r.get('Test') != name]
                with self.assertRaises(AssertionError):
                    self.verify(rows)

    def test_missing_failed_skipped_duplicate_and_foreign_outcomes_are_rejected(self):
        for action in ('fail', 'skip'):
            rows = self.rows()
            rows[2]['Action'] = action
            with self.assertRaises(AssertionError): self.verify(rows)
        for mutate in ('missing', 'duplicate', 'foreign', 'before-start', 'no-completion'):
            rows = self.rows()
            if mutate == 'missing': del rows[1:3]
            elif mutate == 'duplicate': rows[3:3] = rows[1:3]
            elif mutate == 'foreign': rows[1]['Package'] = BRIDGE
            elif mutate == 'before-start': rows[0], rows[1] = rows[1], rows[0]
            else: rows.pop()
            with self.assertRaises(AssertionError): self.verify(rows)

    def test_unrelated_failure_late_event_and_malformed_metadata_cannot_hide(self):
        for inserted in ({'Action': 'fail', 'Package': MODULE, 'Test': 'TestExisting'},
                         {'Action': 'pass', 'Package': MODULE, 'Test': []},
                         {'Action': 'output', 'Package': MODULE, 'ImportPath': BRIDGE}):
            rows = self.rows()
            rows.insert(1, inserted)
            with self.assertRaises(AssertionError): self.verify(rows)
        with self.assertRaises(AssertionError): self.verify(self.rows() + [{'Action': 'output', 'Package': MODULE}])
        for raw in ('[]', '{"Action":"start","Action":"pass","Package":"io.syn443/engine-netbird"}', '{}'):
            with self.assertRaises((AssertionError, ValueError)):
                verify([raw], *self.sources())
