import json
from pathlib import Path
import re
import unittest
from check_native_diagnostic_evidence import ASSIGNED_REQUIRED, PATH_REQUIRED, REQUIRED, STOP_REQUIRED, verify


class NativeDiagnosticEvidenceTest(unittest.TestCase):
    def rows(self, names=REQUIRED, terminal='pass', package='io.syn443/engine-netbird'):
        return [json.dumps({'Action': action, 'Package': package, 'Test': name}) for name in sorted(names) for action in ('run', terminal)]

    def test_trial_runtime_requires_kernel_exit_lease_and_sdk_in_both_binaries(self):
        from check_native_diagnostic_evidence import TRIAL_RUNTIME_REQUIRED as names
        package = 'io.syn443/bridge'
        root = Path(__file__).resolve().parents[1]
        declared = []
        for source in ('trial_lease', 'trial_runtime', 'trial_timer', 'trial_runtime_config'):
            body = (root / f'native/bridge/{source}_test.go').read_text(encoding='utf-8')
            declared.extend(re.findall(r'^func (Test\w+)\(t \*testing.T\)', body, re.M))
        self.assertCountEqual(declared, names)
        self.assertEqual(14, verify(self.rows(names, package=package), names, package))
        script = (root / 'native/build_engine.sh').read_text(encoding='utf-8')
        for stream in ('native', 'native-race'):
            self.assertEqual(1, script.count(f'check_native_diagnostic_evidence.py" "$work/{stream}-tests.jsonl" --trial-runtime'))
        for case in names:
            missing = self.rows(names - {case}, package=package)
            for substitute in ([], self.rows({case}), self.rows({case}, 'skip', package),
                               self.rows({case}, package=package) * 2):
                with self.assertRaises(AssertionError):
                    verify(missing + substitute, names, package)

    def test_trial_service_requires_the_actual_owner_and_both_transport_streams(self):
        from check_native_diagnostic_evidence import TRIAL_SERVICE_REQUIRED as names
        package = 'io.syn443/bridge'
        self.assertEqual(42, verify(self.rows(names, package=package), names, package))
        script = (Path(__file__).resolve().parents[1] / 'native/build_engine.sh').read_text(encoding='utf-8')
        for stream in ('native', 'native-race'):
            self.assertIn(f'check_native_diagnostic_evidence.py" "$work/{stream}-tests.jsonl" --trial-service', script)
        for case in ('TestTrialServiceAdmissionBoundsAndSingleUse',
                     'TestTrialServiceRouteBindsExactBytesAndBounds',
                     'TestTrialServiceHTTPSRejectsAmbiguousResponses',
                     'TestTrialServiceRetirementFailureNeverReleasesReservation',
                     'TestTrialServiceWireConnectAndTwoHopRetireOnce/socks-http',
                     'TestTrialServiceWireSuspendBeforeGet/at-deadline',
                     'TestTrialServiceWireNetworkChangeCancelsBlockedReply/network',
                     'TestTrialServiceWireRejectsProbeOverlap'):
            self.assertIn(case, names)
            missing = self.rows(names - {case}, package=package)
            for substitute in ([], self.rows({case}), self.rows({case}, 'skip', package),
                               self.rows({case}, package=package) * 2):
                with self.assertRaises(AssertionError):
                    verify(missing + substitute, names, package)

    def test_transport_matrix_requires_both_rule_set_paths_and_live_counters(self):
        from check_native_diagnostic_evidence import TRANSPORT_REQUIRED as names
        package = 'io.syn443/bridge'
        for case in ('TestLocalBinaryRulesFollowChainedDefaultAndIsolateReplacements',
                     'TestWireGuardInboundGuardCannotShadowApplicationTun',
                     'TestWireGuardProbeRequiresUDPOnEveryCarrierAndKeepsExistingIDs',
                     'TestWireGuardEndpointUsesVerifiedURLTestDatagramPath',
                     'TestWireGuardLocalRepliesSurviveRejectedPeerFlows',
                     'TestWireGuardLocalIPv6DNSViaURLTest',
                     'TestLocalCacheLeavesSelectionToControllerAndPersistsRuleSets',
                     'TestLocalActivityTracksTUNRuleIdentityAndDefault',
                     'TestLocalGroupsHideFailedURLTestChoiceBeforeNextScan',
                     'TestLocalGroupsObserveURLTestButCannotOverrideIt',
                     'TestLocalReplyIgnoresIncompleteAndAmbiguousChoices',
                     'TestLocalReplyRetiresWithWindowAndKeepsTransportsSeparate',
                     'TestLocalReplyExcludesNestedDialAndSharedCarrier',
                     'TestLocalReplyBoundsAndConcurrentObservation',
                     'TestLocalReplyTCPKeepsSelectedChainAcrossSwitch',
                     'TestLocalReplyUDPKeepsSelectedVLESSAcrossSwitch',
                     'TestLocalRoutesMixedDNSRouting'):
            with self.subTest(case=case):
                self.assertIn(case, names)
                others = self.rows(names - {case}, package=package)
                for data in (others, others + self.rows({case}, terminal='skip', package=package),
                             others + self.rows({case})):
                    with self.assertRaises(AssertionError):
                        verify(data, names, package)

    def test_focused_mesh_checks_use_the_normal_pinned_native_job_without_publishing(self):
        workflows = Path(__file__).resolve().parent.parent / '.github/workflows'
        workflow = (workflows / 'mesh-checks.yml').read_text(encoding='utf-8')
        ci = (workflows / 'ci.yml').read_text(encoding='utf-8')
        normal = ci.split('\n  native:\n', 1)[1].split('    steps:\n', 1)[1]
        normal = normal.split('      - name: Test NetBird direct recovery', 1)[0]
        before, setup = normal.split('      - uses: actions/setup-go@')
        self.assertIn("branches: ['test/mesh-route-*']", workflow)
        self.assertIn('permissions:\n  contents: read\n', workflow)
        self.assertIn(before + '          fetch-depth: 0\n', workflow)
        self.assertIn('python3 tools/check_public_data.py --history', workflow)
        self.assertIn('bash tools/scan_secrets.sh', workflow)
        self.assertTrue(workflow.endswith('      - uses: actions/setup-go@' + setup))
        self.assertIn('SYN443_RACE=1', setup)
        self.assertIn('bash native/build_engine.sh', setup)
        self.assertEqual(normal.count('uses:'), workflow.count('uses:'))
        self.assertNotRegex(workflow, r'\bsecrets\b')
        for marker in ('upload-artifact', 'workflow_run:', 'pull_request_target:', 'id-token:'):
            self.assertNotIn(marker, workflow)

    def test_passive_group_selection_requires_ordinary_and_race_outcomes(self):
        script = (Path(__file__).resolve().parent.parent / 'native/build_engine.sh').read_text()
        name = 'TestURLTestPassiveSelectionFollowsFailedDialsBeforeUpdate'
        pattern = re.search(r"-run '([^']+)' github.com/sagernet/sing-box/protocol/group ", script)
        self.assertIsNotNone(pattern)
        startup = 'TestURLTestConcurrentStartupAndRetirement'
        for test in (name, startup, 'TestURLTestEarlyTCPAdmission', 'TestURLTestEarlyTCPReserve'):
            self.assertRegex(test, pattern[1])
        gates = re.findall(r'for test in ([^;]+); do\n([^\n]+)', script)
        streams = [body for names, body in gates if name in names.split()]
        self.assertEqual(len(streams), 2)
        for names, _ in gates:
            if name in names.split():
                self.assertEqual(names.split().count(name + '/selector/{tcp,udp,packet}'), 1)
                self.assertEqual(names.split().count(startup), 1)
        for body, stream in zip(streams, ('early-tcp-tests', 'native-patched-race-tests')):
            self.assertIn(f'"$work/{stream}.jsonl"', body)
            self.assertIn('.Package == "github.com/sagernet/sing-box/protocol/group"', body)
            self.assertIn('.Test == $test', body)
            self.assertIn('== ["run","pass"]', body)

    def test_transport_matrix_cannot_omit_leaf_or_replace_package(self):
        from check_native_diagnostic_evidence import TRANSPORT_REQUIRED as names
        package = 'io.syn443/bridge'
        rows = self.rows(names, package=package)
        self.assertEqual(246, verify(rows, names, package))
        for bad in (rows[2:], rows[:-2], rows + rows[:2], self.rows(names),
                    self.rows(names, terminal='skip', package=package)):
            with self.assertRaises(AssertionError):
                verify(bad, names, package)
        script = (Path(__file__).resolve().parent.parent / 'native/build_engine.sh').read_text()
        for stream in ('native-tests', 'native-race-tests'):
            self.assertIn(f'python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/{stream}.jsonl" --transport-matrix', script)

    def test_local_xhttp_import_requires_both_echoes_and_denials(self):
        from check_native_diagnostic_evidence import TRANSPORT_REQUIRED as names
        package = 'io.syn443/bridge'
        root = 'TestLocalXHTTPImportedOptions'
        required = {root, root + '/packet-up/valid', root + '/packet-up/wrong-uuid',
                    root + '/stream-one/valid', root + '/stream-one/wrong-uuid'}
        self.assertEqual(required, {name for name in names if name.startswith(root)})
        for name in required:
            others = self.rows(names - {name}, package=package)
            success = self.rows({name}, package=package)
            for extra in ([], self.rows({name}), self.rows({name}, 'skip', package),
                          self.rows({name}, 'fail', package), success * 2, success[::-1], success[1:]):
                with self.subTest(name=name, extra=extra), self.assertRaises(AssertionError):
                    verify(others + extra, names, package)

    def test_real_ipv6_destinations_require_separate_delivery_and_denial_proofs(self):
        from check_native_diagnostic_evidence import TRANSPORT_REQUIRED as names
        package = 'io.syn443/bridge'
        ssh = 'TestRegisteredSSHIPv6Loopback'
        resolver = 'TestRegisteredProxyDNSAAAAIPv6'
        required = {ssh, resolver}
        required.update(f'{ssh}/{case}' for case in ('valid', 'wrong-host', 'denied-destination'))
        required.update(f'{resolver}/{path}/{case}' for path in ('https-connect', 'socks5-udp')
                        for case in ('valid', 'wrong-password'))
        self.assertEqual(required, {name for name in names if name.startswith((ssh, resolver))})
        for name in sorted(required):
            others = self.rows(names - {name}, package=package)
            success = self.rows({name}, package=package)
            for extra in ([], self.rows({name}), self.rows({name}, 'skip', package),
                          self.rows({name}, 'fail', package), success * 2, success[::-1], success[1:]):
                with self.subTest(name=name, extra=extra), self.assertRaises(AssertionError):
                    verify(others + extra, names, package)

    def test_dns_paths_require_each_network_and_each_entry_and_exit_outcome(self):
        from check_native_diagnostic_evidence import TRANSPORT_REQUIRED as names
        package = 'io.syn443/bridge'
        chain = 'TestRegisteredDNSAAAAIPv6ThroughSSHToXHTTP'
        local = 'TestLocalRoutesMixedDNSRouting'
        required = {chain, local, local + '/home/before_refresh', local + '/home/after_refresh'}
        required.update(f'{local}/{network}' for network in ('home', 'other', 'mobile'))
        required.update(f'{chain}/{transport}/{result}' for transport in ('udp', 'tcp')
                        for result in ('valid', 'wrong-host', 'wrong-uuid'))
        carrier = 'TestRegisteredDNSAAAAIPv6ThroughVLESSToH3XHTTP'
        required.add(carrier)
        required.update(carrier + '/' + case for case in ('valid', 'wrong-carrier-uuid', 'wrong-exit-uuid'))
        socks = 'TestRegisteredDNSAAAAIPv6ThroughSOCKS5ToH3XHTTP'
        required.add(socks)
        required.update(socks + '/' + case for case in ('valid', 'wrong-password', 'wrong-exit-uuid'))
        self.assertEqual(required, {name for name in names if name.startswith((chain, local, carrier, socks))})
        for name in sorted(required):
            others = self.rows(names - {name}, package=package)
            success = self.rows({name}, package=package)
            for extra in ([], self.rows({name}), self.rows({name}, 'skip', package),
                          self.rows({name}, 'fail', package), success * 2, success[::-1], success[1:]):
                with self.subTest(name=name, extra=extra), self.assertRaises(AssertionError):
                    verify(others + extra, names, package)

    def test_authenticated_hops_and_udp_require_distinct_bridge_outcomes(self):
        from check_native_diagnostic_evidence import TRANSPORT_REQUIRED as names
        package = 'io.syn443/bridge'
        chain = 'TestRegisteredHTTPSAndSOCKS5EntryToXHTTPAndSSH'
        udp = 'TestRegisteredSOCKS5AuthenticatedUDPAssociation'
        required = {chain, udp}
        required.update(f'{chain}/{case}' for case in (
            'valid', 'wrong-root', 'wrong-name', 'wrong-connect-password', 'wrong-socks-password'))
        required.update(f'{udp}/{case}' for case in ('valid', 'wrong-user', 'wrong-password'))
        self.assertEqual(required, {name for name in names if name.startswith((chain, udp))})
        for name in required:
            others = self.rows(names - {name}, package=package)
            success = self.rows({name}, package=package)
            for extra in ([], self.rows({name}), self.rows({name}, 'skip', package),
                          self.rows({name}, 'fail', package), success * 2, success[::-1], success[1:]):
                with self.subTest(name=name, extra=extra), self.assertRaises(AssertionError):
                    verify(others + extra, names, package)

    def test_compiled_ssh_xhttp_path_requires_both_denials_and_delivery(self):
        from check_native_diagnostic_evidence import TRANSPORT_REQUIRED as names
        package = 'io.syn443/bridge'
        root = 'TestPrivateCatalogueHTTPToSOCKSToSSHToXHTTP'
        required = {root} | {f'{root}/{case}' for case in ('valid', 'wrong-host', 'wrong-uuid')}
        self.assertEqual(required, {name for name in names if name.startswith(root)})
        for name in required:
            rest = self.rows(names - {name}, package=package)
            ok = self.rows({name}, package=package)
            for extra in ([], self.rows({name}), self.rows({name}, 'skip', package),
                          self.rows({name}, 'fail', package), ok * 2, ok[::-1], ok[1:]):
                with self.subTest(name=name, extra=extra), self.assertRaises(AssertionError):
                    verify(rest + extra, names, package)

    def test_ssh_requires_password_pin_udp_and_resolver_authority_outcomes(self):
        from check_native_diagnostic_evidence import TRANSPORT_REQUIRED as names
        package = 'io.syn443/bridge'
        password = 'TestRegisteredSSHPasswordHostKeyAndActualChannelPayload'
        dns = 'TestRegisteredDNSAAAAThroughSSH'
        udp = 'TestRegisteredSSHRejectsUDPWithoutDirectFallback'
        required = {password, dns, udp}
        required.update(f'{password}/{case}' for case in ('none', 'password', 'host-key', 'refused'))
        required.update(f'{dns}/{transport}/{case}' for transport in ('tcp', 'tls', 'https')
                        for case in ('valid', 'wrong-host'))
        required.update(f'{dns}/{transport}/wrong-trust-root' for transport in ('tls', 'https'))
        self.assertEqual(required, {name for name in names if name.startswith((password, dns, udp))})
        for name in required:
            others = self.rows(names - {name}, package=package)
            success = self.rows({name}, package=package)
            for extra in ([], self.rows({name}), self.rows({name}, 'skip', package),
                          self.rows({name}, 'fail', package), success * 2, success[::-1], success[1:]):
                with self.subTest(name=name, extra=extra), self.assertRaises(AssertionError):
                    verify(others + extra, names, package)

    def test_xhttp_aaaa_requires_every_protocol_and_applicable_auth_failures(self):
        from check_native_diagnostic_evidence import TRANSPORT_REQUIRED as names
        package = 'io.syn443/bridge'
        h2, h3 = 'TestRegisteredDNSAAAAThroughXHTTP', 'TestRegisteredDNSAAAAThroughH3XHTTP'
        transports = ('udp', 'tcp', 'tls', 'https', 'quic', 'h3')
        required = {h2, h3}
        required.update(f'{group}/{transport}/{case}' for group in (h2, h3)
                        for transport in transports for case in ('valid', 'wrong-uuid'))
        required.update(f'{h2}/{transport}/wrong-entry-auth' for transport in transports)
        required.update(f'{group}/{transport}/wrong-trust-root' for group in (h2, h3)
                        for transport in ('tls', 'https', 'quic', 'h3'))
        modes = 'TestRegisteredXHTTPModeDatagrams'
        required.add(modes)
        required.update(f'{modes}/{version}/{mode}/{kind}' for version in ('h2', 'h3')
                        for mode in ('auto', 'stream-up', 'packet-up') for kind in ('udp6', *transports))
        self.assertEqual(required, {name for name in names if name.startswith((h2, h3, modes))})
        for name in required:
            others = self.rows(names - {name}, package=package)
            success = self.rows({name}, package=package)
            for extra in ([], self.rows({name}), self.rows({name}, 'skip', package),
                          self.rows({name}, 'fail', package), success * 2, success[::-1], success[1:]):
                with self.subTest(name=name, extra=extra), self.assertRaises(AssertionError):
                    verify(others + extra, names, package)

    def test_requires_all_real_start_and_pass_records(self):
        self.assertEqual(30, verify(self.rows()))

    def test_underlay_exit_and_handover_are_required_in_both_streams(self):
        root = Path(__file__).resolve().parents[1]
        script = (root / 'native/build_engine.sh').read_text()
        source = (root / 'native/engine-netbird/underlay_test.go').read_text()
        for stream in ('native-tests', 'native-race-tests'):
            self.assertIn(f'python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/{stream}.jsonl"\n', script)
        for name in ('TestUnderlayCloseCancelsPendingDial', 'TestUnderlayNetworkChangeCancelsPendingDial',
                     'TestUnderlayResetClosesConnectionsAndAllowsReconnect'):
            self.assertIn('func ' + name + '(', source)
            self.assertIn(name, REQUIRED)
            success = self.rows({name})
            for extra in ([], success[1:], success * 2, self.rows({name}, 'skip'), self.rows({name}, 'fail'),
                          self.rows({name}, package='io.syn443/bridge')):
                with self.subTest(name=name, extra=extra), self.assertRaises(AssertionError):
                    verify(self.rows(REQUIRED - {name}) + extra)

    def test_every_vless_transport_branch_has_its_own_outcome(self):
        cases = {name for name in REQUIRED if name.startswith('TestVLESSDetour')}
        self.assertEqual(8, len(cases))
        for name in cases:
            for result in ([], self.rows({name}, terminal='skip'), self.rows({name}, terminal='fail')):
                with self.subTest(name=name), self.assertRaises(AssertionError):
                    verify(self.rows(REQUIRED - {name}) + result)

    def test_retired_peer_results_cannot_pass_with_another_package_or_missing_case(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / 'native/engine-netbird/diagnostic_deadline_test.go').read_text(encoding='utf-8')
        cases = (
            'TestDiagnosticPeerReplyCannotOutliveLease',
            'TestDiagnosticPeerFailureCannotOutliveOwner',
            'TestDiagnosticTerminalCallbacksCannotAdvanceRetiredCursor',
        )
        for name in cases:
            self.assertIn(name, REQUIRED)
            self.assertEqual(source.count('func ' + name + '(t *testing.T)'), 1)
            others = self.rows(REQUIRED - {name})
            for extra in ([], self.rows({name}, terminal='skip'), self.rows({name}, terminal='fail'),
                          self.rows({name}, package='io.syn443/bridge'), self.rows({name}) * 2):
                with self.subTest(case=name, records=extra), self.assertRaises(AssertionError):
                    verify(others + extra)

    def test_epoch_evidence_requires_every_handover_case(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / 'native/engine-netbird/report_epoch_test.go').read_text(encoding='utf-8')
        names = re.findall(r'^func (TestDiagnosticEpoch\w+)\(', source, re.MULTILINE)
        self.assertEqual(4, len(names))
        self.assertEqual(set(names), {name for name in REQUIRED if name.startswith('TestDiagnosticEpoch')})
        for name in names:
            for extra in ([], self.rows({name}, package='io.syn443/bridge'), self.rows({name}, terminal='skip'),
                          self.rows({name}, terminal='fail')):
                with self.subTest(name=name, record=extra):
                    with self.assertRaises(AssertionError):
                        verify(self.rows(REQUIRED - {name}) + extra)

    def test_queued_diagnostics_require_exact_outcomes_in_both_native_streams(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / 'native/engine-netbird/diagnostics_test.go').read_text(encoding='utf-8')
        names = re.findall(r'^func (TestQueuedDiagnostic\w+)\(', source, re.MULTILINE)
        self.assertEqual(5, len(names))
        self.assertEqual(set(names), {name for name in REQUIRED if name.startswith('TestQueuedDiagnostic')})
        for name in names:
            for extra in ([], self.rows({name}, package='io.syn443/bridge'), self.rows({name}, terminal='skip'),
                          self.rows({name}, terminal='fail')):
                with self.assertRaises(AssertionError):
                    verify(self.rows(REQUIRED - {name}) + extra)
        build = (root / 'native/build_engine.sh').read_text(encoding='utf-8')
        for stream in ('native-tests.jsonl', 'native-race-tests.jsonl'):
            gate = 'python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/' + stream + '"'
            self.assertEqual(1, sum(line.strip() == gate for line in build.splitlines()))

    def test_private_candidates_require_their_own_package_and_every_real_outcome(self):
        self.assertIn('TestPrivateAdmittedDNSFailureKeepsFiniteCauseWithoutRootRefusalOrProof', PATH_REQUIRED)
        self.assertIn('TestPrivateLazyTLSHandshakeDNSFailureKeepsFiniteCauseWithoutProof', PATH_REQUIRED)
        self.assertIn('TestPrivateDNSWitnessFollowsOnlyDecisiveFailures', PATH_REQUIRED)
        self.assertIn('TestPrivateDNSRcodeRequiresTypedFailure', PATH_REQUIRED)
        package = 'io.syn443/bridge'
        self.assertEqual(66, verify(self.rows(PATH_REQUIRED, package=package), PATH_REQUIRED, package))
        for name in ('TestPrivateTCPReplyRequiresWinningRoutedStream', 'TestPrivateTCPReplyRejectsUnboundAndRetiredChoices'):
            self.assertIn(name, PATH_REQUIRED)
            others = self.rows(PATH_REQUIRED - {name}, package=package)
            passed = self.rows({name}, package=package)
            for extra in ([], self.rows({name}), self.rows({name}, 'skip', package),
                          self.rows({name}, 'fail', package), passed * 2, passed[::-1], passed[1:]):
                with self.subTest(name=name, extra=extra), self.assertRaises(AssertionError):
                    verify(others + extra, PATH_REQUIRED, package)
        for rows in [self.rows(PATH_REQUIRED), self.rows(sorted(PATH_REQUIRED)[:-1], package='io.syn443/bridge'),
                     self.rows(PATH_REQUIRED, terminal='skip', package='io.syn443/bridge'),
                     self.rows(PATH_REQUIRED, terminal='fail', package='io.syn443/bridge')]:
            with self.assertRaises(AssertionError):
                verify(rows, PATH_REQUIRED, 'io.syn443/bridge')

    def test_missing_skipped_failed_or_foreign_package_is_not_acceptance(self):
        for rows in [self.rows(sorted(REQUIRED)[:-1]), self.rows(terminal='skip'), self.rows(terminal='fail'), self.rows(package='other')]:
            with self.assertRaises(AssertionError):
                verify(rows)

    def test_duplicate_or_pass_without_start_cannot_forge_a_gate(self):
        rows = self.rows()
        for altered in [rows + rows[:2], rows[1:]]:
            with self.assertRaises(AssertionError):
                verify(altered)

    def test_malformed_metadata_is_rejected_instead_of_counted(self):
        for malformed in ['[]', '{}', json.dumps({'Action': 'pass', 'Package': 'io.syn443/engine-netbird', 'Test': []})]:
            with self.assertRaises(AssertionError):
                verify([malformed])

    def test_public_candidate_requires_actual_native_graph_package_outcome(self):
        required={'TestPublicCandidateSeparatesDeclaredExitFromGroupIntent'}
        self.assertEqual(1,verify(self.rows(required,package='io.syn443/routegraph'),required,'io.syn443/routegraph'))
        for rows in ([],self.rows(required,terminal='skip',package='io.syn443/routegraph'),self.rows(required,package='io.syn443/bridge')):
            with self.assertRaises(AssertionError):verify(rows,required,'io.syn443/routegraph')

    def test_slow_close_requires_actual_stack_cases_in_both_streams(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / 'native/bridge/retirement_stack_test.go').read_text(encoding='utf-8')
        self.assertEqual(STOP_REQUIRED, set(re.findall(r'^func (TestRetirementStack\w+)\(', source, re.MULTILINE)))
        bridge = 'io.syn443/bridge'
        self.assertEqual(2, verify(self.rows(STOP_REQUIRED, package=bridge), STOP_REQUIRED, bridge))
        for wrong in ('skip', 'fail'):
            with self.assertRaises(AssertionError):
                verify(self.rows(STOP_REQUIRED, terminal=wrong, package=bridge), STOP_REQUIRED, bridge)
        for omitted in STOP_REQUIRED:
            with self.assertRaises(AssertionError):
                verify(self.rows(STOP_REQUIRED - {omitted}, package=bridge) + self.rows({omitted}), STOP_REQUIRED, bridge)
        build = (root / 'native/build_engine.sh').read_text(encoding='utf-8')
        for stream in ('native-tests.jsonl', 'native-race-tests.jsonl'):
            gate = 'python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/' + stream + '" --retirement-stack'
            self.assertEqual(1, build.count(gate))

    def test_assigned_routes_require_each_exact_real_bridge_result(self):
        source = Path(__file__).resolve().parents[1] / 'native/bridge/assigned_route_check_test.go'
        names = re.findall(r'^func (TestAssignedRoute\w+)\(', source.read_text(encoding='utf-8'), re.MULTILINE)
        self.assertEqual(8, len(names))
        self.assertEqual(ASSIGNED_REQUIRED, set(names))
        bridge = 'io.syn443/bridge'
        rows = self.rows(ASSIGNED_REQUIRED, package=bridge)
        self.assertEqual(8, verify(rows, ASSIGNED_REQUIRED, bridge))
        for missing in ASSIGNED_REQUIRED:
            remaining = ASSIGNED_REQUIRED - {missing}
            with self.assertRaises(AssertionError):
                verify(self.rows(remaining, package=bridge) + self.rows({missing}), ASSIGNED_REQUIRED, bridge)
        with self.assertRaises(AssertionError):
            verify(self.rows(ASSIGNED_REQUIRED, terminal='skip', package=bridge), ASSIGNED_REQUIRED, bridge)
