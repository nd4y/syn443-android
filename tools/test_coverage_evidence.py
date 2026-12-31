from pathlib import Path
import ast
import re
import tempfile
import unittest
from coverage_evidence import ADAPTIVE_BUDGET_CLASSES, IDENTITY_CLASSES, OWNER_HEALTH_CLASSES, POLICY_CHECK_PLAN_CLASSES, verify_classes


class CoverageEvidenceTest(unittest.TestCase):
    def test_remote_projection_and_explicit_path_gates_require_the_correct_modules(self):
        self.assert_named_outcome_gate('ARCHIVE_AND_EXIT_REQUIRED', [
            ('identity', 8, 'core/identity/src/test/kotlin/io/syn443/identity'),
            ('policy', 5, 'core/policy/src/test/kotlin/io/syn443/policy'),
            ('jvm', 2, 'core/decision/src/test/kotlin/io/syn443/decision'),
            ('emulator', 2, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing approved archive or explicit path cases')

    def test_confirmed_route_requires_selector_and_native_acknowledgement(self):
        self.assert_named_outcome_gate('MEASURED_CHAIN_REQUIRED', [
            ('emulator', 9, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing selected route and actual exit cases')

    def test_archive_delivery_requires_transport_http_and_foreground_outcomes(self):
        self.assert_named_outcome_gate('ARCHIVE_DELIVERY_REQUIRED', [
            ('identity', 12, 'core/identity/src/test/kotlin/io/syn443/identity'),
            ('emulator', 9, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing foreground archive delivery outcomes')

    def test_archive_delivery_requires_each_identity_class_at_ninety_percent(self):
        root = Path(__file__).resolve().parent.parent
        gradle = (root / 'core/identity/build.gradle.kts').read_text(encoding='utf-8')
        required = {'io.syn443.identity.' + name for name in (
            'SupportArchiveDelivery', 'SupportArchiveSession', 'SupportArchiveOffer', 'SupportArchivePreview',
            'SupportArchiveSubmission', 'SupportArchiveReceipt', 'PendingArchiveBody',
        )}
        self.assertTrue(required <= IDENTITY_CLASSES)
        for name in required:
            self.assertIn(f'"{name}"', gradle)

        def row(name, covered=90):
            return (f'<class name="{name.replace(".", "/")}">'
                    f'<counter type="LINE" covered="{covered}" missed="{100 - covered}"/></class>')

        verify_classes(self.report('<report>' + ''.join(map(row, sorted(required))) + '</report>'), required)
        for name in sorted(required):
            others = ''.join(row(other, 100) for other in sorted(required - {name}))
            for changed in ('', row(name, 89)):
                with self.subTest(name=name, changed=changed), self.assertRaises(AssertionError):
                    verify_classes(self.report('<report>' + others + changed + '</report>'), required)

    def test_device_unlink_must_not_claim_external_revocation(self):
        self.assert_named_outcome_gate('DEVICE_UNLINK_REQUIRED', [
            ('emulator', 6, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing device unlink evidence')

    def test_restricted_owner_requires_native_confirmation_and_bounded_work(self):
        self.assert_named_outcome_gate('RESTRICTED_OWNER_REQUIRED', [
            ('emulator', 16, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing confirmed owner and probe scheduling outcomes')

    def test_restricted_receipts_require_the_current_peer(self):
        self.assert_named_outcome_gate('RESTRICTED_RECEIPTS_REQUIRED', [
            ('emulator', 3, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing restricted peer receipt outcomes')

    def test_restricted_read_requires_every_authorization_check(self):
        self.assert_named_outcome_gate('RESTRICTED_AUTH_REQUIRED', [
            ('identity', 10, 'core/identity/src/test/kotlin/io/syn443/identity'),
        ], 'Missing bound restricted assignment outcomes')

    def test_restricted_signature_requires_independent_opt_in(self):
        self.assert_named_outcome_gate('RESTRICTED_POLICY_REQUIRED', [
            ('policy', 4, 'core/policy/src/test/kotlin/io/syn443/policy'),
        ], 'Missing restricted signed plan outcomes')

    def test_restricted_inventory_requires_complete_verified_head(self):
        self.assert_named_outcome_gate('RESTRICTED_INVENTORY_REQUIRED', [
            ('identity', 7, 'core/identity/src/test/kotlin/io/syn443/identity'),
        ], 'Missing approved extended inventory outcomes')

    def test_latency_needs_both_filters_and_band(self):
        self.assert_named_outcome_gate('LIVE_LATENCY_REQUIRED', [
            ('jvm', 1, 'core/decision/src/test/kotlin/io/syn443/decision'),
            ('emulator', 3, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing adaptive latency and hard filter outcomes')

    def test_resume_rejects_digest_mismatch(self):
        self.assert_named_outcome_gate('CHAT_RESUME_DIGEST_REQUIRED', [
            ('emulator', 1, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing resumed attachment digest outcomes')

    def test_owner_review_guards_request_and_delivery(self):
        self.assert_named_outcome_gate('OWNER_REVIEW_REQUIRED', [
            ('identity', 1, 'core/identity/src/test/kotlin/io/syn443/identity'),
            ('emulator', 11, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing restricted device review outcomes')

    def test_chat_lifecycle_requires_current_generation_and_background_recovery(self):
        self.assert_named_outcome_gate('CHAT_LIFECYCLE_REQUIRED', [
            ('emulator', 5, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing chat lifecycle outcomes')

    def test_chat_history_matches_only_its_own_pending_row(self):
        self.assert_named_outcome_gate('CHAT_HISTORY_MATCH_REQUIRED', [
            ('emulator', 2, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing chat history and retry outcomes')

    def test_late_inventory_replies_cannot_consume_new_consent(self):
        self.assert_named_outcome_gate('INVENTORY_REPLY_REQUIRED', [
            ('emulator', 3, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing time-bound inventory replies outcomes')

    def test_wifi_reserve_ack_needs_one_owned_confirmation(self):
        self.assert_named_outcome_gate('WIFI_RESERVE_ACK_REQUIRED', [
            ('recovery', 8, 'core/recovery/src/test/kotlin/io/syn443/recovery'),
            ('emulator', 6, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing Wi-Fi reserve receipt outcomes')

    def test_late_interface_keeps_the_selected_path(self):
        self.assert_named_outcome_gate('UNDERLAY_RETRY_REQUIRED', [
            ('recovery', 2, 'core/recovery/src/test/kotlin/io/syn443/recovery'),
            ('emulator', 2, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing delayed interface recovery outcomes')

    def test_invitation_preserves_the_active_account(self):
        self.assert_named_outcome_gate('INVITATION_ACCOUNT_REQUIRED', [
            ('identity', 3, 'core/identity/src/test/kotlin/io/syn443/identity'),
            ('emulator', 1, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing active invitation boundary outcomes')

    def test_packaged_entry_refusal_needs_the_installed_engine(self):
        self.assert_named_outcome_gate('PACKAGED_SHARED_ENTRY_REQUIRED', [
            ('emulator', 6, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing packaged ingress recovery')

    def test_mesh_resolvers_wifi_and_manual_enrollment(self):
        self.assert_named_outcome_gate('MESH_AND_ENROLLMENT_REQUIRED', [
            ('emulator', 11, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing mesh and manual enrollment outcomes')

    def test_resolver_paths_reject_cyclic_dependencies(self):
        self.assert_named_outcome_gate('RESOLVER_DEPENDENCY_REQUIRED', [
            ('emulator', 5, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing explicit DNS dependency outcomes')

    def test_resource_prefix_needs_the_same_observation(self):
        self.assert_named_outcome_gate('NETBIRD_RESOURCE_PREFIX_REQUIRED', [
            ('emulator', 2, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing NetBird assigned resource prefix outcomes')

    def test_held_peer_needs_an_authorized_first_path(self):
        self.assert_named_outcome_gate('HELD_PEER_REQUIRED', [
            ('emulator', 25, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing held peer launch outcomes')

    def test_wifi_return_requires_fresh_physical_and_management_evidence(self):
        self.assert_named_outcome_gate('WIFI_RETURN_REQUIRED', [
            ('emulator', 19, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing verified Wi-Fi management return outcomes')

    def test_direct_return_controller_and_retirement(self):
        self.assert_named_outcome_gate('CELLULAR_RETURN_REQUIRED', [
            ('emulator', 14, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing direct return controller and retirement outcomes')

    def test_direct_socket_and_host_validation(self):
        self.assert_named_outcome_gate('DIRECT_PROBE_REQUIRED', [
            ('emulator', 9, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing direct socket and host outcomes')

    def test_overlay_exit_requires_all_owner_and_detector_boundaries(self):
        self.assert_named_outcome_gate('OVERLAY_EXIT_REQUIRED', [
            ('host', 4, 'core/host-lifecycle/src/test/kotlin/io/syn443/host'),
            ('emulator', 12, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing overlay exit outcomes')

    def test_markup_download_needs_storage_and_partial_cleanup(self):
        self.assert_named_outcome_gate('MARKUP_FILE_REQUIRED', [
            ('emulator', 4, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing chat attachment safety outcomes')

    def test_degraded_rollback_requires_signed_assignment_case(self):
        self.assert_named_outcome_gate('ASSIGNED_DEGRADED_REQUIRED', [
            ('emulator', 1, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing signed degraded assignment outcomes')

    def test_restricted_management_requires_each_host_and_controller_result(self):
        self.assert_named_outcome_gate('RESTRICTED_MANAGEMENT_REQUIRED', [
            ('emulator', 13, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing restricted management admission outcomes')

    def test_engine_compatibility_requires_both_real_and_unsupported_results(self):
        self.assert_named_outcome_gate('ENGINE_MATRIX_REQUIRED', [
            ('emulator', 2, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing packaged engine compatibility outcomes')

    def test_mixed_probes_share_priority_before_a_reservation_is_spent(self):
        self.assert_named_outcome_gate('MIXED_PRIORITY_REQUIRED', [
            ('emulator', 3, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing mixed route priority outcomes')

    def test_status_alone_cannot_prove_automatic_route_selection(self):
        self.assert_named_outcome_gate('STATUS_SELECTION_PROOF_REQUIRED', [
            ('policy', 6, 'core/policy/src/test/kotlin/io/syn443/policy'),
            ('emulator', 5, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing independent status selection outcomes')

    def test_route_stability_window_requires_history_selection_and_projection_outcomes(self):
        self.assert_named_outcome_gate('STABILITY_WINDOW_REQUIRED', [
            ('jvm', 2, 'core/decision/src/test/kotlin/io/syn443/decision'),
            ('emulator', 6, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing full stability window outcomes')

    def test_inventory_discovery_requires_explicit_bound_reads(self):
        self.assert_named_outcome_gate('INVENTORY_READ_REQUIRED', [
            ('identity', 2, 'core/identity/src/test/kotlin/io/syn443/identity'),
        ], 'Missing inventory read outcomes')

    def test_mobile_oidc_requires_exact_callback_and_token_outcomes(self):
        self.assert_named_outcome_gate('MOBILE_OIDC_REQUIRED', [
            ('identity', 8, 'core/identity/src/test/kotlin/io/syn443/identity'),
            ('emulator', 2, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing mobile OIDC outcomes')

    def test_netbird_peer_path_requires_consistent_summary_and_screen_outcomes(self):
        self.assert_named_outcome_gate('NETBIRD_PATH_REQUIRED', [
            ('identity', 2, 'core/identity/src/test/kotlin/io/syn443/identity'),
            ('emulator', 5, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing NetBird peer path outcomes')

    def test_chat_read_requires_exact_visible_history_outcomes(self):
        self.assert_named_outcome_gate('CHAT_READ_REQUIRED', [
            ('emulator', 5, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing visible chat receipt outcomes')

    def test_chat_selection_and_media_failures_require_exact_device_outcomes(self):
        self.assert_named_outcome_gate('CHAT_PICKER_REQUIRED', [
            ('emulator', 22, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing chat selection and export outcomes')

    def test_native_owner_requires_frozen_prelock_and_receipt_outcomes(self):
        self.assert_named_outcome_gate('NATIVE_OWNER_REQUIRED', [
            ('host', 18, 'core/host-lifecycle/src/test/kotlin/io/syn443/host'),
            ('emulator', 3, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing native ownership recovery outcomes')

    def test_measured_baseline_requires_all_policy_and_assignment_outcomes(self):
        self.assert_named_outcome_gate('MEASURED_BASELINE_REQUIRED', [
            ('policy', 4, 'core/policy/src/test/kotlin/io/syn443/policy'),
            ('identity', 1, 'core/identity/src/test/kotlin/io/syn443/identity'),
        ], 'Missing measured activation baseline outcomes')

    def test_handoff_requires_every_policy_identity_and_emulator_outcome(self):
        self.assert_named_outcome_gate('HANDOFF_REQUIRED', [
            ('policy', 2, 'core/policy/src/test/kotlin/io/syn443/policy'),
            ('identity', 1, 'core/identity/src/test/kotlin/io/syn443/identity'),
            ('emulator', 8, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing managed NetBird handoff outcomes')

    def test_direct_return_requires_explicit_authority_and_projection_boundaries(self):
        self.assert_named_outcome_gate('DIRECT_RETURN_REQUIRED', [
            ('policy', 6, 'core/policy/src/test/kotlin/io/syn443/policy'),
            ('emulator', 3, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing explicit direct management target outcomes')

    def test_restricted_netbird_requires_signed_plan_and_graph_tests(self):
        self.assert_named_outcome_gate('RESTRICTED_NETBIRD_REQUIRED', [
            ('policy', 5, 'core/policy/src/test/kotlin/io/syn443/policy'),
            ('emulator', 5, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing negotiated NetBird detour outcomes')

    def test_overlay_binding_types_and_each_identity_outcome_are_required(self):
        root = Path(__file__).resolve().parent.parent
        gradle = (root / "core/identity/build.gradle.kts").read_text(encoding="utf-8")
        for name in ("OverlayProviderType", "OverlayProviderType.Companion", "OverlayIdentityRef",
                     "OverlayProviderConfig.NetBird", "OverlayConnection"):
            qualified = "io.syn443.identity." + name
            self.assertIn(qualified, IDENTITY_CLASSES)
            self.assertIn('"' + qualified + '"', gradle)
        tree = ast.parse((root / "tools/check_test_evidence.py").read_text(encoding="utf-8"))
        definition, = [node for node in ast.walk(tree) if isinstance(node, ast.Assign) and
            any(isinstance(t, ast.Name) and t.id == "overlay_binding_cases" for t in node.targets)]
        guard, = [node for node in ast.walk(tree) if isinstance(node, ast.Assert) and
            any(isinstance(t, ast.Name) and t.id == "overlay_binding_cases" for t in ast.walk(node))]
        required = ast.literal_eval(definition.value)
        self.assertEqual(6, len(required))
        gate = compile(ast.Module(body=[definition, guard], type_ignores=[]), "<typed-overlay-checks>", "exec")
        exec(gate, {"identities": required})
        for case in required:
            path = root / "core/identity/src/test/kotlin" / (case[0].replace(".", "/") + ".kt")
            self.assertRegex(path.read_text(encoding="utf-8"), r"@Test\s+fun\s+" + re.escape(case[1]) + r"\b")
            with self.assertRaises(AssertionError):
                exec(gate, {"identities": required - {case} | {("foreign.Test", case[1])}})

    def assert_named_outcome_gate(self, name, groups, message):
        root = Path(__file__).resolve().parent.parent
        source = root / 'tools/check_test_evidence.py'
        tree = ast.parse(source.read_text(encoding='utf-8'))
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
        guard, = [node for node in tree.body if isinstance(node, ast.If) and
                  any(isinstance(child, ast.Name) and child.id == name for child in ast.walk(node))]
        required = ast.literal_eval(declaration.value)
        self.assertEqual({mode for mode, _, _ in groups}, set(required))
        gate = compile(ast.Module(body=[declaration, guard], type_ignores=[]), str(source), 'exec')
        for mode, count, folder in groups:
            # The mode selects one module, even when all tasks ran on the JVM.
            # Check its actual XML input against the required source directory.
            if folder.startswith('core/'):
                module = folder.split('/src/', 1)[0]
                branch, = [n for n in ast.walk(tree) if isinstance(n, ast.If)
                           and isinstance(n.test, ast.Compare) and len(n.test.ops) == 1
                           and isinstance(n.test.ops[0], ast.Eq)
                           and isinstance(n.test.left, ast.Name) and n.test.left.id == 'mode'
                           and isinstance(n.test.comparators[0], ast.Constant)
                           and n.test.comparators[0].value == mode
                           and any(isinstance(a, ast.Assign) and any(isinstance(t, ast.Name)
                                   and t.id == 'paths' for t in a.targets) for a in n.body)]
                self.assertIn(module + '/build/test-results/test',
                              [node.value for stmt in branch.body for node in ast.walk(stmt)
                               if isinstance(node, ast.Constant) and isinstance(node.value, str)])
            cases = set(required[mode]); self.assertEqual(count, len(cases)); self.assertEqual(count, len(required[mode]))
            for owner, method in cases:
                path = root / folder / (owner.rsplit('.', 1)[1] + '.kt')
                self.assertEqual(1, re.findall(r'@Test\s+fun\s+(\w+)', path.read_text(encoding='utf-8')).count(method))
            context = {'mode': mode, 'minimum': 0, 'root': root, 're': re}
            exec(gate, {**context, 'identities': cases})
            for case in cases:
                for observed in (cases - {case}, cases - {case} | {('foreign.' + case[0], case[1])}):
                    with self.assertRaisesRegex(AssertionError, message):
                        exec(gate, {**context, 'identities': observed})

    def test_route_resume_requires_exact_browser_inventory_and_home_lease_outcomes(self):
        self.assert_named_outcome_gate('ROUTE_RESUME_REQUIRED', [
            ('emulator', 6, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing exact route resume and scope withdrawal outcomes')

    def test_admin_transfer_requires_profile_expiry_browser_and_layer_numbers(self):
        self.assert_named_outcome_gate('ADMIN_TRANSFER_REQUIRED', [
            ('identity', 3, 'core/identity/src/test/kotlin/io/syn443/identity'),
            ('emulator', 2, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing exact administrator delivery or inventory cases')

    def test_split_dns_requires_the_distinct_device_uid_case(self):
        self.assert_named_outcome_gate('SPLIT_DNS_TUN_REQUIRED', [
            ('emulator', 3, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing split DNS and assigned HTTP device evidence')

    def test_adaptive_ipv6_requires_exact_runtime_and_device_cases(self):
        self.assert_named_outcome_gate('ADAPTIVE_ADDRESS_FAMILY_REQUIRED', [
            ('jvm', 1, 'core/decision/src/test/kotlin/io/syn443/decision'),
            ('emulator', 9, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing adaptive address family outcomes')

    def test_https_proofs_require_every_named_health_policy_identity_and_device_case(self):
        self.assert_named_outcome_gate('HTTPS_BODY_REQUIRED', [
            ('health', 3, 'core/health/src/test/kotlin/io/syn443/health'),
            ('policy', 2, 'core/policy/src/test/kotlin/io/syn443/policy'),
            ('identity', 3, 'core/identity/src/test/kotlin/io/syn443/identity'),
            ('emulator', 3, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing HTTPS body verification outcomes')

    def test_local_trial_requires_real_verifier_recovery_and_journal_evidence(self):
        self.assert_named_outcome_gate('LOCAL_TRIAL_REQUIRED', [
            ('policy', 7, 'core/policy/src/test/kotlin/io/syn443/policy'),
            ('recovery', 13, 'core/recovery/src/test/kotlin/io/syn443/recovery'),
            ('emulator', 23, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing verified trial lifecycle outcomes')

    def test_slow_engine_stop_uses_only_real_named_android_outcomes(self):
        self.assert_named_outcome_gate('SLOW_ENGINE_STOP_REQUIRED', [
            ('emulator', 4, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing slow engine stop outcomes')

    def test_retained_tun_gate_rejects_missing_or_foreign_traffic_outcome(self):
        self.assert_named_outcome_gate('RETAINED_TUN_REQUIRED', [
            ('emulator', 1, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing retained TUN DNS and IPv6 outcome')

    def test_mode_gate_requires_every_exact_controller_and_dialog_outcome(self):
        folder = 'app/src/androidTest/kotlin/io/syn443/android'
        name = 'MANAGED_NETWORK_MODE_REQUIRED'
        self.assert_named_outcome_gate(name, [('emulator', 8, folder)], 'Missing managed network mode outcomes')
        root = Path(__file__).resolve().parent.parent
        source = (root / folder / 'ManagedNetworkModeTest.kt').read_text(encoding='utf-8')
        methods = re.findall(r'@Test\s+fun\s+(\w+)', source)
        tree = ast.parse((root / 'tools/check_test_evidence.py').read_text(encoding='utf-8'))
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
        required = ast.literal_eval(declaration.value)['emulator']
        self.assertCountEqual([('io.syn443.android.ManagedNetworkModeTest', method) for method in methods], required)

    def test_cellular_detector_gate_rejects_every_missing_or_foreign_outcome(self):
        self.assert_named_outcome_gate('CELLULAR_DETECTION_REQUIRED', [
            ('policy', 7, 'core/policy/src/test/kotlin/io/syn443/policy'),
            ('identity', 2, 'core/identity/src/test/kotlin/io/syn443/identity'),
            ('health', 1, 'core/health/src/test/kotlin/io/syn443/health'),
            ('emulator', 15, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing exact cellular detector')

    def test_recovery_report_required_rejects_substitution(self):
        self.assert_named_outcome_gate('RECOVERY_REPORT_REQUIRED', [
            ('emulator', 10, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing recovery priority report outcomes')

    def test_trial_preflight_required_rejects_substitution(self):
        self.assert_named_outcome_gate('TRIAL_PREFLIGHT_REQUIRED', [
            ('emulator', 53, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing trial preflight outcomes')

    def test_trial_review_requires_coverage_for_the_admission_and_both_verifiers(self):
        gradle = (Path(__file__).resolve().parent.parent / 'core/identity/build.gradle.kts').read_text(encoding='utf-8')
        for name in ('LocalTrialIntent', 'LocalTrialIntent.Companion', 'LocalTrialAdmission',
                     'LocalTrialAdmission.Companion', 'LocalTrialReview', 'LocalTrialReview.Companion',
                     'LocalTrialInspection', 'LocalTrialInspection.Delivery', 'LocalTrialConfirmation'):
            qualified = 'io.syn443.identity.' + name
            self.assertIn(qualified, IDENTITY_CLASSES)
            self.assertIn(f'"{qualified}"', gradle)

    def test_trial_transport_requires_every_unique_witness_delivery_and_bootstrap_outcome(self):
        name = 'TRIAL_TRANSPORT_REQUIRED'
        groups = [
            ('identity', 56, 'core/identity/src/test/kotlin/io/syn443/identity'),
            ('emulator', 198, 'app/src/androidTest/kotlin/io/syn443/android'),
        ]
        self.assert_named_outcome_gate(name, groups, 'Missing trial transport outcomes')
        root = Path(__file__).resolve().parent.parent
        source = root / 'tools/check_test_evidence.py'
        tree = ast.parse(source.read_text(encoding='utf-8'))
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
        required = ast.literal_eval(declaration.value)
        guard, = [node for node in tree.body if isinstance(node, ast.If) and
                  any(isinstance(child, ast.Name) and child.id == name for child in ast.walk(node))]
        unique, = [node for node in tree.body if isinstance(node, ast.Assert) and
                   isinstance(node.msg, ast.Constant) and node.msg.value == 'Duplicate actual test outcomes']
        gate = compile(ast.Module(body=[unique, guard], type_ignores=[]), str(source), 'exec')
        owners = {
            'identity': {'LocalTrialTransportTest': 11, 'LocalTrialWitnessTest': 4, 'LocalTrialDeliveryTest': 5,
                         'LocalTrialIntentTest': 7, 'LocalTrialAdmissionTest': 6, 'LocalTrialReviewTest': 14,
                         'LocalTrialScopeTest': 3, 'LocalTrialConfirmationTest': 6},
            'emulator': {'BootstrapTrustStoreTest': 4, 'AdminEditorCoordinatorTest': 6,
                         'AdminTrialAccessTest': 3, 'LocalTrialLoginTest': 3, 'LocalTrialRuntimeTest': 6,
                         'LocalTrialLaunchSignalTest': 5, 'LocalTrialServiceViewTest': 13, 'LocalTrialDeviceStampTest': 4,
                         'LocalTrialBaselineReaderTest': 7, 'LocalTrialBaselineTimeTest': 6,
                         'LocalTrialClockTest': 5, 'LocalTrialDeviceIntentTest': 4, 'LocalTrialHandoffTest': 5,
                         'AdminTrialRouteTest': 16, 'AdminTrialUiTest': 3, 'AdminTrialIpcTest': 4,
                         'LocalTrialProgressTest': 8, 'LocalTrialProbeAdmissionTest': 6,
                         'AdminTrialPendingTest': 7, 'AdminTrialReplyTest': 4, 'AdminTrialScreenPipeTest': 5,
                         'AdminTrialConsentTest': 4, 'AdminTrialReviewSealTest': 4,
                         'LocalTrialRuntimePinTest': 4, 'LocalTrialHandoffSlotTest': 5,
                         'LocalTrialBytesTest': 5, 'LocalTrialHandoffWindowTest': 4,
                         'LocalTrialControllerCallTest': 5, 'LocalTrialJournalOwnerTest': 4,
                         'LocalTrialRestartTest': 12, 'LocalTrialCandidateTest': 5,
                         'LocalTrialExitTest': 6, 'LocalTrialWorkerTest': 6,
                         'LocalTrialRestoreEvidenceTest': 5, 'LocalTrialResumeTest': 5},
        }
        for mode, _, folder in groups:
            expected = []
            for owner, count in owners[mode].items():
                text = (root / folder / (owner + '.kt')).read_text(encoding='utf-8')
                methods = re.findall(r'@Test\s+fun\s+(\w+)', text)
                if owner == 'BootstrapTrustStoreTest':
                    methods = [method for method in methods if method.startswith('localTrialBootstrap')]
                elif owner == 'AdminEditorCoordinatorTest':
                    methods = [method for method in methods if method.startswith('trialPreview')]
                self.assertEqual(count, len(methods))
                package, = re.findall(r'^package ([\w.]+)$', text, re.MULTILINE)
                expected.extend((package + '.' + owner, method) for method in methods)
            self.assertCountEqual(expected, required[mode])
            context = {'mode': mode, name: required}
            exec(gate, {**context, 'identities': expected})
            for owner, method in expected:
                with self.assertRaisesRegex(AssertionError, 'Duplicate actual test outcomes'):
                    exec(gate, {**context, 'identities': expected + [(owner, method)]})
                foreign = (set(expected) - {(owner, method)}) | {(owner, method + 'Foreign')}
                with self.assertRaisesRegex(AssertionError, 'Missing trial transport outcomes'):
                    exec(gate, {**context, 'identities': foreign})
            bad = {**required, mode: expected[:-1] + [expected[0]]}
            with self.assertRaisesRegex(AssertionError, 'Invalid trial transport inventory'):
                exec(gate, {**context, name: bad, 'identities': expected})

    def test_native_handover_and_managed_client_require_exact_evidence(self):
        self.assert_named_outcome_gate('NATIVE_HANDOVER_REQUIRED', [
            ('emulator', 20, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing handover or managed client evidence')

    def test_wifi_winner_outcomes_reject_substitution(self):
        self.assert_named_outcome_gate('WIFI_WINNER_REQUIRED', [
            ('recovery', 5, 'core/recovery/src/test/kotlin/io/syn443/recovery'),
        ], 'Missing concurrent Wi-Fi selection outcomes')

    def test_handover_confirmation_required_rejects_substitution(self):
        self.assert_named_outcome_gate('HANDOVER_CONFIRMATION_REQUIRED', [
            ('emulator', 13, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing handover confirmation outcomes')

    def test_shared_refresh_required_rejects_substitution(self):
        self.assert_named_outcome_gate('SHARED_REFRESH_REQUIRED', [
            ('emulator', 8, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing interrupted shared refresh outcomes')

    def test_report_prequeue_cancellation_requires_both_channel_outcomes(self):
        self.assert_named_outcome_gate('REPORT_PREQUEUE_REQUIRED', [
            ('emulator', 2, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing report queue cancellation outcomes')

    def test_offline_reauthentication_gate_rejects_every_missing_or_foreign_outcome(self):
        self.assert_named_outcome_gate('OFFLINE_REAUTH_REQUIRED', [
            ('identity', 3, 'core/identity/src/test/kotlin/io/syn443/identity'),
            ('emulator', 7, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing exact offline reauthentication')

    def test_publication_provenance_gate_requires_exact_source_outcomes_and_rejects_missing_or_foreign_roots(self):
        root = Path(__file__).resolve().parent.parent
        source = root / 'tools/check_test_evidence.py'
        tree = ast.parse(source.read_text(encoding='utf-8'))
        name = 'ADMIN_PUBLICATION_REQUIRED'
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
        guard, = [node for node in tree.body if isinstance(node, ast.If) and
                  any(isinstance(child, ast.Name) and child.id == name for child in ast.walk(node))]
        required = ast.literal_eval(declaration.value)
        self.assertEqual({'identity', 'emulator'}, set(required))
        gate = compile(ast.Module(body=[declaration, guard], type_ignores=[]), str(source), 'exec')
        for mode, count, folder in [('identity', 11, 'core/identity/src/test/kotlin/io/syn443/identity'),
                                    ('emulator', 14, 'app/src/androidTest/kotlin/io/syn443/android')]:
            cases = set(required[mode]); self.assertEqual(count, len(cases)); self.assertEqual(count, len(required[mode]))
            for owner, method in cases:
                path = root / folder / (owner.rsplit('.', 1)[1] + '.kt')
                self.assertEqual(1, re.findall(r'@Test\s+fun\s+(\w+)', path.read_text(encoding='utf-8')).count(method))
            def check(identities):
                exec(gate, {'mode': mode, 'identities': identities})
            check(cases)
            for missing in cases:
                with self.assertRaises(AssertionError):
                    check(cases - {missing})
                with self.assertRaises(AssertionError):
                    check(cases - {missing} | {('foreign.' + missing[0], missing[1])})
            with self.assertRaises(AssertionError):
                check(set())
        for classname, folder, mode in [
            ('AdminPublicationTest', 'core/identity/src/test/kotlin/io/syn443/identity', 'identity'),
            ('AdminPublicationDeltaTest', 'core/identity/src/test/kotlin/io/syn443/identity', 'identity'),
            ('AdminPublicationUiTest', 'app/src/androidTest/kotlin/io/syn443/android', 'emulator'),
        ]:
            methods = set(re.findall(r'@Test\s+fun\s+(\w+)', (root / folder / (classname + '.kt')).read_text(encoding='utf-8')))
            self.assertEqual(methods, {method for owner, method in required[mode] if owner.endswith('.' + classname)})
        self.assertIn('io.syn443.identity.AdminPublicationFacts', IDENTITY_CLASSES)
        self.assertIn('"io.syn443.identity.AdminPublicationFacts"', (root / 'core/identity/build.gradle.kts').read_text(encoding='utf-8'))

    def test_assigned_route_bridge_requires_every_named_emulator_outcome(self):
        root = Path(__file__).resolve().parent.parent
        source = root / 'tools/check_test_evidence.py'
        tree = ast.parse(source.read_text(encoding='utf-8'))
        name = 'ASSIGNED_ROUTE_BRIDGE_REQUIRED'
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
        block, = [node for node in tree.body if isinstance(node, ast.If) and
                  any(isinstance(child, ast.Name) and child.id == name for child in ast.walk(node))]
        cases = ast.literal_eval(declaration.value)
        self.assertEqual(11, len(cases))
        owner = 'io.syn443.android.AssignedRouteDiagnosticOwnerTest'
        ids = {(owner, name) for name in cases}
        gate = compile(ast.Module(body=[declaration, block], type_ignores=[]), str(source), 'exec')

        def check(receipts):
            exec(gate, {'root': root, 'mode': 'emulator', 're': re, 'identities': receipts})

        check(ids)
        for missing in ids:
            with self.assertRaises(AssertionError):
                check(ids - {missing} | {('foreign.' + owner, missing[1])})

    def test_assigned_route_host_requires_every_named_emulator_outcome(self):
        root = Path(__file__).resolve().parent.parent
        source = root / 'tools/check_test_evidence.py'
        tree = ast.parse(source.read_text(encoding='utf-8'))
        name = 'ASSIGNED_ROUTE_HOST_REQUIRED'
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
        block, = [node for node in tree.body if isinstance(node, ast.If) and
                  any(isinstance(child, ast.Name) and child.id == name for child in ast.walk(node))]
        cases = ast.literal_eval(declaration.value)
        self.assertEqual(10, len(cases))
        owner = 'io.syn443.android.AssignedRouteHostOwnerTest'
        ids = {(owner, name) for name in cases}
        gate = compile(ast.Module(body=[declaration, block], type_ignores=[]), str(source), 'exec')

        def check(receipts):
            exec(gate, {'root': root, 'mode': 'emulator', 're': re, 'identities': receipts})

        check(ids)
        for missing in ids:
            with self.assertRaises(AssertionError):
                check(ids - {missing} | {('foreign.' + owner, missing[1])})

    def report(self, text):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name) / 'report.xml'
        path.write_text(text, encoding='utf-8')
        return path

    def test_support_status_permit_gate_requires_exact_outcomes_sources_and_coverage(self):
        root = Path(__file__).resolve().parent.parent
        tree = ast.parse((root / 'tools/check_test_evidence.py').read_text(encoding='utf-8'))
        blocks = [node for node in tree.body if isinstance(node, ast.If) and any(
            isinstance(item, ast.Assign) and any(isinstance(target, ast.Name) and target.id == 'support_status_required'
                                                for target in item.targets) for item in node.body)]
        self.assertEqual(1, len(blocks))
        code = compile(ast.Module(body=blocks[0].body, type_ignores=[]), '<support-status-permit-gate>', 'exec')
        owner = 'io.syn443.policy.SupportStatusPermitTest'
        names = {
            'sharedPermitVectorsBindTheOriginalCommandAndCurrentSessionWithoutVpnPolicy',
            'signatureTypeRootAndCanonicalSubstitutionCannotBecomeAStatusPermit',
            'closedOriginalCommandAndPermitRejectMissingNullUnknownAndUnboundedData',
            'originalCommandIdentifiersAndWholeSecondTtlRespectSharedBoundaries',
            'currentSessionAndWholeTrustedTimeWindowCannotBeBorrowedOrExtended',
            'opaqueCommandBindingsMayRotateTogetherButNeverClaimCurrentAccountAuthority',
        }
        classes = {'io.syn443.policy.VerifiedSupportStatusPermit', 'io.syn443.policy.VerifiedSupportStatusPermit.Companion'}
        expected = {(owner, method) for method in names}
        calls = []
        scope = {'identities': list(expected), 'root': root, 're': re, 'verify_classes': lambda path, actual: calls.append((path, actual))}
        exec(code, scope)
        self.assertEqual(names, scope['support_status_required'])
        self.assertEqual([(root / 'core/policy/build/reports/jacoco/test/jacocoTestReport.xml', classes)], calls)
        for missing in expected:
            for substitute in (None, ('foreign.SupportStatusPermitTest', missing[1]), (owner, 'unrelatedSyntheticStatusCase')):
                identities = expected - {missing}
                if substitute is not None:
                    identities.add(substitute)
                with self.assertRaises(AssertionError):
                    exec(code, {**scope, 'identities': list(identities)})
        relative = Path('core/policy/src/test/kotlin/io/syn443/policy/SupportStatusPermitTest.kt')
        original = (root / relative).read_text(encoding='utf-8')
        method, other = sorted(names)[:2]
        with tempfile.TemporaryDirectory() as directory:
            fixture_root = Path(directory)
            fixture = fixture_root / relative
            fixture.parent.mkdir(parents=True)
            for changed in (original.replace(method, 'renamedSyntheticStatusCase'), original.replace(method, other),
                            re.sub(r'@Test\s+(?=fun\s+' + re.escape(method) + r'\b)', '', original, count=1),
                            original + '\n@Test fun extraSyntheticStatusCase() {}\n'):
                fixture.write_text(changed, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    exec(code, {**scope, 'root': fixture_root})
        def row(name, covered=9, missed=1):
            vm = name.replace('.Companion', '$Companion').replace('io.syn443.policy.', 'io/syn443/policy/')
            return f'<class name="{vm}"><counter type="LINE" covered="{covered}" missed="{missed}"/></class>'
        verify_classes(self.report('<report>' + ''.join(row(name) for name in sorted(classes)) + '</report>'), classes)
        for changed in sorted(classes):
            for covered, missed in ((8, 2), (0, 0)):
                report = '<report>' + ''.join(row(name, covered, missed) if name == changed else row(name) for name in sorted(classes)) + '</report>'
                with self.assertRaises(AssertionError):
                    verify_classes(self.report(report), classes)
        with self.assertRaises(AssertionError):
            verify_classes(self.report('<report>' + row(sorted(classes)[0]) + '</report>'), classes)

    def test_support_status_transport_requires_exact_roots_tls_and_covered_models(self):
        root = Path(__file__).resolve().parent.parent
        tree = ast.parse((root / 'tools/check_test_evidence.py').read_text(encoding='utf-8'))
        blocks = [node for node in tree.body if isinstance(node, ast.If) and any(
            isinstance(item, ast.Assign) and any(isinstance(target, ast.Name) and target.id == 'support_status_transport_required'
                                                for target in item.targets) for item in node.body)]
        self.assertEqual(1, len(blocks))
        code = compile(ast.Module(body=blocks[0].body, type_ignores=[]), '<support-status-transport-gate>', 'exec')
        owner = 'io.syn443.identity.SupportStatusTransportTest'
        names = {'explicitOfferBindsTheEmptyPostAndVerifiesTheCurrentSessionWithoutVpnPolicy',
                 'absentOffersAndMalformedClosedRepliesNeverCreateAnAuthority',
                 'signedExpiredOrForeignOffersAndLateOwnerLossCannotBePublished',
                 'immutableResultRetriesBindTheExactBytesAndKeepTheOriginalCompletedReceipt',
                 'changedMalformedOrUncorrelatedReceiptsCannotConfirmThePreparedResult',
                 'ownerRevocationDuringSigningAndSessionOrTimeChangesBlockDispatch'}
        wire = ('io.syn443.identity.BoundedHttpTest', 'supportStatusFenceStopsBothPathsAtBothActualTlsWriteBoundaries')
        reconnect = 'io.syn443.identity.SupportReconnectTransportTest'
        reconnect_names = {'reconnectOfferBindsEmptyPostAndAdmitsOnlyTheCurrentDevice',
                           'reconnectNoOfferAndMalformedSignedReplyDoNotCreateAnOffer',
                           'reconnectResultBindsExactBytesAcrossNonceRetryAndChecksReceipt',
                           'reconnectResultRejectsWrongActionDispositionHashAndAcceptanceTime',
                           'reconnectOwnerLossDuringSigningOrNonceRetryFencesFurtherWrites',
                           'reconnectSessionReplacementAndExpiryAtDispatchOrReadbackFailClosed'}
        reconnect_wire = ('io.syn443.identity.BoundedHttpTest', 'supportReconnectFenceStopsBothPathsAtBothActualTlsWriteBoundaries')
        expected = {(owner, name) for name in names} | {(reconnect, name) for name in reconnect_names} | {wire, reconnect_wire}
        scope = {'identities': list(expected), 'root': root, 're': re}
        exec(code, scope)
        self.assertEqual(names, scope['support_status_transport_required'])
        self.assertEqual(reconnect_names, scope['reconnect_roots'])
        for missing in expected:
            for substitute in (None, ('foreign.StatusTest', missing[1]), (missing[0], 'unrelatedStatusCase')):
                identities = expected - {missing}
                if substitute is not None:
                    identities.add(substitute)
                with self.assertRaises(AssertionError):
                    exec(code, {**scope, 'identities': list(identities)})
        sources = [Path('core/identity/src/test/kotlin/io/syn443/identity') / name for name in
                   ('SupportStatusTransportTest.kt', 'BoundedHttpTest.kt', 'SupportReconnectTransportTest.kt')]
        with tempfile.TemporaryDirectory() as directory:
            fixture_root = Path(directory)
            for path in sources:
                (fixture_root / path).parent.mkdir(parents=True, exist_ok=True)
                (fixture_root / path).write_text((root / path).read_text(encoding='utf-8'), encoding='utf-8')
            for path, method in ((sources[0], sorted(names)[0]), (sources[1], wire[1]),
                                 (sources[2], sorted(reconnect_names)[0]), (sources[1], reconnect_wire[1])):
                original = (root / path).read_text(encoding='utf-8')
                for changed in (original.replace(method, 'renamedStatusCase'),
                                re.sub(r'@Test\s+(?=fun\s+' + re.escape(method) + r'\b)', '', original, count=1),
                                original + '\n@Test fun ' + method + '() {}\n'):
                    (fixture_root / path).write_text(changed, encoding='utf-8')
                    with self.assertRaises(AssertionError):
                        exec(code, {**scope, 'root': fixture_root})
                (fixture_root / path).write_text(original, encoding='utf-8')
        classes = {'io.syn443.identity.' + name for name in ('SupportStatusDelivery', 'SupportStatusSnapshot',
                   'SupportStatusOffer', 'SupportStatusResult', 'SupportStatusResult.Companion', 'SupportStatusReceipt',
                   'SupportReconnectDelivery', 'SupportReconnectOffer', 'SupportReconnectSubmission',
                   'SupportReconnectSubmission.Companion', 'SupportReconnectReceipt')}
        self.assertTrue(classes <= IDENTITY_CLASSES)
        def row(name, covered=9, missed=1):
            vm = name.replace('.Companion', '$Companion').replace('io.syn443.identity.', 'io/syn443/identity/')
            return f'<class name="{vm}"><counter type="LINE" covered="{covered}" missed="{missed}"/></class>'
        verify_classes(self.report('<report>' + ''.join(row(name) for name in sorted(classes)) + '</report>'), classes)
        for missing in sorted(classes):
            for invalid in ('', row(missing, 0, 0), row(missing, 8, 2)):
                contents = ''.join(invalid if name == missing else row(name) for name in sorted(classes))
                with self.assertRaises(AssertionError):
                    verify_classes(self.report('<report>' + contents + '</report>'), classes)


    def test_control_address_family_requires_exact_new_and_retained_fence_outcomes(self):
        root = Path(__file__).resolve().parent.parent
        tree = ast.parse((root / 'tools/check_test_evidence.py').read_text(encoding='utf-8'))
        candidates = [(block, index) for block in ast.walk(tree) if isinstance(block, ast.If)
                      for index, node in enumerate(block.body) if isinstance(node, ast.Assign) and
                      any(isinstance(target, ast.Name) and target.id == 'control_family' for target in node.targets)]
        self.assertEqual(1, len(candidates))
        block, index = candidates[0]
        self.assertIsInstance(block.body[index + 1], ast.Assert)
        code = compile(ast.Module(body=block.body[index:index + 2], type_ignores=[]), '<control-family-gate>', 'exec')
        expected = {('io.syn443.identity.BoundedHttpTest', method) for method in (
            'capturedAddressSelectionKeepsFirstChoiceAndLateAlternateInsideFourAttempts',
            'capturedAddressSelectionPreservesSingleFamilyDuplicatesAndEmptyResults',
            'capturedAddressSelectionStopsOnceFourUniqueAndEarliestAlternateAreKnown',
            'actualTlsUsesTrustAndHostnameVerificationAndDoesNotFollowRedirects',
            'capturedRouteRetriesTcpAddressesWithFreshBoundSocketsAndRejectsLateReplies',
            'absoluteDeadlineAndExplicitCancelCloseAStalledTlsSocket',
            'stalledHandshakeFallsBackBeforeWritingOneAuthenticatedPost',
            'invalidTlsIdentityNeverTriesAnotherAddress',
            'timeoutAfterHttpDispatchNeverReplaysOnAnotherAddress',
        )}
        scope = {'identities': list(expected)}
        exec(code, scope)
        self.assertEqual(expected, scope['control_family'])
        methods = set(re.findall(r'@Test\s+fun\s+(\w+)',
            (root / 'core/identity/src/test/kotlin/io/syn443/identity/BoundedHttpTest.kt').read_text(encoding='utf-8')))
        self.assertTrue({method for _, method in expected} <= methods)
        for missing in expected:
            for replacement in (None, ('foreign.BoundedHttpTest', missing[1]), (missing[0], 'unrelatedSyntheticCase')):
                identities = expected - {missing}
                if replacement is not None:
                    identities.add(replacement)
                with self.assertRaises(AssertionError):
                    exec(code, {'identities': list(identities)})

    def test_chat_pause_requires_every_named_storage_and_ui_outcome(self):
        self.assert_named_outcome_gate('CHAT_PAUSE_REQUIRED', [
            ('identity', 1, 'core/identity/src/test/kotlin/io/syn443/identity'),
            ('emulator', 9, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing chat pause and resume outcomes')

    def test_chat_operation_owner_gate_rejects_missing_foreign_and_changed_source_roots(self):
        root = Path(__file__).resolve().parent.parent
        tree = ast.parse((root / 'tools/check_test_evidence.py').read_text(encoding='utf-8'))
        blocks = [node for node in tree.body if isinstance(node, ast.If) and any(
            isinstance(item, ast.Assign) and any(isinstance(target, ast.Name) and target.id == 'chat_operation_required'
                                                for target in item.targets) for item in node.body)]
        self.assertEqual(1, len(blocks))
        code = compile(ast.Module(body=blocks[0].body, type_ignores=[]), '<chat-owner-gate>', 'exec')
        owner = 'io.syn443.android.ChatOperationOwnerTest'
        names = {
            'cancelledOperationKeepsAdmissionUntilOwnedChildrenActuallyComplete',
            'immediateCompletionReleasesTheInstalledOwnerWithoutStickingBusy',
            'disposedOwnerCannotClearOrCancelItsReplacementInTheSameScope',
            'committedDraftConsumesComposerButDoesNotSendAfterLifecycleCancellation',
        }
        expected = {(owner, method) for method in names}
        scope = {'identities': list(expected), 'root': root, 're': re}
        exec(code, scope)
        self.assertEqual(names, scope['chat_operation_required'])
        for missing in expected:
            for substitute in (None, ('foreign.ChatOperationOwnerTest', missing[1]), (owner, 'unrelatedSyntheticOwnerCase')):
                identities = expected - {missing}
                if substitute is not None:
                    identities.add(substitute)
                with self.assertRaises(AssertionError):
                    exec(code, {**scope, 'identities': list(identities)})
        relative = Path('app/src/androidTest/kotlin/io/syn443/android/ChatOperationOwnerTest.kt')
        original = (root / relative).read_text(encoding='utf-8')
        method, other = sorted(names)[:2]
        with tempfile.TemporaryDirectory() as directory:
            fixture_root = Path(directory)
            fixture = fixture_root / relative
            fixture.parent.mkdir(parents=True)
            for changed in (original.replace(method, 'renamedSyntheticOwnerCase'), original.replace(method, other),
                            re.sub(r'@Test\s+(?=fun\s+' + re.escape(method) + r'\b)', '', original, count=1),
                            original + '\n@Test fun extraSyntheticOwnerCase() {}\n'):
                fixture.write_text(changed, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    exec(code, {**scope, 'root': fixture_root})

    def test_chat_video_timeout_requires_exact_outcomes_and_complete_source_names(self):
        root = Path(__file__).resolve().parent.parent
        tree = ast.parse((root / 'tools/check_test_evidence.py').read_text(encoding='utf-8'))
        blocks = [node for node in tree.body if isinstance(node, ast.If) and any(
            isinstance(item, ast.Assign) and any(isinstance(target, ast.Name) and target.id == 'chat_video_timeout_required'
                                                for target in item.targets) for item in node.body)]
        self.assertEqual(1, len(blocks))
        code = compile(ast.Module(body=blocks[0].body, type_ignores=[]), '<chat-video-timeout-gate>', 'exec')
        names = {
            'io.syn443.android.ChatVideoTimeoutTest': {
                'ownVideoTimeoutWaitsForOwnedCleanupAndBecomesActionableFailure',
                'explicitVideoCancellationRemainsCancellationAfterCleanup',
                'cancellationDuringOwnedTimeoutCleanupStillRemainsCancellation',
                'enclosingVideoTimeoutRemainsCancellationAfterCleanup',
                'successfulVideoBudgetKeepsChildrenAndUnrelatedFailures',
            },
            'io.syn443.android.ChatAttachmentNoticeTest': {
                'composerExplainsLocalStorageFailureAndClearsItForRetry',
                'composerExplainsVideoTimeoutAndClearsItForRetry',
            },
        }
        expected = {(owner, method) for owner, methods in names.items() for method in methods}
        scope = {'identities': list(expected), 'root': root, 're': re}
        exec(code, scope)
        self.assertEqual(names, scope['chat_video_timeout_required'])
        for missing in expected:
            for substitute in (None, ('foreign.ChatVideoTimeoutTest', missing[1]), (missing[0], 'unrelatedSyntheticTimeoutCase')):
                identities = expected - {missing}
                if substitute is not None:
                    identities.add(substitute)
                with self.assertRaises(AssertionError):
                    exec(code, {'identities': list(identities), 'root': root, 're': re})
        with tempfile.TemporaryDirectory() as directory:
            fixture_root = Path(directory)
            for owner in names:
                relative = Path('app/src/androidTest/kotlin') / (owner.replace('.', '/') + '.kt')
                fixture = fixture_root / relative
                fixture.parent.mkdir(parents=True, exist_ok=True)
                fixture.write_text((root / relative).read_text(encoding='utf-8'), encoding='utf-8')
            for owner, methods in names.items():
                relative = Path('app/src/androidTest/kotlin') / (owner.replace('.', '/') + '.kt')
                fixture = fixture_root / relative
                original = fixture.read_text(encoding='utf-8')
                method, other = sorted(methods)[:2]
                for changed in (original.replace(method, 'renamedSyntheticTimeoutCase'), original.replace(method, other),
                                re.sub(r'@Test\s+(?=fun\s+' + re.escape(method) + r'\b)', '', original, count=1),
                                original + '\n@Test fun extraSyntheticTimeoutCase() {}\n'):
                    fixture.write_text(changed, encoding='utf-8')
                    with self.assertRaises(AssertionError):
                        exec(code, {**scope, 'root': fixture_root})
                fixture.write_text(original, encoding='utf-8')

    def test_nested_vm_names_and_exact_ninety_percent_boundary(self):
        path = self.report('<report><class name="io/syn443/Fixture$Scope">'
                           '<counter type="LINE" covered="9" missed="1"/></class></report>')
        verify_classes(path, {'io.syn443.Fixture.Scope'})

    def test_absent_class_or_counter_cannot_silently_pass(self):
        for text in ['<report/>', '<report><class name="io/syn443/Fixture$Scope"/></report>',
                     '<report><class name="other"><counter type="LINE" covered="100" missed="0"/></class></report>']:
            with self.assertRaises(AssertionError):
                verify_classes(self.report(text), {'io.syn443.Fixture.Scope'})

    def test_low_empty_negative_and_duplicate_class_counts_fail(self):
        row = '<class name="io/syn443/Fixture$Scope"><counter type="LINE" covered="{}" missed="{}"/></class>'
        for contents in [row.format(8, 1), row.format(0, 0), row.format(-1, 0), row.format(9, 1) * 2]:
            with self.assertRaises(AssertionError):
                verify_classes(self.report('<report>' + contents + '</report>'), {'io.syn443.Fixture.Scope'})

    def test_service_discovery_classes_require_real_complete_ninety_percent_evidence(self):
        required = {'io.syn443.identity.AdminServiceDiscovery',
                    'io.syn443.identity.AdminServiceDiscovery.Companion', 'io.syn443.identity.AdminServiceManifest'}
        self.assertTrue(required <= IDENTITY_CLASSES)
        names = sorted(required)
        def row(name, covered=9, missed=1):
            vm_name = name.replace('.Companion', '$Companion').replace('io.syn443.identity.', 'io/syn443/identity/')
            return f'<class name="{vm_name}"><counter type="LINE" covered="{covered}" missed="{missed}"/></class>'
        rows = [row(name) for name in names]
        verify_classes(self.report('<report>' + ''.join(rows) + '</report>'), required)
        invalid = [''.join(rows[1:]), ''.join(rows + [rows[0]]),
                   ''.join(row('foreign.' + name) for name in names)]
        invalid += [''.join(row(name, 8, 2) if name == changed else row(name) for name in names) for changed in names]
        for contents in invalid:
            with self.assertRaises(AssertionError):
                verify_classes(self.report('<report>' + contents + '</report>'), required)

    def test_selected_service_admin_bootstrap_and_return_keep_all_thirteen_device_receipts(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        declarations = [node for node in ast.parse(source).body if isinstance(node, ast.Assign) and
                        any(isinstance(t, ast.Name) and t.id == 'ADMIN_SELECTED_SERVICE_REQUIRED' for t in node.targets)]
        self.assertEqual(1, len(declarations))
        actual = ast.literal_eval(declarations[0].value)
        self.assertEqual(13, len(actual))
        expected = {
            ('io.syn443.android.BootstrapTrustStoreTest', 'selectedAdminDiscoveryRequiresExactStoredServiceAndNeverRepairsFiles'),
            ('io.syn443.android.BootstrapTrustStoreTest', 'selectedAdminDiscoveryRejectsUnselectedProfilesAndStaleTrust'),
            ('io.syn443.android.InvitationControllerTest', 'selectedAdminServiceNeverConsumesADeviceLoginOrPublicStatus'),
            ('io.syn443.android.InvitationControllerTest', 'selectedAdminServiceCannotCrossARepeatedSelectionRecoveryOrOrdinaryStart'),
            ('io.syn443.android.AdminControllerTest', 'selectedServiceOwnsLoginRefreshAndLogoutUntilExplicitDeviceLogin'),
            ('io.syn443.android.AdminControllerTest', 'missingOrChangedServiceCannotBorrowDeviceDiscoveryOrPublishLateResults'),
            ('io.syn443.android.ServiceAdminEntryTest', 'selectedServiceOpensOnlyItsNativeAdminWithoutStoppingVpn'),
            ('io.syn443.android.ServiceAdminEntryTest', 'changedSelectionOrVisitRejectsLateNativeAdminActions'),
            ('io.syn443.android.AdminServiceBridgeTest', 'selectedServiceExtrasBelongOnlyToExplicitAdminLogin'),
            ('io.syn443.android.AdminServiceBridgeTest', 'selectedServicePortalRequiresTheSameSelectionBeforeAndAfterResolution'),
            ('io.syn443.android.AdminServiceBridgeTest', 'recreatedAdminScreenUsesOnlyTheControllerSelectedReturnRoute'),
            ('io.syn443.android.AdminServiceBridgeTest', 'malformedServiceExtrasAndIntentsCannotDowngradeToOrdinaryLogin'),
            ('io.syn443.android.AdminOperationRouteTest', 'browserAndServicePanelDropLateRepliesAcrossPauseAndResume'),
        }
        self.assertEqual(expected, set(actual))
        self.assertIn('if mode == "emulator":\n    assert set(ADMIN_SELECTED_SERVICE_REQUIRED) <= set(identities)', source)
        for owner, method in actual:
            file = root / 'app/src/androidTest/kotlin' / (owner.replace('.', '/') + '.kt')
            methods = re.findall(r'@Test\s+fun\s+(\w+)\s*\(', file.read_text(encoding='utf-8'))
            self.assertEqual(1, methods.count(method), (owner, method))

    def test_service_refresh_roots_match_eight_jvm_and_six_existing_android_methods(self):
        root = Path(__file__).resolve().parent.parent
        tree = ast.parse((root / 'tools/check_test_evidence.py').read_text(encoding='utf-8'))
        declarations = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == 'ADMIN_SERVICE_REFRESH_REQUIRED' for target in node.targets)]
        self.assertEqual(1, len(declarations))
        required = ast.literal_eval(declarations[0].value)
        jvm_path = root / 'core/identity/src/test/kotlin/io/syn443/identity/AdminServiceDiscoveryTest.kt'
        methods = set(re.findall(r'@Test\s+fun\s+(\w+)', jvm_path.read_text(encoding='utf-8')))
        self.assertEqual(8, len(methods))
        self.assertEqual({('io.syn443.identity.AdminServiceDiscoveryTest', name) for name in methods}, set(required['identity']))
        self.assertEqual(8, len(required['identity']))
        expected = {
            ('io.syn443.android.BootstrapTrustStoreTest', 'signedAdminDescriptorRefreshAddsRemovesAndRepairsMetadataWithoutChangingDeviceAuthority'),
            ('io.syn443.android.BootstrapTrustStoreTest', 'adminDescriptorRefreshRejectsEveryProjectionChangeBeforeAnyFloorOrCacheWrite'),
            ('io.syn443.android.LoginControllerTest', 'adminDescriptorRefreshUsesOrdinaryContextWithoutMetadataAndRejectsCapturedReauthenticationBinding'),
            ('io.syn443.android.AdminControllerTest', 'missingMetadataWaitsForFreshVerifiedSourceBeforeReservingAnAdminKey'),
            ('io.syn443.android.AdminControllerTest', 'failedInvalidOrAbsentMetadataCannotCreateKeysSessionsOrAutomaticRetries'),
            ('io.syn443.android.AdminControllerTest', 'logoutOrChangedContextDuringMetadataLoadCannotPublishALateAdminOwner'),
        }
        self.assertEqual(expected, set(required['emulator']))
        self.assertEqual(6, len(required['emulator']))
        for class_name, method in expected:
            path = root / 'app/src/androidTest/kotlin/io/syn443/android' / (class_name.rsplit('.', 1)[1] + '.kt')
            self.assertIn(method, set(re.findall(r'@Test\s+fun\s+(\w+)', path.read_text(encoding='utf-8'))))

    def test_layer_editor_classes_keep_complete_independent_ninety_percent_gate(self):
        root = Path(__file__).resolve().parent.parent
        names = {
            'AdminLayerControl', 'AdminLayerAction', 'AdminLayerEdit',
            'AdminLayerRequest', 'AdminLayerExpected', 'AdminLayerProposal', 'AdminLayerReply',
            'AdminLayerInventory', 'AdminLayerDraft', 'AdminLayerDraftSummary', 'AdminLayerDraftList',
            'AdminLayerDiscarded', 'AdminLayerPublishedHead', 'AdminLayerPreview', 'AdminLayerJob',
            'AdminLayerJson', 'AdminLayerJson.Reader', 'AdminLayerJson.Document', 'AdminLayerOwnership',
            'AdminLayerConflict', 'AdminLayerDifference', 'AdminLayerDiff', 'AdminLayerComparison', 'AdminLayerInitial', 'AdminLayerRestore',
            'AdminPublicationDelta', 'AdminPublicationDelta.Row', 'AdminPublicationDelta.Companion',
            'AdminLayerComparison.Inputs', 'AdminLayerComparison.Row', 'AdminLayerComparison.Companion',
            'AdminLayerProjectionException', 'AdminLayerProjection', 'AdminLayerValues', 'AdminLayerProjector',
        }
        required = {'io.syn443.identity.' + name for name in names}
        self.assertEqual(35, len(required))
        self.assertTrue(required <= IDENTITY_CLASSES)
        gradle = (root / 'core/identity/build.gradle.kts').read_text(encoding='utf-8')
        self.assertTrue(required <= set(re.findall(r'"(io\.syn443\.identity\.[\w.]+)"', gradle)))
        def row(name, covered=9, missed=1):
            suffix = name.removeprefix('io.syn443.identity.').replace('.', '$')
            return f'<class name="io/syn443/identity/{suffix}"><counter type="LINE" covered="{covered}" missed="{missed}"/></class>'
        ordered = sorted(required)
        rows = [row(name) for name in ordered]
        verify_classes(self.report('<report>' + ''.join(rows) + '</report>'), required)
        invalid = [''.join(rows[1:]), ''.join(rows + [rows[0]]),
                   ''.join(row('foreign.' + name) for name in ordered)]
        invalid += [''.join(row(name, 8, 2) if name == changed else row(name) for name in ordered)
                    for changed in ordered]
        for contents in invalid:
            with self.assertRaises(AssertionError):
                verify_classes(self.report('<report>' + contents + '</report>'), required)

    def test_layer_editor_and_comparison_roots_match_source_and_retain_exact_added_outcome_floors(self):
        root = Path(__file__).resolve().parent.parent
        gate_source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        tree = ast.parse(gate_source)
        declarations = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == 'ADMIN_LAYER_EDITOR_REQUIRED'
                            for target in node.targets)]
        self.assertEqual(1, len(declarations))
        editor = ast.literal_eval(declarations[0].value)
        comparison_declarations = [node for node in tree.body if isinstance(node, ast.Assign) and
                                  any(isinstance(target, ast.Name) and target.id == 'ADMIN_LAYER_COMPARISON_REQUIRED'
                                      for target in node.targets)]
        self.assertEqual(1, len(comparison_declarations))
        comparison = ast.literal_eval(comparison_declarations[0].value)
        self.assertEqual({'identity', 'emulator'}, set(editor))
        self.assertEqual({'identity', 'emulator'}, set(comparison))
        required = {}
        for mode, old_count, new_count in [('identity', 48, 14), ('emulator', 70, 21)]:
            self.assertEqual(old_count, len(editor[mode]))
            self.assertEqual(new_count, len(comparison[mode]))
            self.assertFalse(set(editor[mode]) & set(comparison[mode]))
            required[mode] = editor[mode] + comparison[mode]
        # The same editor owns the existing comparison and the independent
        # trial eligibility check. The original 70 + 21 outcomes are fixed.
        trial, = [node for node in tree.body if isinstance(node, ast.Assign) and
                  any(isinstance(target, ast.Name) and target.id == 'TRIAL_TRANSPORT_REQUIRED'
                      for target in node.targets)]
        bound = [(owner, name) for owner, name in ast.literal_eval(trial.value)['emulator']
                 if owner == 'io.syn443.android.AdminEditorCoordinatorTest']
        self.assertGreaterEqual(len(bound), 3)
        self.assertEqual(len(bound), len(set(bound)))
        self.assertFalse(set(bound) & set(required['emulator']))
        required['emulator'].extend(bound)
        expected = {'identity': set(), 'emulator': set()}
        for mode, folder, classes in [
            ('identity', 'core/identity/src/test/kotlin/io/syn443/identity', {
                'AdminLayerControlTest': 26, 'AdminLayerJsonTest': 4,
                'AdminLayerProtocolTest': 8, 'AdminLayerOwnershipTest': 5, 'AdminLayerComparisonTest': 14}),
            ('emulator', 'app/src/androidTest/kotlin/io/syn443/android', {
                'AdminEditorStoreTest': 12, 'AdminEditorWireTest': 6, 'AdminEditorUiTest': 18,
                'AdminEditorCoordinatorTest': 30 + len(bound), 'AdminEditorRouteTest': 6,
                'AdminComparisonUiTest': 7, 'AdminComparisonWireTest': 5, 'AdminComparisonRouteTest': 4}),
        ]:
            package = 'io.syn443.identity.' if mode == 'identity' else 'io.syn443.android.'
            for class_name, count in classes.items():
                methods = re.findall(r'@Test\s+fun\s+(\w+)', (root / folder / (class_name + '.kt')).read_text(encoding='utf-8'))
                self.assertEqual(count, len(methods), class_name)
                self.assertEqual(len(methods), len(set(methods)), class_name)
                expected[mode].update((package + class_name, name) for name in methods)
        expected['identity'].update({
            ('io.syn443.identity.AdminDiscoveryTest', 'typedOperationCancellationPreservesClockButNeverGrantsOrSkipsFreshDiscoveryAdmission'),
            ('io.syn443.identity.AdminIdentityTest', 'initialAuthenticationTimeHonorsBothTrustedWindowEdgesAtExactSecondBoundaries'),
            ('io.syn443.identity.AdminProtocolTest', 'initialIdTokenRejectsMissingMalformedUnsafeAndStaleAuthenticationTimeDespiteFreshIssueTime'),
            ('io.syn443.identity.AdminProtocolTest', 'refreshKeepsOldAuthenticationTimeOptionalWithoutRenewingMfaOrTheOriginalSessionLease'),
            ('io.syn443.identity.AdminProtocolTest', 'catalogReauthenticationRequiresExactBoundedJsonAndNeverRetriesANonceOrWrongCode'),
        })
        expected['emulator'].update({
            ('io.syn443.android.AdminControllerTest', 'catalogFreshAuthenticationChallengeRetiresAdminOwnerWithoutRetryOrDeviceVpnChanges'),
            ('io.syn443.android.AdminControllerTest', 'mailboxLeaseExpiryBeforeDispatchRejectsLateHttpWithoutLazyPollingOrReleasingBlockedOwner'),
            ('io.syn443.android.AdminLoginBrowserTest', 'fixedMaximumAuthenticationAgeRejectsMissingChangedAndDuplicateBrowserParameters'),
        })
        for mode, count, floor, folder in [
            ('identity', 62, 249, 'core/identity/src/test/kotlin/io/syn443/identity'),
            ('emulator', 91 + len(bound), 562, 'app/src/androidTest/kotlin/io/syn443/android'),
        ]:
            self.assertEqual(count, len(required[mode]))
            self.assertEqual(expected[mode], set(required[mode]))
            self.assertRegex(gate_source, rf'(?:if|elif) mode=="{mode}":\n(?:    [^\n]*\n)*?    minimum={floor}\n')
            for class_name, method in expected[mode]:
                path = root / folder / (class_name.rsplit('.', 1)[1] + '.kt')
                self.assertIn(method, set(re.findall(r'@Test\s+fun\s+(\w+)', path.read_text(encoding='utf-8'))))

    def test_mobile_invitation_requires_all_controller_link_ui_and_wire_outcomes(self):
        self.assert_named_outcome_gate('ADMIN_INVITATION_REQUIRED', [
            ('identity', 15, 'core/identity/src/test/kotlin/io/syn443/identity'),
            ('emulator', 34, 'app/src/androidTest/kotlin/io/syn443/android'),
        ], 'Missing mobile invitation outcomes')
        root = Path(__file__).resolve().parent.parent
        required = {'io.syn443.identity.' + name for name in (
            'AdminInvitationRecipient', 'AdminInvitationIssue', 'AdminInvitationSnapshot', 'AdminInvitationWire', 'AdminInvitationResult')}
        self.assertTrue(required <= IDENTITY_CLASSES)
        build = (root / 'core/identity/build.gradle.kts').read_text(encoding='utf-8')
        self.assertTrue(required <= set(re.findall(r'"(io\.syn443\.identity\.[\w.]+)"', build)))

    def test_operation_reconciliation_classes_keep_complete_independent_ninety_percent_gate(self):
        root = Path(__file__).resolve().parent.parent
        names = {'AdminOperationRequest', 'AdminOperationJob', 'AdminOperationReceipt', 'AdminOperationReconcile',
                 'AdminOperationIntent', 'AdminOperationOutcome', 'AdminOperationJobState'}
        required = {'io.syn443.identity.' + name for name in names}
        self.assertEqual(7, len(required))
        self.assertTrue(required <= IDENTITY_CLASSES)
        gradle = (root / 'core/identity/build.gradle.kts').read_text(encoding='utf-8')
        self.assertTrue(required <= set(re.findall(r'"(io\.syn443\.identity\.[\w.]+)"', gradle)))
        def row(name, covered=9, missed=1):
            vm_name = name.replace('io.syn443.identity.', 'io/syn443/identity/')
            return f'<class name="{vm_name}"><counter type="LINE" covered="{covered}" missed="{missed}"/></class>'
        ordered = sorted(required)
        rows = [row(name) for name in ordered]
        verify_classes(self.report('<report>' + ''.join(rows) + '</report>'), required)
        invalid = [''.join(rows[1:]), ''.join(rows + [rows[0]]),
                   ''.join(row('foreign.' + name) for name in ordered)]
        invalid += [''.join(row(name, 8, 2) if name == changed else row(name) for name in ordered)
                    for changed in ordered]
        for contents in invalid:
            with self.assertRaises(AssertionError):
                verify_classes(self.report('<report>' + contents + '</report>'), required)

    def test_operation_reconciliation_roots_match_all_source_classes_and_add_to_existing_floors(self):
        root = Path(__file__).resolve().parent.parent
        gate_source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        tree = ast.parse(gate_source)
        def declaration(name):
            matches = [node for node in tree.body if isinstance(node, ast.Assign) and
                       any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
            self.assertEqual(1, len(matches), name)
            return ast.literal_eval(matches[0].value)
        required = declaration('ADMIN_OPERATION_RECONCILE_REQUIRED')
        self.assertEqual({'identity', 'emulator'}, set(required))
        old_editor = declaration('ADMIN_LAYER_EDITOR_REQUIRED')
        old_comparison = declaration('ADMIN_LAYER_COMPARISON_REQUIRED')
        for mode, count, floor, folder, classes in [
            ('identity', 58, 249, 'core/identity/src/test/kotlin/io/syn443/identity', {
                'AdminOperationReconcileTest': 18, 'AdminOperationProtocolTest': 7, 'AdminOperationHttpTest': 3,
                'AdminOperationVersionTest': 15, 'AdminOperationGoConformanceTest': 6, 'AdminEditorAuthorityTest': 6,
                'BoundedHttpCancellationRaceTest': 3}),
            ('emulator', 51, 562, 'app/src/androidTest/kotlin/io/syn443/android', {
                'AdminPublishDispatchDeadlineTest': 3, 'AdminOperationCoordinatorTest': 10, 'AdminOperationUiTest': 5,
                'AdminOperationWireTest': 3, 'AdminOperationRouteTest': 25, 'AdminEditorOwnerMigrationTest': 5}),
        ]:
            expected = set()
            package = 'io.syn443.identity.' if mode == 'identity' else 'io.syn443.android.'
            for class_name, expected_count in classes.items():
                methods = re.findall(r'@Test\s+fun\s+(\w+)', (root / folder / (class_name + '.kt')).read_text(encoding='utf-8'))
                self.assertEqual(expected_count, len(methods), class_name)
                self.assertEqual(len(methods), len(set(methods)), class_name)
                expected.update((package + class_name, name) for name in methods)
            self.assertEqual(count, len(required[mode]))
            self.assertEqual(count, len(set(required[mode])))
            self.assertEqual(expected, set(required[mode]))
            self.assertFalse(set(required[mode]) & set(old_editor[mode]))
            self.assertFalse(set(required[mode]) & set(old_comparison[mode]))
            self.assertRegex(gate_source, rf'(?:if|elif) mode=="{mode}":\n(?:    [^\n]*\n)*?    minimum={floor}\n')

    def test_adaptive_search_roots_match_complete_source_and_keep_additive_floor(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        declarations = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == 'ADAPTIVE_SEARCH_REQUIRED'
                            for target in node.targets)]
        self.assertEqual(1, len(declarations))
        required = ast.literal_eval(declarations[0].value)
        expected = set()
        for name, count in [('ManagedAdaptiveSearchStatusTest', 6), ('RouteSearchStatusTest', 15),
                            ('IngressDependencyProjectionTest', 2)]:
            path = root / 'app/src/androidTest/kotlin/io/syn443/android' / (name + '.kt')
            methods = re.findall(r'@Test\s+fun\s+(\w+)', path.read_text(encoding='utf-8'))
            self.assertEqual(count, len(methods))
            self.assertEqual(count, len(set(methods)))
            expected.update(('io.syn443.android.' + name, method) for method in methods)
        additional = {
            'ManagedAdaptiveRoutesTest': {
                'emptyReservePageKeepsIncumbentFreshAndResumesFromItsCursor',
                'lowerLatencyThroughAnExtraProxyDoesNotDisplaceAHealthySharedExit',
                'threeAttributedFailuresLetAStableSlowerReserveReplaceTheRecoveredIncumbent',
                'actualIngressFailureProjectionRequiresLocalOptInAndNeverRenewsItsDeadline',
                'genericMalformedOrExpiredFailureCannotPublishAnIngressDependency',
            },
            'ManagedAdaptiveRoutesFairnessTest': {
                'sparseRecoveryFindsTheLastEligibleHopWithoutForceOrExtraNetworkProbes',
                'signedMandatoryIncumbentPrecedesAnotherGroupsOptionalTurnWithoutExtraStarts',
            },
        }
        for classname, selected in additional.items():
            path = root / 'app/src/androidTest/kotlin/io/syn443/android' / (classname + '.kt')
            methods = re.findall(r'@Test\s+fun\s+(\w+)', path.read_text(encoding='utf-8'))
            for method in selected:
                self.assertEqual(1, methods.count(method))
                expected.add(('io.syn443.android.' + classname, method))
        self.assertEqual(len(expected), len(required))
        self.assertEqual(expected, set(required))
        self.assertRegex(source, r'elif mode=="emulator":\n(?:    [^\n]*\n)*?    minimum=562\n')
        self.assertRegex(source, r'elif mode=="identity":\n(?:    [^\n]*\n)*?    minimum=249\n')

    def test_adaptive_incumbent_priority_gate_rejects_missing_or_foreign_named_outcome(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        start = source.index('ADAPTIVE_SEARCH_REQUIRED = [')
        end = source.index('\nCHECK_PLAN_REQUIRED =', start)
        code = compile(source[start:end], '<adaptive-search-gate>', 'exec')
        expected = ('io.syn443.android.ManagedAdaptiveRoutesFairnessTest',
                    'signedMandatoryIncumbentPrecedesAnotherGroupsOptionalTurnWithoutExtraStarts')
        scope = {'mode': 'inventory', 'identities': set()}
        exec(code, scope)
        required = set(scope['ADAPTIVE_SEARCH_REQUIRED'])
        self.assertIn(expected, required)
        exec(code, {'mode': 'emulator', 'identities': required})
        for absent in (required - {expected},
                       required - {expected} | {('io.syn443.android.ForeignTest', expected[1])}):
            with self.assertRaisesRegex(AssertionError, 'Missing exact bounded adaptive search'):
                exec(code, {'mode': 'emulator', 'identities': absent})

    def test_ingress_dependency_gate_rejects_every_missing_or_foreign_named_outcome(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        start = source.index('ADAPTIVE_SEARCH_REQUIRED = [')
        end = source.index('\nCHECK_PLAN_REQUIRED =', start)
        code = compile(source[start:end], '<ingress-dependency-gate>', 'exec')
        scope = {'mode': 'inventory', 'identities': set()}
        exec(code, scope)
        required = set(scope['ADAPTIVE_SEARCH_REQUIRED'])
        methods = {
            'IngressDependencyProjectionTest': {'immutableCooldownHonorsExactExpiryClockAndNumericBounds',
                'localProjectionRejectsUnknownFieldsReasonsAndCoercedNumbersWithoutWalkingThem'},
            'ManagedAdaptiveRoutesTest': {'actualIngressFailureProjectionRequiresLocalOptInAndNeverRenewsItsDeadline',
                'genericMalformedOrExpiredFailureCannotPublishAnIngressDependency'},
            'RouteSearchStatusTest': {'ingressDependencyProjectionRequiresOptInCurrentScopeAndUnexpiredClock',
                'ingressDependencyScreenIsPassiveAndDropsUnknownOrExpiredDetails'},
        }
        ingress = {('io.syn443.android.' + name, method) for name, cases in methods.items() for method in cases}
        self.assertEqual(6, len(ingress))
        self.assertTrue(ingress <= required)
        exec(code, {'mode': 'emulator', 'identities': required})
        for case in ingress:
            for identities in (required - {case}, required - {case} | {('io.syn443.android.ForeignTest', case[1])}):
                with self.assertRaisesRegex(AssertionError, 'Missing exact bounded adaptive search'):
                    exec(code, {'mode': 'emulator', 'identities': identities})
        start = source.index('    operator_read = ')
        end = source.index('    route_history = ', start)
        code = compile('\n'.join(line[4:] for line in source[start:end].splitlines()), '<operator-read-gate>', 'exec')
        scope = {'identities': set()}
        with self.assertRaises(AssertionError):
            exec(code, scope)
        required = scope['operator_read']
        case = ('io.syn443.android.OperatorReadConsentTest',
                'grantedRouteProjectionIncludesOnlyFiniteDependencyFieldsAndLeavesOtherExportsClosed')
        self.assertIn(case, required)
        methods = re.findall(r'@Test\s+fun\s+(\w+)',
            (root / 'app/src/androidTest/kotlin/io/syn443/android/OperatorReadConsentTest.kt').read_text(encoding='utf-8'))
        self.assertEqual(1, methods.count(case[1]))
        exec(code, {'identities': required})
        boundary = ('io.syn443.android.TransportPathsTest', 'engineRejectsManagementListenersAndRendersOnlyTun')
        self.assertIn(boundary, required)
        methods = re.findall(r'@Test\s+fun\s+(\w+)',
            (root / 'app/src/androidTest/kotlin/io/syn443/android/TransportPathsTest.kt').read_text(encoding='utf-8'))
        self.assertEqual(1, methods.count(boundary[1]))
        for target in (case, boundary):
            for identities in (required - {target}, required - {target} | {('io.syn443.android.ForeignTest', target[1])}):
                with self.assertRaisesRegex(AssertionError, 'Missing ordinary operator read'):
                    exec(code, {'identities': identities})

    def test_check_plan_roots_are_source_bound_and_every_missing_or_foreign_outcome_fails(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == 'CHECK_PLAN_REQUIRED' for target in node.targets)]
        required = ast.literal_eval(declaration.value)
        self.assertEqual({'policy', 'emulator'}, set(required))
        guard, = [node for node in tree.body if isinstance(node, ast.If) and
                  isinstance(node.test, ast.Compare) and any(isinstance(value, ast.Name) and value.id == 'CHECK_PLAN_REQUIRED'
                                                           for value in node.test.comparators)]
        # Exercise the actual finite admission assertions, not a mirrored helper.
        admission = compile(ast.fix_missing_locations(ast.Module(body=guard.body[:3], type_ignores=[])), '<check-plan-admission>', 'exec')
        for mode, floor, folder, classes in [
            ('policy', 31, 'core/policy/src/test/kotlin/io/syn443/policy', {'RouteCheckProfileTest': 12, 'RouteCheckPlanPolicyTest': 5}),
            ('emulator', 562, 'app/src/androidTest/kotlin/io/syn443/android', {'RouteCheckPlanTest': 19}),
        ]:
            expected = set()
            for classname, count in classes.items():
                methods = re.findall(r'@Test\s+fun\s+(\w+)', (root / folder / (classname + '.kt')).read_text(encoding='utf-8'))
                self.assertEqual(count, len(methods)); self.assertEqual(count, len(set(methods)))
                expected.update(('io.syn443.' + ('policy.' if mode == 'policy' else 'android.') + classname, name) for name in methods)
            self.assertEqual(expected, set(required[mode])); self.assertEqual(len(expected), len(required[mode]))
            self.assertRegex(source, rf'(?:if|elif) mode=="{mode}":\n(?:    [^\n]*\n)*?    minimum={floor}\n')
            def check(identities):
                exec(admission, {'CHECK_PLAN_REQUIRED': required, 'mode': mode, 'identities': identities})
            check(expected)
            for missing in expected:
                with self.assertRaises(AssertionError):
                    check(expected - {missing})
                with self.assertRaises(AssertionError):
                    check(expected - {missing} | {('foreign.' + missing[0], missing[1])})
            with self.assertRaises(AssertionError):
                check(set())
        collector = ast.parse((root / 'tools/collect_public_emulator.py').read_text(encoding='utf-8'))
        declaration, = [node for node in collector.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == 'CLASS' for target in node.targets)]
        pattern = re.compile(ast.literal_eval(declaration.value.args[0]))
        self.assertIsNotNone(pattern.fullmatch('io.syn443.android.RouteCheckPlanTest'))
        self.assertIsNone(pattern.fullmatch('foreign.RouteCheckPlanTest'))

    def test_check_plan_four_logic_classes_require_complete_nonempty_ninety_percent_policy_evidence(self):
        expected = {'io.syn443.policy.RouteCheckProfile', 'io.syn443.policy.RouteCheckProfile.Companion',
                    'io.syn443.policy.RouteCheckProfiles', 'io.syn443.policy.RouteCheckProfiles.Inspection'}
        self.assertEqual(expected, POLICY_CHECK_PLAN_CLASSES)
        self.assertFalse(expected & IDENTITY_CLASSES)
        def row(name, covered=9, missed=1, counter=True):
            name = name.replace('io.syn443.policy.', 'io/syn443/policy/').replace('.Companion', '$Companion').replace('.Inspection', '$Inspection')
            body = f'<counter type="LINE" covered="{covered}" missed="{missed}"/>' if counter else ''
            return f'<class name="{name}">{body}</class>'
        names = sorted(expected)
        rows = [row(name) for name in names]
        verify_classes(self.report('<report>' + ''.join(rows) + '</report>'), expected)
        for changed in names:
            for replacement in ('', row(changed, counter=False), row(changed, 8, 2), row(changed, 0, 0), row('foreign.' + changed)):
                contents = ''.join(replacement if name == changed else row(name) for name in names)
                with self.assertRaises(AssertionError):
                    verify_classes(self.report('<report>' + contents + '</report>'), expected)
        with self.assertRaises(AssertionError):
            verify_classes(self.report('<report>' + ''.join(rows + [rows[0]]) + '</report>'), expected)
        root = Path(__file__).resolve().parent.parent
        tree = ast.parse((root / 'tools/check_test_evidence.py').read_text(encoding='utf-8'))
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and
                 isinstance(node.func, ast.Name) and node.func.id == 'verify_classes' and node.args and
                 isinstance(node.args[-1], ast.Name) and node.args[-1].id == 'POLICY_CHECK_PLAN_CLASSES']
        self.assertEqual(1, len(calls))
        self.assertIn('core/policy/build/reports/jacoco/test/jacocoTestReport.xml', ast.unparse(calls[0]))


    def test_durable_budget_roots_require_every_unique_actual_name_and_exact_source_inventory(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == 'DURABLE_BUDGET_REQUIRED' for target in node.targets)]
        required = ast.literal_eval(declaration.value)
        self.assertEqual({'jvm', 'emulator'}, set(required))
        guard, = [node for node in tree.body if isinstance(node, ast.If) and
                  isinstance(node.test, ast.Compare) and any(isinstance(value, ast.Name) and value.id == 'DURABLE_BUDGET_REQUIRED'
                                                           for value in node.test.comparators)]
        # Run the actual checker fragments in Actions, including its unchanged
        # global duplicate-outcome guard and both Android source owners.
        unique, = [node for node in tree.body if isinstance(node, ast.Assert) and
                   isinstance(node.msg, ast.Constant) and node.msg.value == 'Duplicate actual test outcomes']
        uniqueness = compile(ast.fix_missing_locations(ast.Module(body=[unique], type_ignores=[])), '<actual-unique>', 'exec')
        admission = compile(ast.fix_missing_locations(ast.Module(body=guard.body[:3], type_ignores=[])), '<durable-admission>', 'exec')
        complete = compile(ast.fix_missing_locations(ast.Module(body=guard.body, type_ignores=[])), '<durable-source>', 'exec')
        for mode, floor, folder, classes in [
            ('jvm', 21, 'core/decision/src/test/kotlin/io/syn443/decision', {'io.syn443.decision.AdaptiveProbeCheckpointTest': 7}),
            ('emulator', 562, 'app/src/androidTest/kotlin/io/syn443/android', {
                'io.syn443.android.AdaptiveProbeStoreTest': 11, 'io.syn443.android.AdaptiveAdmissionCoordinatorTest': 13}),
        ]:
            originals = {}
            expected = set()
            for owner, count in classes.items():
                path = root / folder / (owner.rsplit('.', 1)[1] + '.kt')
                original = path.read_text(encoding='utf-8')
                methods = re.findall(r'@Test\s+fun\s+(\w+)', original)
                self.assertEqual(count, len(methods)); self.assertEqual(count, len(set(methods)))
                expected.update((owner, name) for name in methods)
                originals[owner] = (path.name, original, methods)
            self.assertEqual(expected, set(required[mode])); self.assertEqual(sum(classes.values()), len(required[mode]))
            self.assertRegex(source, rf'(?:if|elif) mode=="{mode}":\n(?:    [^\n]*\n)*?    minimum={floor}\n')
            def check(identities, table=required):
                exec(admission, {'DURABLE_BUDGET_REQUIRED': table, 'mode': mode, 'identities': identities})
            check(expected)
            exec(uniqueness, {'identities': list(expected)})
            with self.assertRaises(AssertionError):
                exec(uniqueness, {'identities': list(expected) + [required[mode][0]]})
            for missing in expected:
                with self.assertRaises(AssertionError):
                    check(expected - {missing})
                with self.assertRaises(AssertionError):
                    check(expected - {missing} | {('foreign.' + missing[0], missing[1])})
            with self.assertRaises(AssertionError):
                check(set())
            duplicated = dict(required); duplicated[mode] = required[mode] + [required[mode][0]]
            with self.assertRaises(AssertionError):
                check(expected, duplicated)
            with tempfile.TemporaryDirectory() as directory:
                fixture_root = Path(directory)
                for filename, original, _ in originals.values():
                    fixture = fixture_root / folder / filename
                    fixture.parent.mkdir(parents=True, exist_ok=True)
                    fixture.write_text(original, encoding='utf-8')
                scope = {'DURABLE_BUDGET_REQUIRED': required, 'mode': mode, 'identities': expected, 'root': fixture_root, 're': re}
                exec(complete, scope.copy())
                for filename, original, methods in originals.values():
                    fixture = fixture_root / folder / filename
                    dropped = re.sub(r'@Test\s+(?=fun\s+' + re.escape(methods[0]) + r'\b)', '', original, count=1)
                    self.assertNotEqual(original, dropped)
                    for changed in (original.replace(methods[0], 'changedSyntheticName'),
                                    original.replace(methods[0], methods[1]), dropped,
                                    original + '\n@Test fun unexpectedSyntheticRoot() {}\n'):
                        fixture.write_text(changed, encoding='utf-8')
                        with self.assertRaises(AssertionError):
                            exec(complete, scope.copy())
                    fixture.unlink()
                    with self.assertRaises(FileNotFoundError):
                        exec(complete, scope.copy())
                    fixture.write_text(original, encoding='utf-8')
        self.assertRegex(source, r'elif mode=="policy":\n(?:    [^\n]*\n)*?    minimum=31\n')
        self.assertRegex(source, r'elif mode=="identity":\n(?:    [^\n]*\n)*?    minimum=249\n')
        collector = ast.parse((root / 'tools/collect_public_emulator.py').read_text(encoding='utf-8'))
        declaration, = [node for node in collector.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == 'CLASS' for target in node.targets)]
        pattern = re.compile(ast.literal_eval(declaration.value.args[0]))
        for name in ('AdaptiveProbeStoreTest', 'AdaptiveAdmissionCoordinatorTest'):
            self.assertIsNotNone(pattern.fullmatch('io.syn443.android.' + name))
            self.assertIsNone(pattern.fullmatch('foreign.' + name))

    def test_durable_budget_four_decision_classes_need_complete_nonempty_ninety_percent_evidence(self):
        expected = {'io.syn443.decision.AdaptiveProbeBudget', 'io.syn443.decision.AdaptiveProbeBudget.Companion',
                    'io.syn443.decision.AdaptiveProbeBudget.Checkpoint', 'io.syn443.decision.AdaptiveProbeBudget.Entry'}
        self.assertEqual(expected, ADAPTIVE_BUDGET_CLASSES)
        self.assertFalse(expected & (IDENTITY_CLASSES | POLICY_CHECK_PLAN_CLASSES))
        def row(name, covered=9, missed=1, counter=True):
            vm = name.replace('io.syn443.decision.', 'io/syn443/decision/')
            for nested in ('Companion', 'Checkpoint', 'Entry'):
                vm = vm.replace('.' + nested, '$' + nested)
            body = f'<counter type="LINE" covered="{covered}" missed="{missed}"/>' if counter else ''
            return f'<class name="{vm}">{body}</class>'
        names = sorted(expected)
        rows = [row(name) for name in names]
        verify_classes(self.report('<report>' + ''.join(rows) + '</report>'), expected)
        for changed in names:
            for replacement in ('', row(changed, counter=False), row(changed, 8, 2), row(changed, 0, 0),
                                row(changed, -1, 10), row('foreign.' + changed)):
                contents = ''.join(replacement if name == changed else row(name) for name in names)
                with self.assertRaises(AssertionError):
                    verify_classes(self.report('<report>' + contents + '</report>'), expected)
        for contents in (rows + [rows[0]], [value.replace('</class>', '<counter type="LINE" covered="9" missed="1"/></class>') for value in rows]):
            with self.assertRaises(AssertionError):
                verify_classes(self.report('<report>' + ''.join(contents) + '</report>'), expected)
        tree = ast.parse((Path(__file__).resolve().parent / 'check_test_evidence.py').read_text(encoding='utf-8'))
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and
                 isinstance(node.func, ast.Name) and node.func.id == 'verify_classes' and node.args and
                 isinstance(node.args[-1], ast.Name) and node.args[-1].id == 'ADAPTIVE_BUDGET_CLASSES']
        self.assertEqual(1, len(calls))
        self.assertIn('core/decision/build/reports/jacoco/test/jacocoTestReport.xml', ast.unparse(calls[0]))


    def test_owner_transition_roots_bind_actual_unique_outcomes_and_complete_source_names(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == 'OWNER_TRANSITION_REQUIRED' for target in node.targets)]
        required = ast.literal_eval(declaration.value)
        self.assertEqual({'jvm', 'emulator'}, set(required))
        guard, = [node for node in tree.body if isinstance(node, ast.If) and
                  isinstance(node.test, ast.Compare) and any(isinstance(value, ast.Name) and value.id == 'OWNER_TRANSITION_REQUIRED'
                                                           for value in node.test.comparators)]
        unique, = [node for node in tree.body if isinstance(node, ast.Assert) and
                   isinstance(node.msg, ast.Constant) and node.msg.value == 'Duplicate actual test outcomes']
        uniqueness = compile(ast.fix_missing_locations(ast.Module(body=[unique], type_ignores=[])), '<owner-unique>', 'exec')
        admission = compile(ast.fix_missing_locations(ast.Module(body=guard.body[:3], type_ignores=[])), '<owner-admission>', 'exec')
        complete = compile(ast.fix_missing_locations(ast.Module(body=guard.body, type_ignores=[])), '<owner-source>', 'exec')
        for mode, floor, folder, owner, count in [
            ('jvm', 21, 'core/decision/src/test/kotlin/io/syn443/decision', 'io.syn443.decision.RouteHealthOwnerChangeTest', 3),
            ('emulator', 562, 'app/src/androidTest/kotlin/io/syn443/android', 'io.syn443.android.AdaptiveOwnerTransitionTest', 6),
        ]:
            path = root / folder / (owner.rsplit('.', 1)[1] + '.kt')
            original = path.read_text(encoding='utf-8')
            methods = re.findall(r'@Test\s+fun\s+(\w+)', original)
            expected = {(owner, name) for name in methods}
            self.assertEqual(count, len(methods)); self.assertEqual(count, len(set(methods)))
            self.assertEqual(expected, set(required[mode])); self.assertEqual(count, len(required[mode]))
            self.assertRegex(source, rf'(?:if|elif) mode=="{mode}":\n(?:    [^\n]*\n)*?    minimum={floor}\n')
            def check(identities, table=required):
                exec(admission, {'OWNER_TRANSITION_REQUIRED': table, 'mode': mode, 'identities': identities})
            check(expected)
            exec(uniqueness, {'identities': list(expected)})
            with self.assertRaises(AssertionError):
                exec(uniqueness, {'identities': list(expected) + [required[mode][0]]})
            for missing in expected:
                with self.assertRaises(AssertionError):
                    check(expected - {missing})
                with self.assertRaises(AssertionError):
                    check(expected - {missing} | {('foreign.' + missing[0], missing[1])})
            duplicated = dict(required); duplicated[mode] = required[mode] + [required[mode][0]]
            with self.assertRaises(AssertionError):
                check(expected, duplicated)
            with self.assertRaises(AssertionError):
                check(set())
            with tempfile.TemporaryDirectory() as directory:
                fixture_root = Path(directory)
                fixture = fixture_root / folder / path.name
                fixture.parent.mkdir(parents=True)
                fixture.write_text(original, encoding='utf-8')
                scope = {'OWNER_TRANSITION_REQUIRED': required, 'mode': mode, 'identities': expected, 'root': fixture_root, 're': re}
                exec(complete, scope.copy())
                dropped = re.sub(r'@Test\s+(?=fun\s+' + re.escape(methods[0]) + r'\b)', '', original, count=1)
                self.assertNotEqual(original, dropped)
                for changed in (original.replace(methods[0], 'renamedSyntheticOwnerCase'),
                                original.replace(methods[0], methods[1]), dropped,
                                original + '\n@Test fun unexpectedSyntheticOwnerCase() {}\n'):
                    fixture.write_text(changed, encoding='utf-8')
                    with self.assertRaises(AssertionError):
                        exec(complete, scope.copy())
        self.assertRegex(source, r'elif mode=="policy":\n(?:    [^\n]*\n)*?    minimum=31\n')
        self.assertRegex(source, r'elif mode=="identity":\n(?:    [^\n]*\n)*?    minimum=249\n')
        collector = ast.parse((root / 'tools/collect_public_emulator.py').read_text(encoding='utf-8'))
        declaration, = [node for node in collector.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == 'CLASS' for target in node.targets)]
        pattern = re.compile(ast.literal_eval(declaration.value.args[0]))
        self.assertIsNotNone(pattern.fullmatch('io.syn443.android.AdaptiveOwnerTransitionTest'))
        self.assertIsNone(pattern.fullmatch('foreign.AdaptiveOwnerTransitionTest'))

    def test_owner_health_memory_requires_real_complete_nonempty_ninety_percent_evidence(self):
        expected = {'io.syn443.decision.RouteHealthMemory'}
        self.assertEqual(expected, OWNER_HEALTH_CLASSES)
        self.assertFalse(expected & (IDENTITY_CLASSES | POLICY_CHECK_PLAN_CLASSES | ADAPTIVE_BUDGET_CLASSES))
        def row(name='io/syn443/decision/RouteHealthMemory', covered=9, missed=1, counter=True):
            body = f'<counter type="LINE" covered="{covered}" missed="{missed}"/>' if counter else ''
            return f'<class name="{name}">{body}</class>'
        valid = row()
        verify_classes(self.report('<report>' + valid + '</report>'), expected)
        invalid = ['', row(counter=False), row(covered=8, missed=2), row(covered=0, missed=0),
                   row(covered=-1, missed=10), row(name='foreign/RouteHealthMemory'), valid + valid,
                   valid.replace('</class>', '<counter type="LINE" covered="9" missed="1"/></class>')]
        for contents in invalid:
            with self.assertRaises(AssertionError):
                verify_classes(self.report('<report>' + contents + '</report>'), expected)
        tree = ast.parse((Path(__file__).resolve().parent / 'check_test_evidence.py').read_text(encoding='utf-8'))
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and
                 isinstance(node.func, ast.Name) and node.func.id == 'verify_classes' and node.args and
                 isinstance(node.args[-1], ast.Name) and node.args[-1].id == 'OWNER_HEALTH_CLASSES']
        self.assertEqual(1, len(calls))
        self.assertIn('core/decision/build/reports/jacoco/test/jacocoTestReport.xml', ast.unparse(calls[0]))


    def test_negative_path_continuity_roots_require_unique_outcomes_and_exact_source_owners(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == 'PATH_CONTINUITY_REQUIRED' for target in node.targets)]
        required = ast.literal_eval(declaration.value)
        self.assertEqual({'jvm', 'emulator'}, set(required))
        guard, = [node for node in tree.body if isinstance(node, ast.If) and
                  isinstance(node.test, ast.Compare) and any(isinstance(value, ast.Name) and value.id == 'PATH_CONTINUITY_REQUIRED'
                                                           for value in node.test.comparators)]
        unique, = [node for node in tree.body if isinstance(node, ast.Assert) and
                   isinstance(node.msg, ast.Constant) and node.msg.value == 'Duplicate actual test outcomes']
        uniqueness = compile(ast.fix_missing_locations(ast.Module(body=[unique], type_ignores=[])), '<continuity-unique>', 'exec')
        admission = compile(ast.fix_missing_locations(ast.Module(body=guard.body[:3], type_ignores=[])), '<continuity-admission>', 'exec')
        complete = compile(ast.fix_missing_locations(ast.Module(body=guard.body, type_ignores=[])), '<continuity-source>', 'exec')
        for mode, floor, folder, owner, count in [
            ('jvm', 21, 'core/decision/src/test/kotlin/io/syn443/decision', 'io.syn443.decision.RouteHealthContinuityTest', 5),
            ('emulator', 562, 'app/src/androidTest/kotlin/io/syn443/android', 'io.syn443.android.AdaptivePathContinuityTest', 10),
        ]:
            path = root / folder / (owner.rsplit('.', 1)[1] + '.kt')
            original = path.read_text(encoding='utf-8')
            methods = re.findall(r'@Test\s+fun\s+(\w+)', original)
            expected = {(owner, name) for name in methods}
            self.assertEqual(count, len(methods)); self.assertEqual(count, len(set(methods)))
            self.assertEqual(expected, set(required[mode])); self.assertEqual(count, len(required[mode]))
            self.assertRegex(source, rf'(?:if|elif) mode=="{mode}":\n(?:    [^\n]*\n)*?    minimum={floor}\n')
            def check(identities, table=required):
                exec(admission, {'PATH_CONTINUITY_REQUIRED': table, 'mode': mode, 'identities': identities})
            check(expected)
            exec(uniqueness, {'identities': list(expected)})
            with self.assertRaises(AssertionError):
                exec(uniqueness, {'identities': list(expected) + [required[mode][0]]})
            for missing in expected:
                with self.assertRaises(AssertionError):
                    check(expected - {missing})
                with self.assertRaises(AssertionError):
                    check(expected - {missing} | {('foreign.' + missing[0], missing[1])})
            duplicated = dict(required); duplicated[mode] = required[mode] + [required[mode][0]]
            with self.assertRaises(AssertionError):
                check(expected, duplicated)
            with self.assertRaises(AssertionError):
                check(set())
            with tempfile.TemporaryDirectory() as directory:
                fixture_root = Path(directory)
                fixture = fixture_root / folder / path.name
                fixture.parent.mkdir(parents=True)
                fixture.write_text(original, encoding='utf-8')
                scope = {'PATH_CONTINUITY_REQUIRED': required, 'mode': mode, 'identities': expected, 'root': fixture_root, 're': re}
                exec(complete, scope.copy())
                dropped = re.sub(r'@Test\s+(?=fun\s+' + re.escape(methods[0]) + r'\b)', '', original, count=1)
                self.assertNotEqual(original, dropped)
                for changed in (original.replace(methods[0], 'renamedSyntheticContinuityCase'),
                                original.replace(methods[0], methods[1]), dropped,
                                original + '\n@Test fun unexpectedSyntheticContinuityCase() {}\n'):
                    fixture.write_text(changed, encoding='utf-8')
                    with self.assertRaises(AssertionError):
                        exec(complete, scope.copy())
                fixture.unlink()
                with self.assertRaises(FileNotFoundError):
                    exec(complete, scope.copy())
        self.assertRegex(source, r'elif mode=="recovery":\n(?:    [^\n]*\n)*?    minimum=15\n')
        self.assertRegex(source, r'elif mode=="policy":\n(?:    [^\n]*\n)*?    minimum=31\n')
        self.assertRegex(source, r'elif mode=="identity":\n(?:    [^\n]*\n)*?    minimum=249\n')
        collector = ast.parse((root / 'tools/collect_public_emulator.py').read_text(encoding='utf-8'))
        declaration, = [node for node in collector.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == 'CLASS' for target in node.targets)]
        pattern = re.compile(ast.literal_eval(declaration.value.args[0]))
        self.assertIsNotNone(pattern.fullmatch('io.syn443.android.AdaptivePathContinuityTest'))
        self.assertIsNone(pattern.fullmatch('foreign.AdaptivePathContinuityTest'))

    def test_support_bundle_outcomes_are_source_bound_and_never_satisfied_by_missing_roots(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        names = {'SUPPORT_BUNDLE_REQUIRED', 'SUPPORT_BUNDLE_EXTERNAL_REQUIRED'}
        assignments = [node for node in tree.body if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id in names for target in node.targets)]
        self.assertEqual(2, len(assignments))
        values = {node.targets[0].id: ast.literal_eval(node.value) for node in assignments}
        required = values['SUPPORT_BUNDLE_REQUIRED']
        self.assertEqual([8,11,12,8,6,2,1,2], [len(methods) for methods in required.values()])
        self.assertTrue(any('directLogResponseAndEveryArchivedEntryOmitPrivateTransportAndCrashText' in methods
                            for methods in required.values()))
        all_cases = {(owner, name) for owner, methods in required.items() for name in methods}
        all_cases.add(values['SUPPORT_BUNDLE_EXTERNAL_REQUIRED'])
        self.assertEqual(51, len(all_cases))
        block, = [node for node in tree.body if isinstance(node, ast.If) and
                  any(isinstance(child, ast.Name) and child.id == 'SUPPORT_BUNDLE_REQUIRED' for child in ast.walk(node))]
        self.assertIsInstance(block, ast.If)
        complete = compile(ast.Module(body=assignments+[block], type_ignores=[]), '<support-gate>', 'exec')
        scope = {'root':root, 'mode':'emulator', 'identities':list(all_cases), 're':re}
        exec(complete, scope.copy())
        for missing in all_cases:
            with self.assertRaises(AssertionError):
                exec(complete, {**scope, 'identities':list(all_cases-{missing})})
        self.assertRegex(source, r'elif mode=="emulator":\n(?:    [^\n]*\n)*?    minimum=562\n')

    def test_registered_transfer_requires_every_journal_recovery_case(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        guard, = [node for node in ast.parse(source).body if isinstance(node, ast.If) and any(
            isinstance(child, ast.Name) and child.id == 'realm_journal' for child in ast.walk(node))]
        gate = compile(ast.Module(body=[guard], type_ignores=[]), '<registered-transfer-gate>', 'exec')
        tests = root / 'app/src/androidTest/kotlin/io/syn443/android'
        cases = set()
        for suite in ('RealmLoginJournalTest',):
            code = (tests / (suite + '.kt')).read_text(encoding='utf-8')
            cases.update(('io.syn443.android.' + suite, name)
                         for name in re.findall(r'@Test\s+fun\s+(\w+)', code))
        self.assertEqual(len(cases), 5)
        scope = {'mode': 'emulator', 'identities': list(cases)}
        exec(gate, scope)
        self.assertEqual(scope['realm_journal'], cases)
        for missing in cases:
            with self.assertRaises(AssertionError):
                exec(gate, {'mode': 'emulator', 'identities': list((cases - {missing}) | {('other', missing[1])})})

    def test_overlay_erasure_requires_each_owner_bound_retry(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        declared, guard = [node for node in ast.parse(source).body
                           if isinstance(node, (ast.Assign, ast.If)) and
                           any(isinstance(c, ast.Name) and c.id == 'OVERLAY_ERASURE_REQUIRED'
                               for c in ast.walk(node))]
        required = list(ast.literal_eval(declared.value))
        self.assertEqual(len(required), 5)
        file = root / 'app/src/androidTest/kotlin/io/syn443/android/LoginControllerTest.kt'
        methods = re.findall(r'@Test\s+fun\s+(\w+)\s*\(', file.read_text(encoding='utf-8'))
        gate = compile(ast.Module(body=[declared, guard], type_ignores=[]), '<overlay-erasure>', 'exec')
        full = required + [('existing', 'baseline')]
        scope = {'minimum': 1, 'mode': 'emulator', 'identities': full}
        exec(gate, scope)
        self.assertEqual(scope['minimum'], len(full))
        for i, (owner, method) in enumerate(required):
            self.assertEqual(owner, 'io.syn443.android.LoginControllerTest')
            self.assertEqual(methods.count(method), 1)
            for bad in (required, full[:i] + full[i + 1:], full + [(owner, method)],
                        full[:i] + [('other', method)] + full[i + 1:]):
                with self.subTest(method=method, records=bad), self.assertRaises(AssertionError):
                    exec(gate, {'mode': 'emulator', 'minimum': 1, 'identities': bad})

    def test_subscription_expiry_requires_each_exact_result_and_source(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        declared, guard = [n for n in tree.body if isinstance(n, (ast.Assign, ast.If))
                           and any(isinstance(c, ast.Name) and c.id == 'SUBSCRIPTION_EXPIRY_REQUIRED'
                                   for c in ast.walk(n))]
        required = ast.literal_eval(declared.value)
        self.assertEqual({'policy': 5, 'identity': 2, 'emulator': 9}, {k: len(v) for k, v in required.items()})
        gate = compile(ast.Module(body=[declared, guard], type_ignores=[]), '<subscription-expiry>', 'exec')
        for mode, keys in required.items():
            src = 'app/src/androidTest/kotlin' if mode == 'emulator' else f'core/{mode}/src/test/kotlin'
            for owner, method in keys:
                code = (root / src / (owner.replace('.', '/') + '.kt')).read_text(encoding='utf-8')
                self.assertEqual(1, re.findall(r'@Test\s+fun\s+(\w+)\s*\(', code).count(method))
            full = list(keys) + [('example', 'prior')]
            scope = {'mode': mode, 'minimum': 1, 'identities': full}
            exec(gate, scope)
            self.assertEqual(scope['minimum'], len(full))
            for bad in [keys, *[full[:i] + [('other', key[1])] + full[i + 1:] for i, key in enumerate(keys)]]:
                with self.assertRaises(AssertionError):
                    exec(gate, {'mode': mode, 'minimum': 1, 'identities': bad})

    def test_expressive_controls_require_exact_class_and_method_for_each_screen(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        guard, = [node for node in ast.parse(source).body if isinstance(node, ast.If) and any(
            isinstance(child, ast.Name) and child.id == 'expressive_controls' for child in ast.walk(node))]
        gate = compile(ast.Module(body=[guard], type_ignores=[]), '<expressive-gate>', 'exec')
        tests = root / 'app/src/androidTest/kotlin/io/syn443/android'
        cases = set()
        for suite in ('ExpressiveNavigationTest', 'MobileDestinationsTest',
                      'HomeDestinationRoundTripTest', 'AccountNavigationTest',
                      'AccountLifecycleTest', 'AccountStatusUpdatesTest'):
            code = (tests / (suite + '.kt')).read_text(encoding='utf-8')
            cases.update(('io.syn443.android.' + suite, name)
                         for name in re.findall(r'@Test\s+fun\s+(\w+)', code))
        self.assertEqual(len(cases), 22)
        scope = {'mode': 'emulator', 'identities': list(cases)}
        exec(gate, scope)
        self.assertEqual(scope['expressive_controls'], cases)
        for missing in cases:
            with self.assertRaises(AssertionError):
                exec(gate, {'mode': 'emulator', 'identities': list((cases - {missing}) | {('other', missing[1])})})

    def test_large_text_gate_preserves_existing_floor_and_requires_every_scoped_outcome(self):
        root = Path(__file__).resolve().parent.parent
        tree = ast.parse((root / 'tools/check_test_evidence.py').read_text(encoding='utf-8'))
        guard, = [node for node in tree.body if isinstance(node, ast.If) and any(
            isinstance(child, ast.Name) and child.id == 'large_text' for child in ast.walk(node))]
        gate = compile(ast.Module(body=[guard], type_ignores=[]), '<large-text-evidence>', 'exec')
        owner = 'io.syn443.android.LargeTextViewportTest'
        source = root / 'app/src/androidTest/kotlin/io/syn443/android/LargeTextViewportTest.kt'
        methods = re.findall(r'@Test\s+fun\s+(\w+)', source.read_text(encoding='utf-8'))
        self.assertEqual(7, len(set(methods)))
        required = {(owner, name) for name in methods}
        baseline = {('io.syn443.android.Existing', f'case{i}') for i in range(562)}

        def check(identities):
            scope = {'root': root, 'mode': 'emulator', 're': re, 'minimum': 562, 'identities': identities}
            exec(gate, scope)
            self.assertEqual(len(baseline) + len(required), scope['minimum'])

        check(baseline | required)
        for missing in required:
            with self.assertRaises(AssertionError):
                check(baseline | (required - {missing}) | {('foreign.' + owner, missing[1])})
        with self.assertRaises(AssertionError):
            check((baseline - {('io.syn443.android.Existing', 'case0')}) | required)

    def test_packaged_proxy_chain_requires_both_android_outcomes(self):
        root = Path(__file__).resolve().parent.parent
        tree = ast.parse((root / 'tools/check_test_evidence.py').read_text(encoding='utf-8'))
        name = 'PACKAGED_CHAIN_REQUIRED'
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(t, ast.Name) and t.id == name for t in node.targets)]
        block, = [node for node in tree.body if isinstance(node, ast.If) and
                  any(isinstance(t, ast.Name) and t.id == name for t in ast.walk(node))]
        cases = ast.literal_eval(declaration.value)
        cases_from_source = re.findall(r'@Test\s+fun\s+(\w+)', (root /
            'app/src/androidTest/kotlin/io/syn443/android/PackagedProxyChainTest.kt').read_text(encoding='utf-8'))
        self.assertEqual(cases, {('io.syn443.android.PackagedProxyChainTest', method) for method in cases_from_source})
        self.assertEqual(len(cases), 5)
        gate = compile(ast.Module(body=[declaration, block], type_ignores=[]), '<packaged-chain>', 'exec')
        projection = ('io.syn443.android.RouteSnapshotTest', 'currentFailedProbeOnlyShowsKnownCauseForItsStage')
        display = ('io.syn443.android.RouteFailureLabelTest', 'routeScreenExplainsEachFailureAndClearsItAfterRecovery')
        renewal = ('io.syn443.android.LoginControllerTest', 'foregroundPollRenewsExpiredCommittedPolicyWithoutStartingVpnOrChangingIdentity')
        outcomes = cases | {projection, display, renewal}
        exec(gate, {'mode':'emulator', 'identities':outcomes})
        for case in outcomes:
            with self.assertRaises(AssertionError):
                exec(gate, {'mode':'emulator', 'identities':outcomes - {case} | {('other', case[1])}})

    def test_local_subscription_journal_requires_each_actual_outcome_and_exact_sources(self):
        from unittest.mock import patch
        from run_packaged_instrumentation import source_inventory

        root = Path(__file__).resolve().parent.parent
        tree = ast.parse((root / 'tools/check_test_evidence.py').read_text(encoding='utf-8'))
        guard, = [node for node in tree.body if isinstance(node, ast.If) and any(
            isinstance(child, ast.Name) and child.id == 'local_route_tests' for child in ast.walk(node))]
        gate = compile(ast.Module(body=[guard], type_ignores=[]), '<local-subscription-journal-gate>', 'exec')
        observed = source_inventory(root)
        owner = 'io.syn443.android.LocalSubscriptionJournalTest'
        methods = {name for classname, name in observed if classname == owner}
        self.assertEqual(56, len(methods))
        self.assertIn('committedJournalChangesNotifyOnlyThePrivateSubscriptionUri', methods)
        self.assertIn('interruptedDailyReadShowsTheInheritedDeadlineAfterReboot', methods)
        self.assertIn('unrelatedReplacementsRetireOldTimersWithoutDiscardingRestrictions', methods)
        self.assertIn('damagedJournalAllowsOfflineReplacementButNeverARead', methods)
        self.assertIn('directAdmissionSurvivesReimportWithoutCarryingOverAddresses', methods)
        self.assertIn('revokedReaderSurvivesReimportInBothSourceModes', methods)
        self.assertIn('legacyReplacementIsIdempotentAndPreservesCurrentProjection', methods)
        self.assertIn('readerAndProviderRestrictionsFollowTheirOwnIdentity', methods)
        self.assertIn('movedProviderKeepsDailyPauseAcrossReplacementAndReboot', methods)
        self.assertIn('reimportedLimitsRequireFreshPanelRenewalWithoutOldAddresses', methods)
        self.assertIn('currentBootDispatchSupersedesElapsedLegacyAndRebootedAttempts', methods)
        self.assertIn('sameBootIntervalsFollowElapsedAcrossWallJumpsAndProcessRestarts', methods)
        self.assertIn('interruptedDirectRefreshAndRollbackCompletionKeepModeSpecificDeadlines', methods)
        self.assertIn('legacyAndRebootedAttemptsUseWallWhileNewFailuresUseElapsed', methods)
        self.assertIn('responseTimePrecedesDecoderContentionAndCancellationClearsTheBody', methods)
        self.assertIn('delayedJournalCommitSeparatesResponseTimeFromSiblingMaintenance', methods)
        self.assertIn('countersNeverAuthorizeAccessAndOnlyBelongToTheirMeasuredSource', methods)
        self.assertIn('providerSamplesExpireOnEitherClockWithoutLosingAConfirmedAddress', methods)
        self.assertIn('dispatchedReadKeepsItsIntervalAcrossProcessDeathAndSiblings', methods)
        workers = 'io.syn443.android.LocalSubscriptionWorkTest'
        work_methods = {name for classname, name in observed if classname == workers}
        self.assertEqual(12, len(work_methods))
        self.assertIn('manualReadNeverQueuesBehindPeriodicWorkOrChangesAnotherSlot', work_methods)
        self.assertIn('delayedSourceCannotBlockItsSiblingOrExceedTwoActiveSlots', work_methods)
        controls = 'io.syn443.android.LocalSubscriptionControlsTest'
        ui_methods = {name for classname, name in observed if classname == controls}
        self.assertEqual(13, len(ui_methods))
        self.assertIn('backgroundRevocationWakesIdleSubscriptionsOnlyWhileVisible', ui_methods)
        self.assertIn('subscriptionCommitDuringFirstReadCannotLeaveAStaleStatus', ui_methods)
        preview = 'io.syn443.android.LocalSubscriptionPreviewTest'
        previews = {name for classname, name in observed if classname == preview}
        self.assertEqual({
            'twoSourcesCoverOnlyDistinctVlessExits',
            'partialCoverageAndSourceCountsFitANarrowPreview',
            'missingOrInconsistentMetadataNeverClaimsCoverage',
        }, previews)
        self.assertIn('shortManualReplyRestartsStatusReadsForTheRequestedSlot', ui_methods)
        self.assertIn('idleSubscriptionExpiryReadsOnlyTheNearestDeadlineAndSurvivesClockChanges', ui_methods)
        self.assertIn('providerUsageShowsOnlyFreshConsistentSubscriptionAmounts', ui_methods)
        self.assertIn('manualRefreshTargetsOneEligibleSourceWithoutEditingThePlan', ui_methods)
        self.assertIn('separatesLastAttemptFromSuccessAndShowsEffectiveLimits', ui_methods)
        self.assertTrue({'overlappingReadsRemainScopedUntilTheirOwnSlotIsRetired',
                         'movedSourceCannotOverlapByReaderOrProviderDuringRetirement',
                         'timingAndLimitEvidenceStaysWithTheCorrectSource',
                         'activeVpnAddressesFollowEachSourceAndOnlyItsEffectiveServers',
                         'siblingAndLegacyAttemptsRetireOnlyElapsedCopies',
                         'changedModeFollowsRenewalWithoutClearingActiveRestrictions',
                         'observedExpirySurvivesRollbackAndColdStartForEveryReadPath',
                         'panelRenewalRejectsRollbackAcrossScheduledReadsAndRestarts',
                         'stalePanelSuccessCannotClearNewerSpentQuota',
                         'repeatedExplicitDeadlineRejectsOlderRenewals'} <= methods)

        def verify(sources, outcomes):
            with patch('run_packaged_instrumentation.source_inventory', return_value=sources):
                exec(gate, {'mode': 'emulator', 'root': root, 'identities': outcomes, 'print': lambda *_: None})

        verify(observed, observed)
        checked = {(owner, m) for m in methods} | {(controls, m) for m in ui_methods}
        checked.update((preview, m) for m in previews)
        for target, method in sorted(checked | {(workers, m) for m in work_methods}):
            missing = observed - {(target, method)}
            with self.assertRaises(AssertionError):
                verify(observed, missing)
            with self.assertRaises(AssertionError):
                verify(observed, missing | {('foreign.' + target, method)})
            with self.assertRaises(AssertionError):
                verify(missing, observed)

    def test_netbird_report_roots_require_each_actual_outcome_and_exact_sources(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / 'tools/check_test_evidence.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        declaration, = [node for node in tree.body if isinstance(node, ast.Assign) and
                        any(isinstance(target, ast.Name) and target.id == 'OVERLAY_REPORT_REQUIRED' for target in node.targets)]
        required = ast.literal_eval(declaration.value)
        expected = {(owner, name) for owner, names in required.items() for name in names}
        self.assertEqual(41, len(expected))
        self.assertTrue({'newNetworkReplacesOnlyRetiredPeerPage', 'newNetworkReplacesOnlyRetiredDiagnosticPage'}
                        <= required['io.syn443.android.NetBirdViewBridgeTest'])
        self.assertEqual({'io.syn443.android.NetBirdProbeEvidenceTest': 6,
                          'io.syn443.android.NetBirdReportTest': 13, 'io.syn443.android.NetBirdPagingUiTest': 9,
                          'io.syn443.android.HandoverContentionTest': 1, 'io.syn443.android.PeerStartGateTest': 7,
                          'io.syn443.android.NetBirdViewBridgeTest': 5}, {owner: len(names) for owner, names in required.items()})
        guard, = [node for node in tree.body if isinstance(node, ast.If) and node.lineno > declaration.lineno and
                  any(isinstance(child, ast.Name) and child.id == 'OVERLAY_REPORT_REQUIRED' for child in ast.walk(node))]
        compiled = compile(ast.fix_missing_locations(ast.Module(body=guard.body, type_ignores=[])), '<overlay-report-source-gate>', 'exec')
        scope = {'OVERLAY_REPORT_REQUIRED': required, 'mode': 'emulator', 'identities': expected, 'root': root, 're': re}
        exec(compiled, scope.copy())
        for missing in expected:
            with self.assertRaises(AssertionError):
                exec(compiled, dict(scope, identities=expected - {missing}))
            with self.assertRaises(AssertionError):
                exec(compiled, dict(scope, identities=expected - {missing} | {('foreign.' + missing[0], missing[1])}))
        with tempfile.TemporaryDirectory() as temporary:
            fixture_root = Path(temporary)
            folder = Path('app/src/androidTest/kotlin/io/syn443/android')
            for owner in required:
                path = folder / (owner.rsplit('.', 1)[1] + '.kt')
                destination = fixture_root / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text((root / path).read_text(encoding='utf-8'), encoding='utf-8')
            scope['root'] = fixture_root
            exec(compiled, scope.copy())
            for owner, names in required.items():
                path = fixture_root / folder / (owner.rsplit('.', 1)[1] + '.kt')
                original = path.read_text(encoding='utf-8')
                name = sorted(names)[0]
                dropped = re.sub(r'@Test\s+(?=fun\s+' + re.escape(name) + r'\b)', '', original, count=1)
                self.assertNotEqual(original, dropped)
                for altered in (original.replace(name, 'substitutedReportRoot'), dropped,
                                original + '\n@Test fun extraReportRoot() {}\n'):
                    path.write_text(altered, encoding='utf-8')
                    with self.assertRaises(AssertionError):
                        exec(compiled, scope.copy())
                path.write_text(original, encoding='utf-8')
        self.assertRegex(source, r'elif mode=="emulator":\n(?:    [^\n]*\n)*?    minimum=562\n')

    def test_assigned_route_permit_gate_requires_exact_source_and_each_actual_outcome(self):
        root = Path(__file__).resolve().parent.parent
        tree = ast.parse((root / 'tools/check_test_evidence.py').read_text(encoding='utf-8'))
        name = 'ASSIGNED_ROUTE_PERMIT_REQUIRED'
        declaration, = [n for n in tree.body if isinstance(n, ast.Assign) and
                        any(isinstance(t, ast.Name) and t.id == name for t in n.targets)]
        block, = [n for n in tree.body if isinstance(n, ast.If) and any(
            isinstance(t, ast.Name) and t.id == name for t in ast.walk(n))]
        required = ast.literal_eval(declaration.value)
        self.assertEqual(7, len(required))
        # Report coverage is checked separately by the final two gate statements.
        admission = ast.If(test=block.test, body=block.body[:-2], orelse=[])
        code = compile(ast.fix_missing_locations(ast.Module(body=[declaration, admission], type_ignores=[])), '<assigned-route-permit>', 'exec')
        owner = 'io.syn443.policy.AssignedRouteDiagnosticPermitTest'
        identities = {(owner, method) for method in required}
        scope = {'mode': 'policy', 'root': root, 're': re, 'identities': identities}
        exec(code, scope)
        for missing in identities:
            with self.assertRaises(AssertionError):
                exec(code, {**scope, 'identities': identities - {missing} | {('foreign.' + owner, missing[1])}})
        path = Path('core/policy/src/test/kotlin/io/syn443/policy/AssignedRouteDiagnosticPermitTest.kt')
        original = (root / path).read_text(encoding='utf-8')
        method = sorted(required)[0]
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            (fixture / path).parent.mkdir(parents=True)
            for changed in (original.replace(method, 'renamedPermitCase'),
                            re.sub(r'@Test\s+(?=fun\s+' + re.escape(method) + r'\b)', '', original, count=1),
                            original + '\n@Test fun ' + method + '() {}\n'):
                (fixture / path).write_text(changed, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    exec(code, {**scope, 'root': fixture})
