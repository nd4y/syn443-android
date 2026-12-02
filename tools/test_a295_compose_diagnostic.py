import copy
import contextlib
import io
import json
import os
import re
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

import a295_compose_diagnostic as diagnostic
from ci_input_artifacts import validate_artifact


class FixedComposeDiagnosticTest(unittest.TestCase):
    def suite(self):
        suite = ET.Element("testsuite", tests=str(len(diagnostic.METHODS)))
        for method in diagnostic.METHODS:
            ET.SubElement(suite, "testcase", classname=diagnostic.CLASS, name=method)
        return suite

    def producer(self):
        return ({"id": diagnostic.RUN, "head_sha": diagnostic.SOURCE, "run_attempt": 1,
                 "path": ".github/workflows/ci.yml", "event": "pull_request",
                 "head_repository": {"full_name": diagnostic.REPOSITORY}},
                {"id": diagnostic.PRODUCER, "run_id": diagnostic.RUN, "head_sha": diagnostic.SOURCE,
                 "name": "jvm-and-apk", "status": "completed", "conclusion": "success",
                 "started_at": "2026-12-02T05:00:00Z", "completed_at": "2026-12-02T06:00:00Z"})

    def test_exact_successful_producer_is_required_without_requiring_the_failed_suite_to_pass(self):
        run, job = self.producer()
        diagnostic.validate_producer({**run, "conclusion": "failure"}, job)
        for changes in ({"head_sha": "a" * 40}, {"run_attempt": 2}, {"id": diagnostic.RUN + 1},
                        {"event": "workflow_dispatch"}, {"path": "other.yml"},
                        {"head_repository": {"full_name": "other/repository"}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                diagnostic.validate_producer({**run, **changes}, job)
        for changes in ({"id": diagnostic.PRODUCER + 1}, {"run_id": diagnostic.RUN + 1},
                        {"head_sha": "b" * 40}, {"status": "in_progress"}, {"conclusion": "failure"},
                        {"name": "other"}, {"completed_at": None}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                diagnostic.validate_producer(run, {**job, **changes})

    def test_fixed_artifact_digest_and_producer_window_reject_substitution(self):
        _, job = self.producer()
        for expected in (diagnostic.APK, diagnostic.MANIFEST):
            number, name, digest = expected
            item = {"id": number, "name": name, "digest": "sha256:" + digest, "expired": False,
                    "workflow_run": {"id": diagnostic.RUN, "head_sha": diagnostic.SOURCE},
                    "created_at": "2026-12-02T05:30:00Z"}
            diagnostic.validate_input(item, expected, job, validate_artifact)
            for changes in ({"id": number + 1}, {"name": "other"}, {"digest": "sha256:" + "e" * 64},
                            {"expired": True}, {"created_at": "2026-12-02T04:59:59Z"},
                            {"created_at": "2026-12-02T06:00:01Z"},
                            {"workflow_run": {"id": diagnostic.RUN, "head_sha": "c" * 40}}):
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    diagnostic.validate_input({**item, **changes}, expected, job, validate_artifact)

    def test_only_exact_first_push_can_reach_the_disposable_diagnostic(self):
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": diagnostic.REPOSITORY,
               "GITHUB_EVENT_NAME": "push", "GITHUB_REF": diagnostic.BRANCH,
               "GITHUB_SHA": "a" * 40, "GITHUB_RUN_ATTEMPT": "1"}
        diagnostic.hosted_scope(env)
        for changes in ({"GITHUB_ACTIONS": "false"}, {"GITHUB_REPOSITORY": "other/repository"},
                        {"GITHUB_EVENT_NAME": "pull_request"}, {"GITHUB_REF": "refs/heads/main"},
                        {"GITHUB_SHA": "invalid"}, {"GITHUB_RUN_ATTEMPT": "2"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                diagnostic.hosted_scope({**env, **changes})
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "once"
            diagnostic.reserve_execution(path)
            with self.assertRaises(FileExistsError):
                diagnostic.reserve_execution(path)

    def test_exact_ordered_class_rejects_missing_duplicate_foreign_and_unsuccessful_outcomes(self):
        suite = self.suite()
        self.assertEqual(diagnostic.validate_case(suite), "pass")
        for index in range(6):
            for tag in ("failure", "error", "skipped"):
                failed = copy.deepcopy(suite)
                ET.SubElement(failed[index], tag)
                self.assertEqual(diagnostic.validate_case(failed), "unsuccessful")
        invalid = [ET.Element("testsuite", tests="0"), copy.deepcopy(suite), copy.deepcopy(suite), copy.deepcopy(suite)]
        invalid[1].append(copy.deepcopy(suite[0]))
        invalid[2][0].set("name", "anotherTest")
        invalid[3][0].set("classname", "io.syn443.android.AnotherTest")
        for item in invalid:
            with self.assertRaises(ValueError):
                diagnostic.validate_case(item)
        command = diagnostic.execution_command()
        self.assertEqual(command.count("class"), 1)
        self.assertEqual(command[command.index("class") + 1], diagnostic.CLASS)
        self.assertNotIn("fixturePort", command)
        self.assertNotIn("physicalWifiFixture", command)

    def test_order_is_the_original_six_and_cannot_be_repaired_or_partially_accepted(self):
        self.assertEqual(len(diagnostic.METHODS), 6)
        self.assertEqual(len(set(diagnostic.METHODS)), 6)
        source = (Path(__file__).resolve().parents[1] /
                  "app/src/androidTest/kotlin/io/syn443/android/DiagnosticBundleUiTest.kt").read_text()
        self.assertEqual(set(re.findall(r"@Test\s+fun\s+(\w+)", source)), set(diagnostic.METHODS))
        for indexes in ([1, 0, 2, 3, 4, 5], [0, 1, 2, 4, 3, 5], [0, 1, 2, 3, 4],
                        [0, 1, 2, 3, 4, 4], [0, 1, 2, 3, 4, 5, 5]):
            original = self.suite()
            changed = ET.Element("testsuite", tests=str(len(indexes)))
            changed.extend(copy.deepcopy(original[i]) for i in indexes)
            with self.subTest(indexes=indexes), self.assertRaises(ValueError):
                diagnostic.validate_case(changed)
        report = diagnostic.report("pass", {"readable": True, "observed": False,
                                             "slotGapDuringActivityDestroy": False})
        self.assertEqual(report["schemaVersion"], 2)
        self.assertEqual(report["scope"], "whole-class")
        self.assertEqual(report["methods"], list(diagnostic.METHODS))
        self.assertEqual(report["expectedTests"], 6)
        self.assertEqual(report["passedTests"], 6)
        self.assertEqual(report["originalGate"], "unchanged-failure")
        self.assertNotIn("method", report)

    def test_crash_output_is_a_closed_boolean_projection_and_never_logs_raw_data(self):
        raw = (b"synthetic-private-value\njava.lang.ArrayIndexOutOfBoundsException "
               b"androidx.compose.runtime.composer.gapbuffer.SlotWriter.moveSlotGapTo "
               b"android.app.ActivityThread.performDestroyActivity")
        with patch.object(diagnostic, "checked", return_value=raw):
            crash = diagnostic.closed_crash()
        self.assertEqual(crash, {"readable": True, "observed": True, "slotGapDuringActivityDestroy": True})
        result = diagnostic.report("process_crashed", crash)
        self.assertNotIn("synthetic-private-value", json.dumps(result))
        self.assertEqual(result["passedTests"], 0)
        self.assertEqual(result["originalGate"], "unchanged-failure")
        self.assertTrue(result["diagnosticOnly"])
        with patch.object(diagnostic, "checked", return_value=b"unknown private text"):
            self.assertEqual(diagnostic.closed_crash(), {"readable": True, "observed": True, "slotGapDuringActivityDestroy": False})
        with patch.object(diagnostic, "checked", side_effect=ValueError("synthetic-private-value")):
            self.assertEqual(diagnostic.closed_crash(), {"readable": False, "observed": False, "slotGapDuringActivityDestroy": False})
        with self.assertRaises(ValueError):
            diagnostic.report("unknown private text")
        with self.assertRaises(ValueError):
            diagnostic.report("process_crashed", {"observed": True, "raw": "private"})

    def test_actual_fixed_dispatch_keeps_parser_output_private_and_never_retries(self):
        suite = self.suite()
        class Interrupted(ValueError):
            pass
        def parse(_):
            print("synthetic-private-value")
            return suite
        runner = types.SimpleNamespace(APKS=[], parse_run=parse, InstrumentationInterrupted=Interrupted)
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"RUNNER_TEMP": temp, "SYN443_CI_AVD": "syn443-ci"}), \
                patch.object(diagnostic, "original_modules", return_value=(None, None, runner)), \
                patch.object(diagnostic, "verify_payload"), \
                patch.object(diagnostic, "checked", side_effect=[b"emulator-5554\n", b"syn443-ci\nOK\n", b"35\n", b"", b"original result"]) as command, \
                patch.object(diagnostic, "closed_crash", return_value={"readable": True, "observed": False, "slotGapDuringActivityDestroy": False}):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                outcome, _ = diagnostic.run_once()
            self.assertEqual(outcome, "pass")
            self.assertEqual(output.getvalue(), "")
            self.assertEqual(sum(call.args[0] == diagnostic.execution_command() for call in command.call_args_list), 1)

    def test_actual_misordered_class_result_is_invalid_without_a_second_dispatch(self):
        suite = self.suite()
        first = suite[0]
        suite.remove(first)
        suite.append(first)
        runner = types.SimpleNamespace(APKS=[], parse_run=lambda _: suite, InstrumentationInterrupted=ValueError)
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"RUNNER_TEMP": temp, "SYN443_CI_AVD": "syn443-ci"}), \
                patch.object(diagnostic, "original_modules", return_value=(None, None, runner)), \
                patch.object(diagnostic, "verify_payload"), \
                patch.object(diagnostic, "checked", side_effect=[b"emulator-5554\n", b"syn443-ci\nOK\n", b"35\n", b"", b"original result"]) as command, \
                patch.object(diagnostic, "closed_crash", return_value={"readable": True, "observed": False, "slotGapDuringActivityDestroy": False}):
            outcome, _ = diagnostic.run_once()
            self.assertEqual(outcome, "invalid_result")
            self.assertEqual(sum(call.args[0] == diagnostic.execution_command() for call in command.call_args_list), 1)
            self.assertEqual(diagnostic.report(outcome)["passedTests"], 0)

    def test_post_result_crash_cannot_be_reported_as_a_passing_test(self):
        suite = self.suite()
        runner = types.SimpleNamespace(APKS=[], parse_run=lambda _: suite, InstrumentationInterrupted=ValueError)
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"RUNNER_TEMP": temp, "SYN443_CI_AVD": "syn443-ci"}), \
                patch.object(diagnostic, "original_modules", return_value=(None, None, runner)), \
                patch.object(diagnostic, "verify_payload"), \
                patch.object(diagnostic, "checked", side_effect=[b"emulator-5554\n", b"syn443-ci\nOK\n", b"35\n", b"", b"original result"]), \
                patch.object(diagnostic, "closed_crash", return_value={"readable": True, "observed": True, "slotGapDuringActivityDestroy": True}):
            outcome, _ = diagnostic.run_once()
            self.assertEqual(outcome, "process_crashed")

    def test_unreadable_crash_buffer_cannot_authorize_success_after_a_passing_xml(self):
        suite = self.suite()
        runner = types.SimpleNamespace(APKS=[], parse_run=lambda _: suite, InstrumentationInterrupted=ValueError)
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"RUNNER_TEMP": temp, "SYN443_CI_AVD": "syn443-ci"}), \
                patch.object(diagnostic, "original_modules", return_value=(None, None, runner)), \
                patch.object(diagnostic, "verify_payload"), \
                patch.object(diagnostic, "checked", side_effect=[b"emulator-5554\n", b"syn443-ci\nOK\n", b"35\n", b"", b"original result"]), \
                patch.object(diagnostic, "closed_crash", return_value={"readable": False, "observed": False, "slotGapDuringActivityDestroy": False}):
            outcome, crash = diagnostic.run_once()
            self.assertEqual(outcome, "invalid_result")
            self.assertFalse(crash["readable"])
            self.assertEqual(diagnostic.report(outcome, crash)["passedTests"], 0)

    def test_isolated_workflow_has_no_dispatch_inputs_release_override_or_mutating_permissions(self):
        text = (Path(__file__).resolve().parents[1] / ".github/workflows/a295-compose-diagnostic.yml").read_text()
        for forbidden in ("workflow_dispatch:", "pull_request:", "${{ secrets.", "actions: write", "contents: write",
                          "continue-on-error", "./gradlew", "go build", "ci.yml"):
            self.assertNotIn(forbidden, text)
        self.assertIn("branches: [" + diagnostic.BRANCH.removeprefix("refs/heads/") + "]", text)
        self.assertEqual(text.count("api-level: 35"), 1)
        self.assertIn("ref: " + diagnostic.SOURCE, text)
        self.assertIn("id: scan", text)
        self.assertIn("steps.scan.outcome == 'success'", text)
        self.assertEqual(text.count("script: python3 tools/a295_compose_diagnostic.py run"), 1)
