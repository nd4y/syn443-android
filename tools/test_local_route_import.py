from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import run_local_route_import as fixture


def receipt(phase):
    if phase == b"schedule":
        phase = b"schedule_modes"
    return b"INSTRUMENTATION_RESULT: localRoutePhase=" + phase + b"_ok\r\nINSTRUMENTATION_CODE: -1"


class LocalRouteImportTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, GITHUB_ACTIONS="true", SYN443_CI_AVD="syn443-ci"))
        self.sleep = self.enterContext(patch.object(fixture.time, "sleep"))
        self.console = self.enterContext(redirect_stdout(io.StringIO()))
        self.calls = []
        self.runner = self.enterContext(patch.object(fixture.subprocess, "run", side_effect=self.reply))

    def reply(self, argv, **kwargs):
        self.assertEqual(["adb", "-e"], argv[:2])
        self.assertTrue(kwargs["capture_output"])
        args = tuple(argv[2:])
        if "instrument" in args:
            self.assertEqual(105 if args[-2] == "schedule" else 75, kwargs["timeout"])
        else:
            self.assertLessEqual(kwargs["timeout"], 15)
        self.calls.append(args)
        replies = {
            ("emu", "avd", "name"): b"syn443-ci\nOK",
            ("shell", "getprop", "ro.hardware"): b"ranchu",
            ("shell", "am", "force-stop", fixture.PACKAGE): b"",
            ("shell", "pidof", fixture.PACKAGE + ":controller"): None,
        }
        for mode in ("import", "restore", "seed", "schedule"):
            replies[("shell", "am", "instrument", "-w", "-e", "localRoutePhase", mode, fixture.DRIVER)] = receipt(mode.encode())
        body = replies[args]
        return subprocess.CompletedProcess(argv, int(body is None), body or b"", b"")

    def test_isolates_both_phases_and_waits_for_the_controller(self):
        fixture.run()
        self.assertEqual(3, self.calls.count(("emu", "avd", "name")))
        self.assertEqual(["import", "force-stop", "pidof", "restore"], [
            a[-2] if "instrument" in a else a[1] if a[1] == "pidof" else a[2]
            for a in self.calls if a[0] == "shell" and a[1] != "getprop"])
        self.assertNotIn("INSTRUMENTATION", self.console.getvalue())
        lines = [line for line in Path(__file__).with_name("run_emulator_tests.sh").read_text().splitlines()
                 if line and not line.startswith("#")]
        marker = "python3 tools/run_local_route_import.py"
        self.assertEqual(1, lines.count(marker))
        index = lines.index(marker)
        required = " || local_failed=1"
        traffic = "python3 tools/run_local_route_traffic.py" + required
        feeds = "python3 tools/run_local_feed_https.py" + required
        schedule = marker + " --schedule" + required
        datagram = "python3 tools/run_local_route_traffic.py --datagram" + required
        for line in (traffic, feeds, datagram, schedule):
            self.assertEqual(1, lines.count(line))
        fresh = "install_fresh_vpn_fixture"
        self.assertEqual([fresh, marker, fresh, "local_failed=0", traffic, feeds, fresh, datagram, fresh, schedule,
                          'if [ "$local_failed" != 0 ]; then exit 1; fi', fresh], lines[index-1:index+11])

    def test_schedule_requires_seed_controller_retirement_and_cold_receipt(self):
        fixture.run(["--schedule"])
        self.assertEqual(3, self.calls.count(("emu", "avd", "name")))
        self.assertEqual(["seed", "force-stop", "pidof", "schedule"], [
            a[-2] if "instrument" in a else a[1] if a[1] == "pidof" else a[2]
            for a in self.calls if a[0] == "shell" and a[1] != "getprop"])
        self.assertNotIn("INSTRUMENTATION", self.console.getvalue())
        self.assertEqual(1, self.console.getvalue().count("mode round trip preserved denial"))

    def test_previous_cold_receipt_does_not_confirm_mode_changes(self):
        old = receipt(b"schedule").replace(b"schedule_modes_ok", b"schedule_ok")
        self.runner.side_effect = [subprocess.CompletedProcess([], 0, v, b"")
                                   for v in (b"syn443-ci\nOK", b"ranchu", old)]
        with self.assertRaisesRegex(fixture.FixtureError, "did not return its unique success receipt"):
            fixture.phase("schedule")

    def test_unknown_modes_and_non_disposable_schedule_never_write(self):
        for mode in (["schedule"], ["--seed"], ["--schedule", "--schedule"], ["--schedule", "private"]):
            with self.assertRaisesRegex(fixture.FixtureError, "^unknown mode$"):
                fixture.run(mode)
        with patch.dict(os.environ, SYN443_CI_AVD="other"):
            self.assertRaises(fixture.FixtureError, fixture.run, ["--schedule"])
        self.runner.assert_not_called()

    def test_schedule_cannot_skip_seed_or_accept_mixed_instrumentation(self):
        stream = b"INSTRUMENTATION_RESULT: stream=\n"
        for phase in ("seed", "schedule"):
            good = receipt(phase.encode())
            wrong = receipt(b"schedule" if phase == "seed" else b"seed")
            for raw in (b"", wrong, receipt(b"import"), receipt(b"restore"), good + b"\n" + wrong,
                        good + b"\nINSTRUMENTATION_CODE: 0", b"INSTRUMENTATION_STATUS_CODE: -2\n" + good,
                        b"INSTRUMENTATION_STATUS: localRoutePhase=traffic_ready\n" + good,
                        stream * 2 + good, stream[:-1] + b"private\n" + good,
                        b"private\n" + good, good + b"\nprivate", good.replace(b"\r\n", b"\n" * 4097)):
                def replaced(argv, **kwargs):
                    result = self.reply(argv, **kwargs)
                    if "instrument" in argv:
                        result.stdout = raw if argv[-2] == phase else stream + result.stdout
                    return result
                self.calls.clear()
                self.runner.side_effect = replaced
                with self.assertRaises(fixture.FixtureError) as problem:
                    fixture.run(["--schedule"])
                self.assertNotIn("private", str(problem.exception))
                expected = ["seed"] if phase == "seed" else ["seed", "schedule"]
                self.assertEqual(expected, [args[-2] for args in self.calls if "instrument" in args])
                self.assertEqual(int(phase == "schedule"), sum("force-stop" in args for args in self.calls))
        self.assertEqual("", self.console.getvalue())

    def test_schedule_failure_stage_is_scoped_and_never_echoes_arbitrary_output(self):
        for phase, stage in (("seed", "seed_failed"), ("schedule", "schedule_state_failed"),
                             ("schedule", "schedule_missing"), ("schedule", "schedule_modes_failed"),
                             ("schedule", "schedule_replace_failed"),
                             ("schedule", "schedule_retire_failed"), ("schedule", "seed_failed"),
                             ("seed", "schedule_missing"), ("schedule", "private")):
            raw = b"INSTRUMENTATION_RESULT: localRoutePhase=" + stage.encode() + b"\nINSTRUMENTATION_CODE: 0"
            self.runner.side_effect = [subprocess.CompletedProcess([], 0, v, b"")
                                       for v in (b"syn443-ci\nOK", b"ranchu", raw)]
            with self.assertRaises(fixture.FixtureError) as problem:
                fixture.phase(phase)
            self.assertEqual(stage.startswith(phase + "_"), stage in str(problem.exception))

    def test_refuses_a_physical_device_or_unknown_host_before_writing(self):
        with patch.dict(os.environ, GITHUB_ACTIONS="false"):
            self.assertRaises(fixture.FixtureError, fixture.run)
        self.runner.assert_not_called()
        for bad in ([b"unrelated\nOK"], [b"syn443-ci\nOK", b"physical"]):
            self.runner.side_effect = [subprocess.CompletedProcess([], 0, v, b"") for v in bad]
            self.runner.reset_mock()
            self.assertRaises(fixture.FixtureError, fixture.run)
            self.assertEqual(len(bad), self.runner.call_count)
        self.assertRaises(fixture.FixtureError, fixture.phase, "unknown")

    def test_ambiguous_failed_and_stale_receipts_cannot_pass(self):
        ok = receipt(b"import")
        for raw in (b"", receipt(b"restore"), ok + b"\n" + ok, ok.replace(b"-1", b"0"),
                    ok + b"\nINSTRUMENTATION_CODE: 0", b"INSTRUMENTATION_RESULT: shortMsg=private\n" + ok,
                    b"INSTRUMENTATION_FAILED\n" + ok, b"INSTRUMENTATION_ABORTED\n" + ok):
            self.runner.side_effect = [subprocess.CompletedProcess([], 0, v, b"")
                                       for v in (b"syn443-ci\nOK", b"goldfish", raw)]
            with self.assertRaises(fixture.FixtureError) as problem:
                fixture.run()
            self.assertNotIn("private", str(problem.exception))
        self.assertEqual("", self.console.getvalue())

    def test_cannot_credit_an_expired_review_or_reflect_an_unknown_failure(self):
        with patch.object(fixture.time, "monotonic", side_effect=[100, 700]):
            self.assertRaisesRegex(fixture.FixtureError, "lifetime", fixture.run)
        for stage in ("home_failed", "not_for_logs"):
            raw = b"INSTRUMENTATION_RESULT: localRoutePhase=" + stage.encode() + b"\nINSTRUMENTATION_CODE: 0"
            self.runner.side_effect = [subprocess.CompletedProcess([], 0, v, b"")
                                       for v in (b"syn443-ci\nOK", b"ranchu", raw)]
            with self.assertRaises(fixture.FixtureError) as problem:
                fixture.run()
            self.assertEqual(stage == "home_failed", stage in str(problem.exception))

    def test_only_a_clean_pidof_miss_can_start_restore(self):
        for result in ((1, b"", b"error"), (0, b"", b""), (0, b"alive", b""), (0, b"123", b"")):
            def replaced(argv, **kwargs):
                if "pidof" in argv:
                    return subprocess.CompletedProcess(argv, *result)
                return self.reply(argv, **kwargs)
            self.runner.side_effect = replaced
            with self.assertRaises(fixture.FixtureError):
                fixture.run()
            with self.assertRaises(fixture.FixtureError):
                fixture.run(["--schedule"])
            self.assertFalse(any("restore" in call for call in self.calls))
            self.assertFalse(any("schedule" in call for call in self.calls))
        self.assertEqual(18, self.sleep.call_count)


if __name__ == "__main__":
    unittest.main()
