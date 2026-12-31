import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import hosted_netbird_interruption as proof

PACKAGE = "io.syn443/netbird-hosted"
ROOT = "TestHostedNetBirdRegistrationInterruption"
ACCEPTED = ROOT + "/accepted_before_start_commit"
STOPPED = ROOT + "/process_stopped_with_attempt_only"
DELIVERED = ROOT + "/same_peer_keyless_delivery"


def event(action, case=None, **extra):
    record = {"Action": action, "Package": PACKAGE, "Time": "2026-01-01T00:00:00Z"}
    if case is not None:
        record["Test"] = case
    if action == "pass":
        record["Elapsed"] = 0.1
    record.update(extra)
    return json.dumps(record).encode() + b"\n"


RUN = (
    event("start"), event("run", ROOT),
    event("run", ACCEPTED), event("pass", ACCEPTED),
    event("run", STOPPED), event("pass", STOPPED),
    event("run", DELIVERED), event("pass", DELIVERED),
    event("pass", ROOT), event("pass"),
)


def verify(rows, status=0):
    return proof.failure(io.BytesIO(b"".join(rows)), status)


class HostedNetBirdInterruptionTest(unittest.TestCase):
    def test_exact_run_with_opaque_output(self):
        rows = [RUN[0], event("output", Output="bootstrap\n")]
        for row in RUN[1:-1]:
            case = json.loads(row)["Test"]
            message = event("output", case, Output="fixture-only opaque output\n")
            rows.extend([row, message] if json.loads(row)["Action"] == "run" else [message, row])
        rows.extend([event("output", Output="PASS\n"), RUN[-1]])
        self.assertIsNone(verify(rows))
        self.assertIsNone(verify(RUN))

    def test_local_recovery_requires_every_step_and_its_own_exit(self):
        local = "TestHostedNetBirdLocalRegistrationInterruption"
        cases = (
            local + "/accepted_before_start_commit",
            local + "/process_stopped_with_attempt_only",
            local + "/same_peer_keyless_recovery",
            local + "/local_peer_dns",
            local + "/local_peer_tcp_udp",
            local + "/same_assignments_after_retirement",
        )
        rows = (event("start"), event("run", local),
                *(event(action, case) for case in cases for action in ("run", "pass")),
                event("pass", local), event("pass"))

        def check(events, status=0):
            return proof.failure(io.BytesIO(b"".join(events)), status, local=True)

        self.assertIsNone(check(rows))
        for index, target, message, reason in (
            (6, local, "cannot start local router", "router_start"),
            (9, cases[3], "cold IP was not rejected by local router", "cold_route"),
            (9, cases[3], "local DNS no longer identified the connected peer", "reverse_mapping"),
            (11, cases[4], "routed keyless TCP delivery failed", "routed_tcp"),
            (11, cases[4], "routed keyless UDP delivery failed", "routed_udp"),
            (11, cases[4], "local router did not retire the challenge", "routed_retirement"),
        ):
            for prefix in ("overlay_local_router_test", "overlay_local_interruption_test"):
                frame = prefix + ".go:155: " + message
                line = event("output", target, Output=frame)
                stop = event("fail", target)
                with self.subTest(message=message, source=prefix):
                    self.assertIsNone(check(rows[:index] + (line,) + rows[index:]))
                    self.assertEqual(check(rows[:index] + (line, stop), 1), target + " " + reason)
                    fallback = cases[2] if target == local else target
                    self.assertEqual(check(rows[:index] + (line, line, stop), 1), fallback)
                    for bad in (frame + " detail", "other.go:155: " + message, message):
                        info = event("output", target, Output=bad)
                        self.assertEqual(check(rows[:index] + (info, stop), 1), fallback)
        dns_stage = cases[3]
        for message, reason in (
            ("unassigned private DNS did not return a matching refusal", "zone_boundary"),
            ("unexpected physical DNS exchange", "physical_dns"),
        ):
            frame = "overlay_local_interruption_test.go:101: " + message
            info = event("output", dns_stage, Output=frame)
            self.assertEqual(check(rows[:9] + (info, event("fail", dns_stage)), 1), dns_stage + " " + reason)
            self.assertIsNone(check(rows[:9] + (info,) + rows[9:]))
            self.assertEqual(check(rows[:9] + (info, info, event("fail", dns_stage)), 1), dns_stage)
        stage = cases[4]
        label = "overlay_local_interruption_test.go:117: keyless UDP delivery failed"
        diagnostic = event("output", stage, Output=label)
        self.assertIsNone(check(rows[:11] + (diagnostic,) + rows[11:]))
        self.assertEqual(check(rows[:11] + (diagnostic, event("fail", stage)), 1), stage + " udp")
        self.assertEqual(check(rows[:11] + (event("output", stage, Output=label + " detail"),
                                            event("fail", stage)), 1), stage)
        self.assertIsNotNone(verify(rows))
        self.assertIsNotNone(check(RUN))
        self.assertEqual(check(rows, 1), "process")
        for i, row in enumerate(rows):
            with self.subTest(index=i):
                self.assertIsNotNone(check(rows[:i] + rows[i + 1:]))
                self.assertIsNotNone(check(rows[:i] + (row,) + rows[i:]))
                if i:
                    self.assertIsNotNone(check(rows[:i - 1] + (row, rows[i - 1]) + rows[i + 1:]))
        for i, case in enumerate(cases):
            pos = 3 + i * 2
            for action in ("skip", "fail", "output"):
                substitute = event(action, case, Output=case + " PASS") if action == "output" else event(action, case)
                self.assertIsNotNone(check(rows[:pos] + (substitute,) + rows[pos + 1:]))

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "local-report"
            path.write_bytes(b"".join(rows))
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(proof.main(("--local", str(path), "0")), 0)
            self.assertEqual(out.getvalue(), "".join(name + " PASS\n" for name in (*cases, local)))
            for invalid in (RUN, rows[:-1], (*rows, event("output", Output="opaque"))):
                path.write_bytes(b"".join(invalid))
                out = io.StringIO()
                with redirect_stdout(out):
                    self.assertEqual(proof.main(("--local", str(path), "0")), 1)
                self.assertNotIn("PASS", out.getvalue())
                self.assertNotIn("opaque", out.getvalue())

    def test_each_event_is_required_once_and_in_order(self):
        for index, row in enumerate(RUN):
            with self.subTest(index=index):
                self.assertIsNotNone(verify(RUN[:index] + RUN[index + 1:]))
                self.assertIsNotNone(verify(RUN[:index] + (row,) + RUN[index:]))
                if index:
                    swapped = list(RUN)
                    swapped[index - 1], swapped[index] = swapped[index], swapped[index - 1]
                    self.assertIsNotNone(verify(swapped))
                for action in ("fail", "skip", "pause", "cont"):
                    wrong = event(action, json.loads(row).get("Test"))
                    self.assertIsNotNone(verify(RUN[:index] + (wrong,) + RUN[index + 1:]))
                foreign = row.replace(PACKAGE.encode(), b"foreign")
                self.assertIsNotNone(verify(RUN[:index] + (foreign,) + RUN[index + 1:]))
        self.assertIsNotNone(verify(RUN + RUN))
        self.assertIsNotNone(verify(RUN[:3] + RUN[4:5] + RUN[3:4] + RUN[5:]))
        for status in (1, 125, -1, True, False, 0.0, "0"):
            self.assertIsNotNone(verify(RUN, status))

    def test_output_cannot_replace_a_result_or_escape_its_scope(self):
        fake = event("output", ACCEPTED, Output=RUN[3].decode())
        self.assertIsNotNone(verify(RUN[:3] + (fake,) + RUN[4:]))
        for index, row in (
            (0, event("output", Output="early")),
            (2, event("output", ACCEPTED, Output="not started")),
            (4, event("output", ACCEPTED, Output="retired")),
            (5, event("output", STOPPED, Package="foreign", Output="unexpected")),
            (6, event("run", ROOT + "/another_case")),
            (7, event("output", DELIVERED, Output={"Action": "pass"})),
            (9, event("output", ROOT, Output="parent retired")),
            (10, event("output", Output="late")),
        ):
            with self.subTest(index=index):
                self.assertIsNotNone(verify(RUN[:index] + (row,) + RUN[index:]))
        self.assertIsNotNone(verify((*RUN[:-1], event("pass", Test=None))))
        self.assertIsNotNone(verify((*RUN[:-1], event("pass", Output="PASS"))))

    def test_invalid_json_and_ambiguous_values_are_never_ignored(self):
        output = event("output", ACCEPTED, Output="opaque")
        for raw in (
            b"\n", b"\xff\n", b"{}\n", b"[]\n", b"true\n", b"{broken}\n",
            b"[" * 1500 + b"]" * 1500 + b"\n",
            output.replace(b"{", b'{"Action":"fail",', 1),
            output.replace(b"{", b'{"Package":"foreign",', 1),
            event("output", ACCEPTED, Output="opaque", Extra="unrecognized"),
            event("output", ACCEPTED, Output="opaque", Time=[]),
        ):
            self.assertIsNotNone(verify((*RUN[:3], raw, *RUN[3:])))
        for number in (b"NaN", b"Infinity", b"1e500", b"-1", b"true", b'"0.1"'):
            self.assertIsNotNone(verify((*RUN[:-1], RUN[-1].replace(b"0.1", number))))
        self.assertIsNotNone(verify((*RUN[:-1], RUN[-1].rstrip())))
        self.assertIsNotNone(verify(()))

    def test_diagnostic_labels_never_substitute_for_ordered_success(self):
        hint = "    overlay_interruption_test.go:130: sender exited during registration\n"
        failed = event("fail", ACCEPTED, Elapsed=0.25)
        for text, expected in ((hint, ACCEPTED + " sender_exit"), (hint + "private", ACCEPTED),
                               (hint.replace("sender", "opaque sender"), ACCEPTED)):
            row = event("output", ACCEPTED, Output=text)
            self.assertEqual(verify((*RUN[:3], row, failed)), expected)
            self.assertEqual(verify((*RUN[:3], row, row, failed)), ACCEPTED)
            self.assertIsNone(verify((*RUN[:3], row, *RUN[3:])))
            self.assertIsNotNone(verify((*RUN[:3], row, *RUN[4:])))

    def test_bounded_input(self):
        for name, limit in (("MAX_LINE", max(map(len, RUN)) - 1),
                            ("MAX_BYTES", sum(map(len, RUN)) - 1), ("MAX_EVENTS", len(RUN) - 1)):
            with self.subTest(name=name), patch.object(proof, name, limit):
                self.assertEqual(verify(RUN), "size_limit")

    def test_cli_prints_only_fixed_labels_without_partial_success(self):
        def invoke(*args):
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = proof.main(args)
            self.assertEqual(err.getvalue(), "")
            return code, out.getvalue()

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "opaque-file"
            for args in ((), (str(path),), (str(path), "0"), (directory, "0"),
                         (str(path), "opaque-error"), (str(path), "0", "extra")):
                self.assertEqual(invoke(*args), (1, "FAILED invalid_input\n"))
            opaque = event("output", STOPPED, Output="opaque content\n::error::not a command")
            path.write_bytes(b"".join((*RUN[:5], opaque, *RUN[5:])))
            expected = "".join(case + " PASS\n" for case in (ACCEPTED, STOPPED, DELIVERED, ROOT))
            self.assertEqual(invoke(str(path), "0"), (0, expected))
            self.assertEqual(invoke(str(path), "1"), (1, "FAILED process\n"))
            self.assertEqual(invoke(str(path), "00"), (1, "FAILED invalid_input\n"))
            path.write_bytes(b"".join((*RUN[:5], opaque, event("fail", STOPPED))))
            self.assertEqual(invoke(str(path), "1"), (1, "FAILED " + STOPPED + "\n"))
            path.write_bytes(b"".join(RUN) + b"opaque trailing bytes\n")
            self.assertEqual(invoke(str(path), "0"), (1, "FAILED invalid_report\n"))


if __name__ == "__main__":
    unittest.main()
