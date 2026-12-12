"""Synthetic input only. These tests cannot establish AC13 on a device."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from check_endurance_receipt import InvalidReceipt, main, validate


HOUR = 3_600_000
SESSION = "ab" * 16
PLAN = dict(session=SESSION, scenario="idle", interval_ms=HOUR, late_ms=250)


def fixture(hours=8, step=HOUR, offsets=None):
    times = list(range(0, hours * HOUR, step)) + [hours * HOUR]
    samples = []
    for index, due in enumerate(times):
        at = due + (offsets or {}).get(index, 0)
        elapsed = 10 * HOUR + at
        uptime = 5 * HOUR + at // 2
        processes = []
        for position, role in enumerate(("controller", "engine")):
            cpu = (position + 1) * (100 + index * 36_000)
            if not index:
                window = dict(state="baseline", elapsedMs=None, awakeMs=None, cpuMs=None, cpuPermille=None)
            else:
                prior = samples[-1]["resources"]
                delta = elapsed - prior["sampledElapsedMs"]
                used = cpu - prior["processes"][position]["cpuTimeMs"]
                window = dict(state="measured", elapsedMs=delta, awakeMs=uptime - prior["sampledUptimeMs"],
                              cpuMs=used, cpuPermille=int(used * 1000 / delta))
            processes.append(dict(role=role, state="available", cpuTimeMs=cpu, rssBytes=1024 * (100 + index),
                                  threads=3, fileDescriptors=10, window=window))
        resources = dict(schemaVersion=1, sampledElapsedMs=elapsed, sampledUptimeMs=uptime,
                         clockReadSpanMs=1, sampleAgeMs=0, cached=False, minIntervalMs=30_000, processes=processes)
        samples.append(dict(session=SESSION, bootCount=2, generation=7, resources=resources))
    return dict(schemaVersion=1, scenario="idle" if hours == 8 else "mixed", samples=samples)


def encoded(record):
    return json.dumps(record, separators=(",", ":")).encode("utf-8")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def check(record, **options):
    raw = record if isinstance(record, bytes) else encoded(record)
    return validate(raw, **{"sha256": digest(raw), **PLAN, **options})


class EnduranceReceiptTest(unittest.TestCase):
    def test_ac13_durations_and_resource_deltas_are_never_physical_acceptance(self):
        for hours, scenario in ((8, "idle"), (24, "mixed")):
            record = fixture(hours)
            record["samples"][1]["resources"]["processes"][0]["rssBytes"] = 320 * 1024
            result = check(record, scenario=scenario)
            self.assertEqual("not_evaluated", result["physicalAcceptance"])
            self.assertEqual((hours + 1, hours * HOUR), (result["samples"], result["elapsedMs"]))
            self.assertEqual({"firstRssBytes": 100 * 1024, "peakRssBytes": 320 * 1024,
                              "lastRssBytes": (100 + hours) * 1024, "cpuMs": hours * 36_000},
                             result["roles"]["controller"])
            self.assertEqual(hours * 72_000, result["roles"]["engine"]["cpuMs"])
            self.assertNotIn(SESSION, json.dumps(result))

    def test_external_pin_rejects_an_otherwise_plausible_edit(self):
        record = fixture()
        pin = digest(encoded(record))
        record["samples"][3]["resources"]["processes"][1]["rssBytes"] += 1024
        with self.assertRaisesRegex(InvalidReceipt, "digest"):
            check(record, sha256=pin)
        for replacement in (dict(session="cd" * 16), dict(scenario="mixed"), dict(interval_ms=2 * HOUR)):
            with self.subTest(keys=list(replacement)), self.assertRaises(InvalidReceipt):
                check(record, **replacement)

    def test_boot_intent_and_run_cannot_be_spliced_even_with_a_new_digest(self):
        for change in (dict(bootCount=3), dict(generation=8), dict(session="cd" * 16),
                       dict(generation=True), dict(bootCount=None)):
            record = fixture()
            record["samples"][4].update(change)
            with self.subTest(keys=list(change)), self.assertRaises(InvalidReceipt):
                check(record)

    def test_missing_duplicate_reordered_and_extra_samples_are_rejected(self):
        for index in (0, 3, -1):
            record = fixture()
            del record["samples"][index]
            with self.assertRaisesRegex(InvalidReceipt, "sample_count"):
                check(record)
        for replacement in ([3, 3], [4, 3], [3, 4, 4]):
            record = fixture()
            samples = record["samples"]
            samples[3:5] = [samples[i] for i in replacement]
            with self.subTest(replacement=replacement), self.assertRaises(InvalidReceipt):
                check(record)

    def test_schedule_is_anchored_at_start_and_includes_the_final_partial_slot(self):
        self.assertEqual(4, check(fixture(step=3 * HOUR), interval_ms=3 * HOUR)["samples"])
        self.assertEqual(8 * HOUR + 250, check(fixture(offsets={1: 250, 8: 250}))["elapsedMs"])
        for offsets in ({1: -1}, {8: -1}, {1: 251}, {1: 150, 2: 300}):
            with self.subTest(offsets=offsets), self.assertRaisesRegex(InvalidReceipt, "schedule"):
                check(fixture(offsets=offsets))
        for plan in (dict(interval_ms=29_999), dict(interval_ms=0), dict(late_ms=HOUR),
                     dict(late_ms=-1), dict(interval_ms=3 * HOUR, late_ms=2 * HOUR)):
            with self.subTest(plan=plan), self.assertRaises(InvalidReceipt):
                check(fixture(), **plan)

    def test_historical_or_incompatible_samples_never_bridge_a_gap(self):
        for field, value in (("cached", True), ("cached", 0), ("sampleAgeMs", 1), ("minIntervalMs", 1),
                             ("clockReadSpanMs", 1001), ("sampledUptimeMs", 0), ("schemaVersion", True)):
            record = fixture()
            record["samples"][1]["resources"][field] = value
            with self.subTest(field=field), self.assertRaises(InvalidReceipt):
                check(record)
        for state in ("process_changed", "counter_reset", "clock_reset", "baseline", "unavailable"):
            record = fixture()
            record["samples"][3]["resources"]["processes"][1]["window"]["state"] = state
            with self.subTest(state=state), self.assertRaisesRegex(InvalidReceipt, "discontinuity"):
                check(record)

    def test_roles_counters_and_windows_must_reconcile_for_both_processes(self):
        for position in (0, 1):
            for key, value in (("role", "other"), ("state", "not_running"), ("rssBytes", None),
                               ("cpuTimeMs", 0), ("fileDescriptors", 4097), ("threads", False),
                               ("elapsedMs", HOUR - 1), ("awakeMs", 1), ("cpuMs", 1), ("cpuPermille", 0)):
                record = fixture()
                row = record["samples"][2]["resources"]["processes"][position]
                (row if key in row else row["window"])[key] = value
                with self.subTest(position=position, key=key), self.assertRaises(InvalidReceipt):
                    check(record)
        record = fixture()
        record["samples"][1]["resources"]["processes"].pop()
        with self.assertRaisesRegex(InvalidReceipt, "roles"):
            check(record)

    def test_prior_measured_window_is_not_added_to_run_cpu(self):
        record = fixture()
        initial = record["samples"][0]["resources"]["processes"][0]
        initial["window"].update(state="measured", elapsedMs=30_000, awakeMs=12, cpuMs=90, cpuPermille=3)
        self.assertEqual(8 * 36_000, check(record)["roles"]["controller"]["cpuMs"])
        initial["window"]["cpuPermille"] = 2
        with self.assertRaisesRegex(InvalidReceipt, "cpu_rate"):
            check(record)

    def test_previous_clock_bracket_permits_only_the_sampler_quantization_error(self):
        for offset in (2, 3):
            record = fixture()
            last = record["samples"][-1]["resources"]
            last["sampledUptimeMs"] += HOUR // 2 + offset
            for row in last["processes"]:
                row["window"]["awakeMs"] = HOUR
            if offset == 2:
                self.assertEqual("consistent", check(record)["resourceSeries"])
            else:
                with self.assertRaisesRegex(InvalidReceipt, "clock"):
                    check(record)

    def test_input_is_strict_and_errors_never_echo_unknown_values(self):
        raw = encoded(fixture())
        for invalid in (b"\xff", b"[]", raw[:-1], raw + b"{}", raw.replace(b'"cpuMs":null', b'"cpuMs":0', 1),
                        raw.replace(b'"bootCount":2', b'"bootCount":2,"bootCount":2', 1),
                        raw.replace(b'"generation":7', b'"generation":1e2', 1),
                        raw.replace(b'"generation":7', b'"generation":NaN', 1),
                        raw.replace(b'"generation":7', b'"generation":9223372036854775808', 1),
                        raw.replace(b'"generation":7', b'"generation":7,"extra":"private-marker"', 1)):
            with self.assertRaises(InvalidReceipt) as caught:
                check(invalid)
            self.assertNotIn("private-marker", str(caught.exception))

    def test_cli_rejects_duplicate_pin_without_printing_arguments(self):
        raw = encoded(fixture())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "private-marker.json"
            path.write_bytes(raw)
            args = [str(path), "--session", SESSION, "--scenario", "idle", "--interval-ms", str(HOUR),
                    "--late-ms", "250", "--sha256", "private-marker", "--sha256", digest(raw)]
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(1, main(args))
            self.assertNotIn("private-marker", errors.getvalue())
            self.assertIn("arguments", errors.getvalue())

    def test_cli_reads_only_the_pinned_file_and_redacts_failures(self):
        raw = encoded(fixture())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "private-marker.json"
            args = [str(path), "--session", SESSION, "--scenario", "idle", "--interval-ms", str(HOUR),
                    "--late-ms", "250", "--sha256", digest(raw)]
            for data, code in ((None, 1), (raw, 0), (raw + b" ", 1)):
                if data is not None:
                    path.write_bytes(data)
                output, errors = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                    self.assertEqual(code, main(args))
                self.assertNotIn("private-marker", output.getvalue() + errors.getvalue())
                self.assertNotIn(SESSION, output.getvalue() + errors.getvalue())
                if code == 0:
                    self.assertEqual("not_evaluated", json.loads(output.getvalue())["physicalAcceptance"])
                else:
                    self.assertEqual("", output.getvalue())
