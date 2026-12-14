import unittest
from copy import deepcopy

from handover_metrics import summarize


def sample(index, transport, outcome="passed", elapsed=1_000):
    return {"index": index, "transport": transport, "outcome": outcome, "elapsedMs": elapsed}


class HandoverMetricsTest(unittest.TestCase):
    def reject(self, rows, cycles=1, first_target="CELLULAR"):
        with self.assertRaises(ValueError) as error:
            summarize(rows, cycles=cycles, first_target=first_target)
        self.assertEqual("Invalid handover evidence", str(error.exception))

    def test_single_cycle_both_starting_directions_and_target_boundary(self):
        for first, second in (("CELLULAR", "WIFI"), ("WIFI", "CELLULAR")):
            with self.subTest(first=first):
                rows = [sample(1, first, elapsed=1), sample(2, second, elapsed=15_000)]
                expected = {"planned": 1, "passed": 1, "failed": 0, "timeout": 0,
                            "underlay_unavailable": 0, "not_started": 0, "above15s": 0}
                self.assertEqual({
                    "directions": {first: dict(expected, p95Ms=1), second: dict(expected, p95Ms=15_000)},
                    "sloPassed": True,
                }, summarize(rows, cycles=1, first_target=first))

    def test_fifty_cycles_use_rank_48_for_each_target_without_pooling(self):
        rows = []
        for cycle in range(50):
            rows.append(sample(2 * cycle + 1, "CELLULAR", elapsed=65_000 if cycle < 2 else 15_000))
            rows.append(sample(2 * cycle + 2, "WIFI", elapsed=15_001 if cycle < 3 else 10_000))
        before = deepcopy(rows)
        report = summarize(rows, cycles=50, first_target="CELLULAR")
        self.assertEqual(before, rows)
        self.assertFalse(report["sloPassed"])
        for target, count, p95 in (("CELLULAR", 2, 15_000), ("WIFI", 3, 15_001)):
            direction = report["directions"][target]
            self.assertEqual(50, direction["passed"])
            self.assertEqual(count, direction["above15s"])
            self.assertEqual(p95, direction["p95Ms"])

        rows[1]["elapsedMs"] = 10_000
        self.assertTrue(summarize(rows, cycles=50, first_target="CELLULAR")["sloPassed"])

    def test_incomplete_direction_has_no_percentile_even_with_enough_successes_for_rank(self):
        rows = [sample(i, "WIFI" if i % 2 else "CELLULAR") for i in range(1, 40)]
        for suffix in ([], [sample(40, "CELLULAR", "failed", 0)],
                       [sample(40, "CELLULAR", "timeout", 65_000)],
                       [sample(40, "CELLULAR", "not_started", None)],
                       [sample(40, "CELLULAR", "underlay_unavailable", None)]):
            with self.subTest(suffix=suffix):
                report = summarize(rows + suffix, cycles=20, first_target="WIFI")
                self.assertFalse(report["sloPassed"])
                self.assertEqual(1_000, report["directions"]["WIFI"]["p95Ms"])
                cell = report["directions"]["CELLULAR"]
                self.assertEqual(20, cell["planned"])
                self.assertEqual(19, cell["passed"])
                self.assertIsNone(cell["p95Ms"])
                self.assertEqual(1, cell[suffix[0]["outcome"] if suffix else "not_started"])

    def test_interruption_preserves_all_outcomes_and_missing_tail(self):
        rows = [sample(1, "CELLULAR", "timeout", 65_001), sample(2, "WIFI", "failed", 16_000),
                sample(3, "CELLULAR", "underlay_unavailable", None), sample(4, "WIFI", "not_started", None),
                sample(5, "CELLULAR", elapsed=20_000)]
        report = summarize(rows, cycles=4, first_target="CELLULAR")
        self.assertEqual({
            "CELLULAR": {"planned": 4, "passed": 1, "failed": 0, "timeout": 1,
                         "underlay_unavailable": 1, "not_started": 1, "above15s": 1, "p95Ms": None},
            "WIFI": {"planned": 4, "passed": 0, "failed": 1, "timeout": 0,
                     "underlay_unavailable": 0, "not_started": 3, "above15s": 0, "p95Ms": None},
        }, report["directions"])
        self.assertFalse(report["sloPassed"])

    def test_empty_plan_results_keep_both_denominators(self):
        report = summarize([], cycles=50, first_target="WIFI")
        self.assertFalse(report["sloPassed"])
        for counts in report["directions"].values():
            self.assertEqual(50, counts["planned"])
            self.assertEqual(50, counts["not_started"])
            self.assertIsNone(counts["p95Ms"])

    def test_reject_invalid_plan_and_series_shape(self):
        for cycles in (True, 1.0, 0, -1, 51, "2", None):
            self.reject([], cycles=cycles)
        for target in ("LTE", "wifi", "OTHER", "CELLULAR_RESTRICTED", None, []):
            self.reject([], first_target=target)
        for rows in (None, (), {}, "rows", [None], [[]], [()]):
            self.reject(rows)
        first, second, third = sample(1, "CELLULAR"), sample(2, "WIFI"), sample(3, "CELLULAR")
        self.reject([first, second, third])
        self.reject([first, third], cycles=2)
        self.reject([second, first])
        self.reject([first, first])
        self.reject([first, dict(second, transport="CELLULAR")])
        self.reject([first], first_target="WIFI")

    def test_reject_missing_extra_or_substituted_fields(self):
        row = sample(1, "CELLULAR")
        for field in row:
            self.reject([{k: v for k, v in row.items() if k != field}])
        self.reject([dict(row, extra="untrusted")])
        self.reject([{"position": 1, "transport": "CELLULAR", "outcome": "passed", "elapsedMs": 1}])
        self.reject([{**row, 1: None}])
        for index in (0, -1, True, 1.0, "1", None, []):
            self.reject([dict(row, index=index)])
        for invalid in ("unknown", "", None, [], 1):
            self.reject([dict(row, outcome=invalid)])
            self.reject([dict(row, transport=invalid)])

    def test_reject_invalid_elapsed_for_each_outcome(self):
        for outcome, invalid in {
            "passed": (None, True, 0, -1, 65_001, 1.0, "1", []),
            "timeout": (None, False, 64_999, 65_000.0, "65000"),
            "failed": (None, True, -1, 0.0, "0"),
            "not_started": (0, False, 1),
            "underlay_unavailable": (0, False, 1),
        }.items():
            for elapsed in invalid:
                with self.subTest(outcome=outcome, elapsed=elapsed):
                    self.reject([sample(1, "CELLULAR", outcome, elapsed)])


if __name__ == "__main__":
    unittest.main()
