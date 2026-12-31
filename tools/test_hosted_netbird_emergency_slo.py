import json
import unittest

from hosted_netbird_emergency_slo import CASES, PREFIX, TEST, report, summarize


def result(case, action="pass"):
    return json.dumps({"Action": action, "Test": case, "Package": "io.syn443/netbird-hosted"})


def marker(phase, case=TEST):
    return json.dumps({
        "Action": "output",
        "Package": "io.syn443/netbird-hosted",
        "Test": case,
        "Output": f"    overlay_wire_test.go:80: {PREFIX} {phase}\n",
    })


class HostedNetBirdEmergencySloTest(unittest.TestCase):
    def test_requires_the_one_exact_attempt_and_complete_relay_proof(self):
        report, _, _ = summarize(
            [marker("start"), marker("measured 30000"), *map(result, CASES)], 0,
        )
        self.assertEqual(report["denominator"], 1)
        self.assertEqual(report["environment"], "isolated_linux_loopback_fixture")
        self.assertEqual(report["samples"], [{"outcome": "measured", "elapsedMs": 30_000}])
        self.assertTrue(report["fixturePassed"])
        self.assertEqual(report["p95Ms"], 30_000)
        self.assertTrue(report["targetMet"])

    def test_managed_restart_cannot_be_omitted_or_reported_before_the_denial(self):
        restart = TEST + "/managed_identity_restart_without_key"
        closed = TEST + "/closed_vless_no_direct_fallback"
        self.assertEqual((closed, restart, TEST), CASES[-3:])
        expected = [result(case) for case in CASES]
        timing = [marker("start"), marker("measured 5000")]
        for replacement in ([], [result(restart, "fail")], [result(restart, "skip")],
                            [result(restart)] * 2, [result(restart).replace("netbird-hosted", "other")]):
            report, _, _ = summarize([*timing, *expected[:-2], *replacement, expected[-1]], 0)
            self.assertFalse(report["fixturePassed"])
            self.assertIsNone(report["p95Ms"])
        expected[-2], expected[-3] = expected[-3], expected[-2]
        report, _, _ = summarize([*timing, *expected], 0)
        self.assertFalse(report["fixturePassed"])
        self.assertEqual(report["samples"], [{"outcome": "measured", "elapsedMs": 5000}])
        self.assertIsNone(report["p95Ms"])

    def test_peer_dns_is_mandatory_between_delivery_and_vless_cut(self):
        dns = TEST + "/managed_peer_dns"
        protocols = ("tcp", "udp", "tls", "https", "quic", "h3")
        numeric = tuple(dns + "/resolver_" + name for name in protocols)
        self.assertEqual(CASES, (TEST + "/first_overlay_endpoint", TEST + "/second_overlay_endpoint",
                                 *numeric, dns, TEST + "/closed_vless_no_direct_fallback",
                                 TEST + "/managed_identity_restart_without_key", TEST))
        expected = [result(case) for case in CASES]
        timing = [marker("start"), marker("measured 5000")]
        for case in (*numeric, dns):
            with self.subTest(case=case):
                pos = CASES.index(case)
                for variant in ([], [result(case, "fail")], [result(case, "skip")],
                                [result(case)] * 2, [result(case).replace("netbird-hosted", "other")]):
                    rows = [*expected[:pos], *variant, *expected[pos + 1:]]
                    report, _, _ = summarize([*timing, *rows], 0)
                    self.assertFalse(report["fixturePassed"])
                    self.assertIsNone(report["p95Ms"])
                swapped = list(expected)
                swapped[pos], swapped[pos + 1] = swapped[pos + 1], swapped[pos]
                report, _, _ = summarize([*timing, *swapped], 0)
                self.assertFalse(report["fixturePassed"])
                self.assertIsNone(report["p95Ms"])

    def test_peer_dns_failures_expose_only_explicit_categories(self):
        for category in (
            'SDK peer DNS AAAA mismatch',
            'managed numeric DNS exchange failed',
            'numeric DNS deadline',
            'numeric DNS packet too large',
            'numeric DNS certificate error',
            'numeric DNS transport timeout',
            'numeric DNS socket error',
            'numeric DNS transport error',
            'numeric DNS response identity',
            'numeric DNS response rejected',
            'numeric DNS peer counts',
            'numeric DNS inactive carrier',
            'numeric DNS network changed',
            'overlay QUIC datagram limit',
            'overlay QUIC reply before hello',
            'overlay QUIC invalid TLS identity',
            'overlay QUIC stream accepted',
            'overlay QUIC response written',
            'overlay QUIC accepted TLS',
            'overlay QUIC sent datagram',
            'overlay QUIC received hello',
            'overlay QUIC received datagram',
            'overlay QUIC no datagram',
            'managed numeric DNS assignment mismatch',
            'managed numeric DNS withdrawal did not stop routing',
            'managed numeric DNS route changed delivery counts',
            'managed numeric DNS cut was not verified',
        ):
            message = json.dumps({"Action": "output", "Test": CASES[2],
                                  "Output": category + ", opaque input"})
            report, _, reasons = summarize([message], 1)
            self.assertEqual(reasons, {category})
            self.assertNotIn("opaque input", json.dumps(report))

    def test_records_late_qualified_attempt_instead_of_discarding_it(self):
        report, _, _ = summarize(
            [marker("start"), marker("measured 30001"), *map(result, CASES)], 0,
        )
        self.assertTrue(report["fixturePassed"])
        self.assertEqual(report["p95Ms"], 30_001)
        self.assertFalse(report["targetMet"])

    def test_preserves_failed_timed_out_and_missing_attempts(self):
        panic = json.dumps({"Action": "output", "Output": "panic: test timed out after 1m55s\n"})
        setup_timeout = json.dumps({
            "Action": "output",
            "Test": TEST,
            "Output": "    overlay_wire_test.go:64: second SDK peer did not publish both userspace listeners\n",
        })
        for records, expected, elapsed in (
            ([], "not_started", None),
            ([panic], "setup_timeout", None),
            ([setup_timeout], "setup_timeout", None),
            ([marker("start")], "interrupted", None),
            ([marker("start"), panic], "timeout", None),
            ([marker("start"), marker("timeout 35001")], "timeout", 35_001),
            ([marker("start"), marker("failed 7000")], "failed", 7_000),
        ):
            with self.subTest(expected=expected, elapsed=elapsed):
                report, _, _ = summarize(records, 1)
                self.assertEqual(report["denominator"], 1)
                self.assertEqual(report["samples"], [{"outcome": expected, "elapsedMs": elapsed}])
                self.assertIsNone(report["p95Ms"])
                self.assertIsNone(report["targetMet"])

    def test_retains_unobserved_attempt_when_the_runner_never_yields_evidence(self):
        fallback = report("unobserved", None, False)
        self.assertEqual(fallback["denominator"], 1)
        self.assertEqual(fallback["samples"], [{"outcome": "unobserved", "elapsedMs": None}])
        self.assertIsNone(fallback["targetMet"])

    def test_rejects_duplicate_foreign_malformed_or_impossible_timing(self):
        for records in (
            [marker("start"), marker("start")],
            [marker("measured 20000"), marker("start")],
            [marker("start"), marker("measured 20000", CASES[0])],
            [marker("start"), marker("measured 0")],
            [marker("start"), marker("measured 115001")],
            [marker("start"), marker("measured 20000"), marker("measured 21000")],
            [marker("start"), marker("measured 20000"), PREFIX + " malformed"],
        ):
            with self.subTest(records=records):
                report, _, _ = summarize([*records, *map(result, CASES)], 0)
                self.assertEqual(report["samples"], [{"outcome": "invalid_report", "elapsedMs": None}])
                self.assertIsNone(report["p95Ms"])

    def test_restart_stages_only_publish_exact_closed_categories(self):
        def message(value, case=CASES[-2]):
            return json.dumps({"Action": "output", "Test": case, "Package": "io.syn443/netbird-hosted",
                               "Output": "    overlay_wire_test.go:175: managed restart: " + value + "\n"})
        lines = [message("identity-confirmed", TEST), message("unknown"), message("startup-tls extra"),
                 message("sdk-Started"), message("sdk-Started"), message("reason-identity_unavailable")]
        value, _, reasons = summarize(lines, 1)
        self.assertEqual(reasons, {"managed restart: sdk-Started", "managed restart: reason-identity_unavailable"})
        self.assertFalse(value["fixturePassed"])
        self.assertNotIn("managed restart:", json.dumps(value))

    def test_keeps_existing_relay_assertions_and_discards_raw_output(self):
        raw = "fixture-only opaque marker"
        timing = [marker("start"), marker("measured 20000"), json.dumps({"Output": raw})]
        for cases, code in ((CASES[:-1], 0), ((*CASES, CASES[0]), 0), (CASES, 1)):
            with self.subTest(cases=cases, code=code):
                report, _, reasons = summarize([*timing, *map(result, cases)], code)
                self.assertFalse(report["fixturePassed"])
                self.assertEqual(report["samples"], [{"outcome": "measured", "elapsedMs": 20_000}])
                self.assertIsNone(report["p95Ms"])
                self.assertIsNone(report["targetMet"])
                self.assertFalse(reasons)
                self.assertNotIn(raw, json.dumps(report))


if __name__ == "__main__":
    unittest.main()
