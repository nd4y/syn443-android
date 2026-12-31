"""Deterministic recovery, transport and reporting tests, with no USB or WAN."""
from contextlib import redirect_stderr, redirect_stdout
import io
from ipaddress import IPv4Address
import os
import unittest
from unittest.mock import patch

from handover_probe import confirm_probe
from handover_usb import OwnedTun, UsbReader
from measure_handover import main, observe


CONFIG = "a" * 64


class Device:
    def __init__(self):
        self.ns = 0
        self.transport = "WIFI"
        self.epoch = 1
        self.authority = True
        self.net_id = 101
        self.underlay_id = 12
        self.uid = 10023
        self.generation = 2
        self.login = 4
        self.events = []
        self.attempts = 0
        self.on_switch = None
        self.on_request = None
        self.on_sample = None

    def emit(self, event):
        self.events.append(event)
        if "switchTo" in event:
            if self.on_switch:
                self.on_switch(self, event)
            else:
                self.transport = event["switchTo"]
                self.epoch += 1

    def physical(self, target):
        return target == self.transport

    def auth(self):
        return dict(phase="POLICY_CACHED", generation=self.login, assignedPolicy=dict(
            revision=7, candidateValidated=False, phase="committed", runtimeAuthorized=self.authority))

    def status(self):
        data = dict(generation=self.generation, networkEpoch=self.epoch, desiredOn=True,
                    phase="Online", engineActive=True, engineStateKnown=True,
                    configRevision=CONFIG, policy=dict(activeRevision=7, phase="committed"),
                    routeHealth=dict(measurementRevision=CONFIG),
                    physicalLink=dict(transport=self.transport, ipv4Address=True, ipv4Default=True))
        if self.on_sample:
            self.on_sample(data)
        return data

    def owned(self):
        return OwnedTun(self.net_id, self.uid, "tun1", str(IPv4Address(0)) + "/0 -> tun1 mtu 1400",
                        self.underlay_id, self.transport)

    def owned_for(self, transport):
        return self.owned() if self.physical(transport) else None

    def probe(self):
        self.attempts += 1
        self.ns += 1_000_000
        result = dict(curl_exit=0, tls_verify=0, remote_ip=str(IPv4Address(0x08080808)), http_status=204)
        if self.on_request:
            self.on_request(self, result)
        return result

    def sleep(self, seconds):
        self.ns += round(seconds * 1_000_000_000)

    def run(self):
        return observe(self, cycles=1, first_target="CELLULAR", revision=7, expected_config=CONFIG,
                       emit=self.emit, clock=lambda: self.ns, sleep=self.sleep)


class TimedCampaignTest(unittest.TestCase):
    def campaign(self, phone):
        return observe(phone, cycles=1, first_target="CELLULAR", revision=7, expected_config=CONFIG,
                       emit=phone.emit, clock=lambda: phone.ns, sleep=phone.sleep, timings=True)

    @staticmethod
    def milestones():
        return dict(dnsMs=1, tcpMs=1, tlsMs=1, ttfbMs=1, totalMs=1)

    def policy_device(self, change=None):
        phone = Device()

        def sample(state):
            state["policy"]["activationGeneration"] = 1
            row = dict(index=0, outcome="PASS", failure="never-emit-this")
            batch = dict(sampledElapsedMs=0, intentGeneration=state["generation"],
                         networkEpoch=state["networkEpoch"], activationGeneration=1,
                         checks=[row], detail="never-emit-this")
            state["internetChecks"] = dict(schemaVersion=1, current=True, ageMs=0,
                                           lastBatch=batch, detail="never-emit-this")
            if change:
                change(state, state["internetChecks"], batch, row)

        phone.on_sample = sample
        phone.probe_timed = lambda: (phone.probe(), self.milestones())
        return phone

    def test_curl_stage_details_do_not_start_a_second_probe_or_move_the_slo(self):
        phone = Device()
        def owned():
            if phone.attempts == 1:
                phone.sleep(.2)
            if phone.attempts == 2 and phone.transport == "CELLULAR":
                # Both the immediate and final owner reads are slow.
                phone.sleep(16)
            return Device.owned(phone)

        phone.owned = owned
        phone.probe_timed = lambda: (phone.probe(), self.milestones())
        report = self.campaign(phone)
        self.assertEqual(phone.attempts, 3)
        self.assertTrue(report["sloPassed"])
        self.assertEqual(report["directions"]["CELLULAR"]["p95Ms"], 201)
        self.assertTrue(phone.events[0]["transportTimings"])
        self.assertEqual(len(report["transportTimings"]), 2)
        first = report["transportTimings"][0]
        self.assertEqual(first["firstReadyMs"], 0)
        self.assertEqual(first["firstOwnedMs"], 200)
        self.assertEqual(first["first"], first["last"])
        self.assertEqual(first["last"], dict(self.milestones(), startMs=200, responseMs=201,
                                             validatedMs=32_201, curlExit=0, httpStatus=204))
        self.assertNotIn("remote_ip", str(report))
        self.assertNotIn(CONFIG, str(report))
        ordinary = Device().run()
        self.assertNotIn("transportTimings", ordinary)

    def test_failed_first_handshake_and_successful_retry_share_the_same_start(self):
        ages = iter((0, 17, 30_000, 18))

        def snapshot(state, checks, batch, row):
            if state["physicalLink"]["transport"] == "CELLULAR":
                checks["ageMs"] = next(ages)
                if checks["ageMs"] == 0:
                    row.update(handshakeRetried=True, firstHandshakeFailure="EOF")

        phone = self.policy_device(snapshot)

        def probe():
            reply = phone.probe()
            if phone.attempts == 2:
                reply.update(curl_exit=35, http_status=0, tls_verify=-1)
                return reply, dict(self.milestones(), tlsMs=None, ttfbMs=None)
            return reply, self.milestones()

        phone.probe_timed = probe
        report = self.campaign(phone)
        first, last = report["transportTimings"]
        self.assertEqual((first["attempts"], last["attempts"]), (2, 1))
        self.assertEqual(first["first"]["curlExit"], 35)
        self.assertIsNone(first["first"]["tlsMs"])
        self.assertNotIn("validatedMs", first["first"])
        self.assertEqual(first["first"]["policyChecksBefore"], dict(ageMs=0, checks=[
            dict(outcome="PASS", handshakeRetried=True, firstHandshakeFailure="EOF")]))
        self.assertEqual(first["last"]["policyChecksBefore"], dict(ageMs=30_000, checks=[
            dict(outcome="PASS", handshakeRetried=False, firstHandshakeFailure=None)]))
        self.assertEqual(first["last"]["curlExit"], 0)
        self.assertNotIn("never-emit-this", str(report) + str(phone.events))
        self.assertEqual(first["last"]["startMs"], 651)
        self.assertEqual(first["last"]["responseMs"], 652)
        self.assertEqual(report["directions"]["CELLULAR"]["p95Ms"], 652)
        self.assertEqual(report["rejectedProbes"][0]["elapsedMs"], 1)
        self.assertEqual(report["rows"][0]["elapsedMs"], 652)

    def test_policy_checks_before_only_publish_bounded_categories_with_timings(self):
        outcomes = ("PASS", "FAIL", "UNAVAILABLE", "CANCELLED", "DEADLINE", "PASS", "PASS", "PASS")
        reasons = ("EOF", "TIMEOUT", "TRANSPORT")

        def snapshot(state, checks, batch, row):
            batch["checks"] = [dict(row, index=i, outcome=value) for i, value in enumerate(outcomes)]
            for i, reason in enumerate(reasons):
                batch["checks"][i].update(handshakeRetried=True, firstHandshakeFailure=reason)
            batch["checks"][3]["handshakeRetried"] = True
            batch["checks"][4]["handshakeRetried"] = False

        phone = self.policy_device(snapshot)
        report = self.campaign(phone)
        self.assertTrue(report["sloPassed"])
        self.assertEqual(phone.attempts, 3)
        expected = [dict(outcome=value, handshakeRetried=i < 4,
                         firstHandshakeFailure=reasons[i] if i < 3 else None)
                    for i, value in enumerate(outcomes)]
        for trace in report["transportTimings"]:
            for attempt in ("first", "last"):
                published = trace[attempt]["policyChecksBefore"]
                self.assertEqual(published, dict(ageMs=0, checks=expected))
                for item in published["checks"]:
                    self.assertIs(type(item["handshakeRetried"]), bool)
        self.assertNotIn("never-emit-this", str(report) + str(phone.events))
        self.assertNotIn("policyChecksBefore", str(phone.events))
        ordinary = self.policy_device(snapshot)
        self.assertEqual(ordinary.run(), Device().run())
        self.assertNotIn("never-emit-this", str(ordinary.events))
        self.assertNotIn("policyChecksBefore", str(ordinary.events))

    def test_malformed_policy_checks_before_are_omitted_without_changing_recovery(self):
        plain = Device()
        plain.probe_timed = lambda: (plain.probe(), self.milestones())
        expected = self.campaign(plain)
        valid = dict(index=0, outcome="PASS")
        cases = (
            ("status", "internetChecks", (None, [], {})),
            ("policy", "activationGeneration", (None, True, 1.0)),
            ("snapshot", "schemaVersion", (None, True, 1.0, 2)),
            ("snapshot", "current", (False, 1, "true")),
            ("snapshot", "ageMs", (None, False, 0.0, -1, 30_001)),
            ("snapshot", "lastBatch", (None, [], {})),
            ("batch", "sampledElapsedMs", (None, False, 0.0, -1, 1 << 53)),
            ("batch", "intentGeneration", (None, 2.0, 3)),
            ("batch", "networkEpoch", (None, 0, 8)),
            ("batch", "activationGeneration", (None, True, 1.0, 2)),
            ("batch", "checks", (None, {}, [], [valid, None], [valid, valid],
                                 [valid, dict(valid, index=2)], [dict(valid, index=i) for i in range(9)])),
            ("row", "index", (None, False, 0.0, 1)),
            ("row", "outcome", (None, [], "pass", "never-emit-this")),
            ("row", "handshakeRetried", (None, 1, "true")),
            ("row", "firstHandshakeFailure", ("EOF",)),
            ("no_retry", "firstHandshakeFailure", ("TIMEOUT",)),
            ("retry", "firstHandshakeFailure", (None, [], "never-emit-this")),
        )
        for where, field, invalid in cases:
            for i, value in enumerate(invalid):
                with self.subTest(where=where, field=field, case=i):
                    def corrupt(state, checks, batch, row):
                        if where in ("retry", "no_retry"):
                            row["handshakeRetried"] = where == "retry"
                        target = dict(status=state, policy=state["policy"], snapshot=checks,
                                      batch=batch, row=row, retry=row, no_retry=row)[where]
                        target[field] = value

                    phone = self.policy_device(corrupt)
                    self.assertEqual(self.campaign(phone), expected)
                    self.assertEqual(phone.events, plain.events)
                    self.assertEqual(phone.attempts, 3)

    def test_policy_checks_before_require_stable_activation_network_readiness_and_tun(self):
        for change in ("activation", "epoch", "ready", "net_id", "underlay_id"):
            with self.subTest(change=change):
                # Only invalidate the status immediately after the first request.
                # The next attempt must be able to start on the same network.
                invalidate = True

                def sample(state, checks, batch, row):
                    nonlocal invalidate
                    if phone.attempts != 2 or not invalidate:
                        return
                    invalidate = False
                    if change == "activation":
                        state["policy"]["activationGeneration"] = batch["activationGeneration"] = 2
                    if change == "ready":
                        state["engineActive"] = False

                def switch(device, reply):
                    if device.attempts == 2 and change in ("epoch", "net_id", "underlay_id"):
                        setattr(device, change, getattr(device, change) + 1)

                phone = self.policy_device(sample)
                phone.on_request = switch
                report = self.campaign(phone)
                self.assertTrue(report["sloPassed"])
                trace = report["transportTimings"][0]
                self.assertNotIn("policyChecksBefore", trace["first"])
                if change == "activation":
                    self.assertNotIn("policyChecksBefore", trace["last"])
                    self.assertEqual(trace["attempts"], 1)
                    self.assertEqual(report["directions"]["CELLULAR"]["p95Ms"], 1)
                else:
                    self.assertIn("policyChecksBefore", trace["last"])
                    self.assertEqual(trace["attempts"], 2)
                    self.assertEqual(report["directions"]["CELLULAR"]["p95Ms"], 652)

    def test_bad_series_cannot_publish_free_text_or_be_retried_as_a_success(self):
        for change in (dict(tcpMs=True), dict(dnsMs=0), dict(dnsMs=2), dict(totalMs=10001), dict(tlsMs=None),
                       dict(totalMs=None), dict(unexpected="never-emit-this")):
            with self.subTest(keys=list(change)):
                phone = Device()
                def malformed_transition():
                    reply = phone.probe()
                    return reply, dict(self.milestones(), **(change if phone.attempts > 1 else {}))

                phone.probe_timed = malformed_transition
                report = self.campaign(phone)
                self.assertFalse(report["sloPassed"])
                self.assertIsNone(report["directions"]["CELLULAR"]["p95Ms"])
                self.assertEqual(report["directions"]["WIFI"]["not_started"], 1)
                self.assertEqual(phone.attempts, 2)
                self.assertIsNone(report["transportTimings"][0]["first"])
                self.assertNotIn("never-emit-this", str(report) + str(phone.events))

    def test_broken_retry_does_not_relabel_the_first_handshake_as_the_last(self):
        for raises in (False, True):
            with self.subTest(raises=raises):
                phone = Device()
                def retry():
                    reply = phone.probe()
                    if phone.attempts == 2:
                        reply.update(curl_exit=35, http_status=0, tls_verify=-1)
                        return reply, dict(self.milestones(), tlsMs=None, ttfbMs=None)
                    if phone.attempts == 3:
                        if raises:
                            raise ValueError("never-emit-this")
                        return reply, dict(self.milestones(), totalMs=False)
                    return reply, self.milestones()

                phone.probe_timed = retry
                report = self.campaign(phone)
                trace, = report["transportTimings"]
                self.assertEqual(trace["attempts"], 2)
                self.assertEqual(trace["first"]["curlExit"], 35)
                self.assertIsNone(trace["last"])
                self.assertEqual(report["rows"][0]["outcome"], "failed")
                self.assertFalse(report["sloPassed"])
                self.assertNotIn("never-emit-this", str(report))

    def test_unsupported_curl_fails_before_requesting_any_switch(self):
        phone = Device()
        phone.probe_timed = lambda: (phone.probe(), {})
        report = self.campaign(phone)
        self.assertEqual(phone.attempts, 1)
        self.assertEqual(len(phone.events), 1)
        self.assertEqual(report["stage"], "baseline")
        self.assertEqual(report["transportTimings"], [])
        self.assertFalse(report["sloPassed"])

    def test_usb_timed_frame_reaches_observer_without_address_or_extra_request(self):
        phone = Device()
        with patch("handover_usb.usb_transport", return_value=4):
            usb = UsbReader("fixture")
        def frame(*_args, **_kwargs):
            reply = phone.probe()
            return ("0" * 16 + "|dns=0.000001|tcp=0.000123|tls=0.000424|ttfb=0.000760|"
                    "total=0.000999|" + reply["remote_ip"] + "/204/0/0")

        phone.probe_timed = usb.probe_timed
        with patch("handover_usb.secrets.token_hex", return_value="0" * 16), \
                patch("handover_usb._run", side_effect=frame) as run:
            report = self.campaign(phone)
        self.assertEqual(run.call_count, 3)
        self.assertEqual(phone.attempts, 3)
        self.assertTrue(report["sloPassed"])
        self.assertEqual(len(report["transportTimings"]), 2)
        self.assertEqual(report["transportTimings"][0]["last"]["dnsMs"], 1)
        self.assertNotIn(str(IPv4Address(0x08080808)), str(report))

    def test_return_to_wifi_rejects_replaced_network_during_final_controls(self):
        for field in ("underlay_id", "net_id"):
            with self.subTest(field=field):
                phone = Device()
                switched = False

                def change_network(state):
                    nonlocal switched
                    if phone.attempts == 2 and state["physicalLink"]["transport"] == "WIFI":
                        phone.sleep(14.349)
                    if phone.attempts == 3 and not switched:
                        # Both snapshots around curl described the original Wi-Fi.
                        # The radio type, interface and delayed app epoch stay the same.
                        switched = True
                        setattr(phone, field, getattr(phone, field) + 1)

                phone.on_sample = change_network
                phone.probe_timed = lambda: (phone.probe(), self.milestones())
                report = self.campaign(phone)
                self.assertEqual(report["stage"], "complete")
                self.assertEqual(phone.attempts, 4)
                self.assertEqual(report["rejectedProbes"], [
                    dict(index=2, reason="owner_changed", count=1, elapsedMs=14_350)])
                trace = report["transportTimings"][1]
                self.assertEqual(trace["attempts"], 2)
                self.assertNotIn("validatedMs", trace["first"])
                self.assertEqual(trace["last"]["validatedMs"], 15_001)
                self.assertEqual(report["directions"]["WIFI"]["p95Ms"], 15_001)
                self.assertFalse(report["sloPassed"])

    def test_timeout_has_no_fabricated_owned_connection_or_curl_milestones(self):
        phone = Device()
        phone.probe_timed = lambda: (phone.probe(), self.milestones())
        phone.owned_for = lambda target: phone.owned() if target == "WIFI" else None
        report = self.campaign(phone)
        self.assertEqual(phone.attempts, 1)
        self.assertEqual(report["rows"][0]["outcome"], "timeout")
        self.assertEqual(report["transportTimings"], [dict(index=1, transport="CELLULAR", firstReadyMs=0,
                                                           firstOwnedMs=None, attempts=0, first=None, last=None)])


class CampaignTest(unittest.TestCase):
    def test_fresh_control_pairs_bracket_each_probe_and_preserve_elapsed_time(self):
        phone = Device()
        reads = []

        def pair():
            reads.append(phone.attempts)
            phone.sleep(1.1)
            status = Device.status(phone)
            if len(reads) == 4:  # The first cellular poll is not ready.
                status["engineActive"] = False
            return status, Device.auth(phone)

        phone.status_and_auth = pair
        phone.status = phone.auth = lambda: self.fail("Unexpected single control request")
        report = phone.run()
        self.assertTrue(report["sloPassed"])
        self.assertEqual(reads, [0, 0, 1, 1, 1, 2, 2, 3])
        # Count both cellular polls and the retry delay, but no post-HTTPS confirmation time.
        self.assertEqual([row["elapsedMs"] for row in report["rows"]], [2851, 1101])
        self.assertEqual(report["rejectedProbes"], [])

    def test_wifi_post_probe_status_rejection_keeps_original_clock_and_first_response_time(self):
        for reject_first in (False, True):
            with self.subTest(reject_first=reject_first):
                phone = Device()
                checked = False

                def delay(device, _):
                    # The device already accounts for 1 ms per HTTPS request.
                    if device.attempts == 3:  # Baseline, LTE, then Wi-Fi.
                        device.sleep(11.530)
                    elif device.attempts == 4:
                        device.sleep(10.787)

                def validate(state):
                    nonlocal checked
                    if phone.attempts == 3 and not checked:
                        checked = True
                        phone.sleep(3.375)  # USB status at 14,906 ms, after the 204.
                        if reject_first:
                            state.update(phase="Recovering")

                phone.on_request = delay
                phone.on_sample = validate
                report = phone.run()
                expected = 26_344 if reject_first else 11_531
                self.assertEqual(report["stage"], "complete")
                self.assertEqual(report["rows"][1], dict(
                    index=2, transport="WIFI", outcome="passed", elapsedMs=expected))
                self.assertEqual(report["directions"]["WIFI"]["p95Ms"], expected)
                self.assertEqual(report["sloPassed"], not reject_first)
                self.assertEqual(phone.attempts, 4 if reject_first else 3)
                self.assertEqual(report["rejectedProbes"], [dict(
                    index=2, reason="after_not_ready", count=1, elapsedMs=11_531
                )] if reject_first else [])

    def test_rejections_group_first_time_by_transition_and_reason_without_raw_data(self):
        phone = Device()

        def invalidate(device, result):
            if device.attempts in (2, 3, 6):
                result.update(http_status=403, remote_ip="private-response")
            elif device.attempts == 4:
                device.epoch += 1

        phone.on_request = invalidate
        with patch("measure_handover.confirm_probe", wraps=confirm_probe) as confirm:
            report = phone.run()
        self.assertEqual(phone.attempts, 7)
        self.assertEqual(confirm.call_count, phone.attempts)
        self.assertEqual(report["rejectedProbes"], [
            dict(index=1, reason="confirmation_failed", count=2, elapsedMs=1),
            dict(index=1, reason="epoch_changed", count=1, elapsedMs=1303),
            dict(index=2, reason="confirmation_failed", count=1, elapsedMs=1),
        ])
        self.assertEqual([r["elapsedMs"] for r in report["rows"]], [1954, 652])
        self.assertEqual(len(phone.events), 5)
        self.assertNotIn("rejectedProbes", str(phone.events))
        for private in ("private-response", "403", CONFIG, "tun1", str(phone.uid)):
            self.assertNotIn(private, str((report, phone.events)))

    def test_final_physical_check_failure_rejects_only_the_completed_probe(self):
        phone = Device()
        reads = []

        def physical(target):
            reads.append(phone.attempts)
            return phone.attempts != 2 and Device.physical(phone, target)

        # Keep the joint owner snapshots valid. Only the independent check fails.
        phone.owned_for = lambda target: phone.owned() if Device.physical(phone, target) else None
        phone.physical = physical
        report = phone.run()
        self.assertEqual(reads, [0, 1, 1, 2, 3, 3, 4])
        self.assertEqual(report["rejectedProbes"], [
            dict(index=1, reason="physical_changed", count=1, elapsedMs=1)])
        self.assertEqual(report["directions"]["CELLULAR"]["p95Ms"], 652)

    def test_final_route_change_requires_coverage_of_actual_remote_address(self):
        remote = str(IPv4Address(0x08080808))
        for route, covered in (
            (f"throw {remote}/32", False),
            (f"{remote}/32 dev tun2", False),
            (f"{remote}/32 dev tun1", True),
            (f"throw {IPv4Address(0x08080809)}/32", True),
        ):
            with self.subTest(covered=covered, route=route):
                phone = Device()
                changed = False
                original = phone.owned

                def new_routes():
                    # Only the last ownership snapshot differs. Subsequent
                    # attempts see the original, covering route again.
                    phone.owned = original
                    owner = original()
                    return owner._replace(routes=f"{owner.routes}, {route}")

                def update(_):
                    nonlocal changed
                    if phone.attempts == 2 and not changed:
                        changed = True
                        phone.owned = new_routes

                phone.on_sample = update
                report = phone.run()
                self.assertTrue(report["sloPassed"])
                self.assertEqual(phone.attempts, 3 if covered else 4)
                self.assertEqual(report["directions"]["CELLULAR"]["p95Ms"], 1 if covered else 652)
                self.assertEqual(report["rejectedProbes"], [] if covered else [
                    dict(index=1, reason="confirmation_failed", count=1, elapsedMs=1)])
                self.assertNotIn(remote, str((report, phone.events)))
                self.assertNotIn(route, str((report, phone.events)))

    def test_baseline_requires_same_underlay_through_final_validation(self):
        phone = Device()

        def move(_):
            if phone.attempts == 1:
                phone.underlay_id += 1

        phone.on_sample = move
        report = phone.run()
        self.assertEqual(report["stage"], "baseline")
        self.assertFalse(report["sloPassed"])
        self.assertEqual(phone.attempts, 1)
        self.assertEqual(len(phone.events), 1)
        self.assertEqual(report["rejectedProbes"], [])

    def test_failed_or_inconsistent_control_pair_stops_the_measurement(self):
        for at in (4, 5):  # Immediately before or after the first recovery probe.
            for change in ("provider", "generation", "session", "revision"):
                with self.subTest(at=at, change=change):
                    phone = Device()
                    reads = []

                    def pair():
                        reads.append(phone.attempts)
                        status, auth = phone.status(), phone.auth()
                        if len(reads) == at:
                            if change == "provider":
                                raise ValueError("private-text")
                            if change == "generation":
                                status["generation"] += 1
                            elif change == "session":
                                auth["generation"] += 1
                            else:
                                auth["assignedPolicy"]["revision"] += 1
                        return status, auth

                    phone.status_and_auth = pair
                    report = phone.run()
                    self.assertFalse(report["sloPassed"])
                    self.assertEqual(report["rows"][0]["outcome"], "failed")
                    self.assertEqual(len(reads), at)
                    self.assertEqual(phone.attempts, at - 3)
                    self.assertNotIn("private-text", str((report, phone.events)))

    def test_observed_network_is_not_a_success_until_traffic_returns(self):
        phone = Device()

        def retry_once(device, result):
            if device.attempts == 2:
                result.update(curl_exit=28)

        phone.on_request = retry_once
        report = phone.run()
        self.assertEqual(phone.events[0]["plan"], "known_good")
        self.assertEqual(report["stage"], "complete")
        self.assertTrue(report["sloPassed"])
        self.assertEqual([r["elapsedMs"] for r in report["rows"]], [652, 1])
        self.assertEqual(phone.attempts, 4)
        self.assertNotIn(CONFIG, str(report))
        self.assertNotIn("tun1", str(phone.events))

    def test_unavailable_assignment_or_tun_never_sends_probe(self):
        for part in ("authority", "owned", "hash", "synthetic"):
            phone = Device()
            if part == "owned":
                phone.owned = lambda: None
            elif part == "authority":
                phone.authority = False
            elif part == "hash":
                phone.on_sample = lambda state: state.update(configRevision="b" * 64)
            else:
                phone.on_sample = lambda state: state.update(testHealth=True)
            result = phone.run()
            self.assertEqual(result["stage"], "baseline")
            self.assertFalse(result["sloPassed"])
            self.assertEqual(result["directions"]["WIFI"]["not_started"], 1)
            self.assertEqual(phone.attempts, 0)

    def test_underlay_not_observed_and_old_epoch_do_not_count(self):
        for physical, expected in ((False, "underlay_unavailable"), (True, "timeout")):
            phone = Device()
            phone.on_switch = lambda d, e: setattr(d, "transport", e["switchTo"]) if physical else None
            report = phone.run()
            self.assertEqual(report["rows"][0]["outcome"], expected)
            self.assertEqual(phone.attempts, 1)
            self.assertIsNone(report["directions"]["CELLULAR"]["p95Ms"])
            self.assertFalse(report["sloPassed"])

    def test_unrelated_underlay_is_not_probed(self):
        phone = Device()
        actual = phone.owned
        phone.owned = lambda: actual()._replace(transport="CELLULAR")
        self.assertFalse(phone.run()["sloPassed"])
        self.assertEqual(phone.attempts, 0)

    def test_joint_snapshot_cannot_be_substituted_by_a_separate_ready_network(self):
        for reject in (4, 5, 6):  # Before curl, after curl or after validating the controls.
            with self.subTest(snapshot=reject):
                phone = Device()
                calls = []

                def sample(target):
                    calls.append((target, phone.attempts))
                    if len(calls) == reject:
                        return None
                    return Device.owned_for(phone, target)

                phone.owned_for = sample
                report = phone.run()
                self.assertTrue(report["sloPassed"])
                self.assertEqual(3 if reject == 4 else 4, phone.attempts)
                self.assertEqual(651 if reject == 4 else 652, report["rows"][0]["elapsedMs"])
                self.assertEqual(report["rejectedProbes"], [] if reject == 4 else [
                    dict(index=1, reason="owner_changed", count=1, elapsedMs=1)])
                self.assertEqual([("WIFI", 0), ("WIFI", 1), ("WIFI", 1), ("CELLULAR", 1)], calls[:4])
                self.assertEqual([("WIFI", phone.attempts - 1), ("WIFI", phone.attempts),
                                  ("WIFI", phone.attempts)], calls[-3:])

    def test_joint_snapshot_failure_does_not_retry_with_independent_owner_reads(self):
        phone = Device()

        def reject(target):
            if target == "CELLULAR":
                raise ValueError("invalid snapshot")
            return Device.owned_for(phone, target)

        phone.owned_for = reject
        report = phone.run()
        self.assertEqual("failed", report["rows"][0]["outcome"])
        self.assertEqual(1, phone.attempts)
        self.assertFalse(report["sloPassed"])

    def test_network_changed_during_probe_retries_with_original_clock(self):
        phone = Device()

        def invalidate(device, _):
            if device.attempts == 2:
                device.epoch += 1

        phone.on_request = invalidate
        self.assertEqual(phone.run()["directions"]["CELLULAR"]["p95Ms"], 652)

    def test_new_intent_session_or_lost_authority_is_failure(self):
        for change in ("login", "generation", "authority"):
            phone = Device()

            def invalidate(device, _):
                if device.attempts == 2:
                    setattr(device, change, False if change == "authority" else 15)

            phone.on_request = invalidate
            report = phone.run()
            self.assertEqual(report["rows"][0]["outcome"], "failed")
            self.assertEqual(phone.attempts, 2)
            self.assertFalse(report["sloPassed"])

    def test_reused_interface_requires_new_probe_on_same_network(self):
        for field in ("net_id", "uid", "underlay_id"):
            with self.subTest(field=field):
                phone = Device()

                def recreate(device, result):
                    if device.attempts == 2:
                        setattr(device, field, getattr(device, field) + 1)

                phone.on_request = recreate
                with patch("measure_handover.confirm_probe", wraps=confirm_probe) as confirm:
                    report = phone.run()
                self.assertEqual(confirm.call_count, phone.attempts - 1)
                self.assertEqual(report["rejectedProbes"], [
                    dict(index=1, reason="owner_changed", count=1, elapsedMs=1)])
                if field == "uid":
                    self.assertFalse(report["sloPassed"])
                    self.assertEqual(phone.attempts, 2)
                else:
                    self.assertEqual(report["directions"]["CELLULAR"]["p95Ms"], 652)
                    self.assertEqual(phone.attempts, 4)

    def test_stop_or_stale_state_after_https_disqualifies_response(self):
        for field in ("desiredOn", "configRevision", "measurementRevision"):
            with self.subTest(field=field):
                phone = Device()

                def invalidate(state):
                    if phone.attempts == 2:
                        if field == "measurementRevision":
                            state["routeHealth"][field] = "b" * 64
                        else:
                            state[field] = False if field == "desiredOn" else "b" * 64

                phone.on_sample = invalidate
                report = phone.run()
                self.assertFalse(report["sloPassed"])
                self.assertEqual(phone.attempts, 2)
                self.assertIsNone(report["directions"]["CELLULAR"]["p95Ms"])

    def test_interruption_never_passes_even_after_last_result(self):
        for at in ("switch", "probe", "result"):
            with self.subTest(at=at):
                phone = Device()

                def abort(*_):
                    raise KeyboardInterrupt

                if at == "switch":
                    phone.on_switch = abort
                elif at == "probe":
                    phone.on_request = lambda d, _: abort() if d.attempts == 2 else None
                else:
                    def emit(event):
                        Device.emit(phone, event)
                        if event.get("result", {}).get("index") == 2:
                            abort()
                    phone.emit = emit
                report = phone.run()
                self.assertNotEqual(report["stage"], "complete")
                self.assertFalse(report["sloPassed"])
                if at == "result":
                    self.assertEqual(len(report["rows"]), 2)

    def test_deadlines_and_ceil(self):
        for delay, outcome, met in ((15_000_000_000, "passed", True),
                                    (15_000_000_001, "passed", False),
                                    (65_000_000_000, "passed", False),
                                    (65_000_000_001, "timeout", False)):
            phone = Device()

            def late(device, _):
                if device.attempts == 2:
                    device.ns += delay - 1_000_000

            phone.on_request = late
            report = phone.run()
            self.assertEqual(report["rows"][0]["outcome"], outcome)
            self.assertIs(report["sloPassed"], met)

    def test_post_request_usb_checks_do_not_move_response_time(self):
        phone = Device()

        def late_validation():
            if phone.attempts == 2:
                phone.sleep(16)
            return Device.owned(phone)

        phone.owned = late_validation
        report = phone.run()
        self.assertEqual(report["directions"]["CELLULAR"]["p95Ms"], 1)
        self.assertGreater(phone.ns, 15_000_000_000)

    def test_cli_does_not_echo_raw_device_errors(self):
        capture = io.StringIO()
        with patch.dict(os.environ, {"SYN443_USB_SERIAL": "not-an-identifier",
                                     "SYN443_CONFIG_SHA256": CONFIG}), \
                patch("measure_handover.UsbReader", side_effect=ValueError("raw-output")), \
                redirect_stdout(capture), redirect_stderr(capture):
            self.assertEqual(main(["--cycles", "1", "--first-target", "WIFI", "--revision", "1"]), 2)
        self.assertEqual(capture.getvalue(), "Handover measurement unavailable\n")
