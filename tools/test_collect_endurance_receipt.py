"""Synthetic USB only. Even a full mocked day never grants physical acceptance."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import collect_endurance_receipt as collector
from check_endurance_receipt import InvalidReceipt, validate
from test_endurance_receipt import fixture, HOUR, SESSION


SERIAL = "FIXTUREUSB"
DIGEST = "a" * 64
APK = "/data/app/~~abc==/io.syn443.android-def==/base.apk"
PRIVATE = "do-not-echo"
CALL = "content call --uri content://io.syn443.control --method "


def reply(data):
    return "Result: Bundle[{json=" + json.dumps(data) + ", ok=true}]"


class FakeUSB:
    def __init__(self):
        self.record = fixture(hours=24)
        self.index = 0
        self.calls = {}
        self.change = {}
        self.now = 0
        self.auth = dict(phase="POLICY_CACHED", configured=True, canReauthenticate=False, reason="",
                         generation=2, assignedPolicy=dict(runtimeAuthorized=True), extra=PRIVATE)
        self.vpn = dict(phase="Online", desiredOn=True, engineActive=True, engineStateKnown=True, generation=7, extra=PRIVATE)

    def sleep(self, seconds):
        self.now += round(seconds * 1_000_000_000)

    def run(self, args, **kwargs):
        assert args[0] == "adb" and kwargs["capture_output"] and kwargs["timeout"] > 0
        if args[1:] == ["-d", "get-serialno"]:
            name, data = "serial", SERIAL
        elif args[1:] == ["devices", "-l"]:
            name, data = "devices", "List of devices attached\n" + SERIAL + " device product:mock transport_id:42"
        else:
            assert args[1:4] == ["-t", "42", "shell"]
            name = " ".join(args[4:])
            if name == CALL + "resources":
                report = self.record["samples"][self.index]["resources"]
                elapsed = report["sampledElapsedMs"] - self.record["samples"][0]["resources"]["sampledElapsedMs"]
                assert self.now <= elapsed * 1_000_000
                self.now = elapsed * 1_000_000
                data = reply(report)
                self.index += 1
            else:
                data = {
                    "pm path io.syn443.android": "package:" + APK,
                    "sha256sum " + APK: DIGEST + "  " + APK,
                    "settings get global boot_count": "2",
                    "pidof io.syn443.android:controller": "100",
                    "pidof io.syn443.android:engine": "101",
                    "cat /proc/100/stat": "100 (test) S " + "0 " * 18 + "678",
                    "cat /proc/101/stat": "101 (test) S " + "0 " * 18 + "789",
                    CALL + "auth-status": reply(self.auth),
                    CALL + "status": reply(self.vpn),
                }[name]  # Unknown commands, including writes, must fail the test.
        self.calls[name] = count = self.calls.get(name, 0) + 1
        data = self.change.get((name, count), data)
        if isinstance(data, BaseException):
            raise data
        return subprocess.CompletedProcess(args, 0, (data + "\n").encode(), b"")


class CollectEnduranceTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "receipt.json"
        self.args = ["--collect-usb", "--serial", SERIAL, "--apk-sha256", DIGEST, "--session", SESSION,
                     "--scenario", "trial", "--interval-ms", str(HOUR), "--late-ms", "250", "--output", str(self.path)]

    def invoke(self, fake, args=None, ok=False):
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(collector.subprocess, "run", side_effect=fake.run), \
                patch.object(collector.time, "sleep", side_effect=fake.sleep), \
                patch.object(collector.time, "monotonic_ns", side_effect=lambda: fake.now), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            status = collector.main(self.args if args is None else args)
        self.assertEqual(0 if ok else 1, status, errors.getvalue())
        for forbidden in (PRIVATE, SERIAL, DIGEST, SESSION, APK, str(self.path)):
            self.assertNotIn(forbidden, output.getvalue() + errors.getvalue())
        if ok:
            raw = self.path.read_bytes()
            for forbidden in (PRIVATE, SERIAL, DIGEST, APK, "transport_id", "pidof"):
                self.assertNotIn(forbidden.encode(), raw)
            summary = json.loads(output.getvalue())
            self.assertEqual(hashlib.sha256(raw).hexdigest(), summary["sha256"])
            self.assertEqual("not_evaluated", summary["physicalAcceptance"])
            return raw
        self.assertFalse(output.getvalue())

    def test_trial_pins_usb_before_and_after_and_is_not_an_acceptance_receipt(self):
        fake = FakeUSB()
        raw = self.invoke(fake, ok=True)
        self.assertEqual(dict(schemaVersion=1, scenario="trial", physicalAcceptance="not_evaluated",
                              samples=fake.record["samples"][:3]), json.loads(raw))
        self.assertEqual(3, fake.index)
        self.assertEqual(6, fake.calls[CALL + "auth-status"])
        self.assertEqual(6, fake.calls[CALL + "status"])
        self.assertEqual(6, fake.calls["cat /proc/101/stat"])
        self.assertEqual(2, fake.calls["sha256sum " + APK])
        with self.assertRaises(InvalidReceipt):
            validate(raw, sha256=hashlib.sha256(raw).hexdigest(), session=SESSION,
                     scenario="mixed", interval_ms=HOUR, late_ms=250)

    def test_mixed_uses_original_slots_and_exact_offline_contract(self):
        fake = FakeUSB()
        fake.record = fixture(hours=24, offsets={1: 200, 6: 250})
        args = ["mixed" if value == "trial" else value for value in self.args]
        raw = self.invoke(fake, args, ok=True)
        self.assertEqual(fake.record, json.loads(raw))
        self.assertEqual(25, fake.index)
        self.assertEqual(24 * HOUR * 1_000_000, fake.now)
        result = validate(raw, sha256=hashlib.sha256(raw).hexdigest(), session=SESSION,
                          scenario="mixed", interval_ms=HOUR, late_ms=250)
        self.assertEqual("not_evaluated", result["physicalAcceptance"])

    def test_expiry_shutdown_and_unauthorized_assignment_abort_before_or_after_reading(self):
        for method, changes in (
            ("auth-status", dict(phase="NEEDS_REAUTH")),
            ("auth-status", dict(reason="SESSION_EXPIRED")),
            ("auth-status", dict(canReauthenticate=True)),
            ("auth-status", dict(assignedPolicy=dict(runtimeAuthorized=False))),
            ("status", dict(phase="Off")), ("status", dict(desiredOn=False)), ("status", dict(engineActive=False)),
            ("status", dict(engineStateKnown=False)), ("status", dict(testHealth=True)),
        ):
            for boundary in (1, 2):
                fake = FakeUSB()
                source = fake.auth if method == "auth-status" else fake.vpn
                fake.change[CALL + method, boundary] = reply({**source, **changes})
                self.invoke(fake)
                self.assertEqual(boundary - 1, fake.index)
                self.assertFalse(self.path.exists())

    def test_owner_transport_package_process_or_boot_replacement_stops_without_resampling(self):
        for name, count, value in (
            ("serial", 1, "OTHER"), ("serial", 3, "OTHER"), ("devices", 1, SERIAL + " unauthorized"),
            ("devices", 3, SERIAL + " device transport_id:43"),
            ("devices", 3, (SERIAL + " device transport_id:42\n") * 2),
            ("pm path io.syn443.android", 4, "package:" + APK.replace("def", "other")),
            ("sha256sum " + APK, 1, PRIVATE), ("sha256sum " + APK, 2, PRIVATE),
            ("settings get global boot_count", 2, "3"),
            ("pidof io.syn443.android:engine", 2, ""),
            ("cat /proc/100/stat", 2, "100 (test) S " + "0 " * 18 + "679"),
            (CALL + "status", 2, reply(dict(FakeUSB().vpn, generation=8))),
            (CALL + "auth-status", 2, reply(dict(FakeUSB().auth, generation=3))),
            (CALL + "resources", 2, subprocess.TimeoutExpired(PRIVATE, 20)),
            (CALL + "resources", 2, "provider " + PRIVATE),
        ):
            with self.subTest(name=name, count=count):
                fake = FakeUSB()
                fake.change[name, count] = value
                self.invoke(fake)
                self.assertFalse(self.path.exists())
                self.assertLessEqual(fake.index, 3 if name == "sha256sum " + APK else 2)

    def test_no_running_engine_is_distinct_from_a_transport_error(self):
        for command, out, error, reason in (
            ("pidof", b"", b"", "process"),
            ("pidof", b"", b"error", "adb"),
            ("pidof", b"100", b"", "adb"),
            ("cat", b"", b"", "adb"),
        ):
            result = subprocess.CompletedProcess([], 1, out, error)
            with patch.object(collector.subprocess, "run", return_value=result), self.assertRaisesRegex(
                    InvalidReceipt, "^" + reason + "$"):
                collector.adb("-t", "42", "shell", command, "io.syn443.android:engine")

    def test_cached_late_or_extended_reports_fail_closed(self):
        for change in (dict(cached=True), dict(sampleAgeMs=1), dict(extra=PRIVATE)):
            fake = FakeUSB()
            fake.record["samples"][1]["resources"].update(change)
            self.invoke(fake)
            self.assertEqual(2, fake.index)
            self.assertFalse(self.path.exists())
        fake = FakeUSB()
        fake.record = fixture(hours=24, offsets={1: 251})
        self.invoke(fake)
        self.assertEqual(2, fake.index)
        self.assertFalse(self.path.exists())

    def test_opt_in_plan_serial_and_exclusive_output_are_checked_before_adb(self):
        for args in ([], self.args[1:], self.args + ["--collect-usb"], self.args + ["--serial", PRIVATE],
                     *([bad if item == SERIAL else item for item in self.args]
                       for bad in ("adb-fake", "emulator-5554", "wireless:1234", "-d")),
                     ["idle" if item == "trial" else item for item in self.args],
                     ["29999" if item == str(HOUR) else item for item in self.args]):
            fake = FakeUSB()
            self.invoke(fake, args)
            self.assertFalse(fake.calls)
        self.path.write_bytes(b"retain")
        fake = FakeUSB()
        self.invoke(fake)
        self.assertFalse(fake.calls)
        self.assertEqual(b"retain", self.path.read_bytes())
