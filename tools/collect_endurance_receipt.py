"""Read an existing debug VPN over one explicitly selected USB transport. Never verifies physical acceptance."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from check_endurance_receipt import (
    DURATION_MS, MAX_BYTES, MIN_INTERVAL_MS, ROLES, InvalidReceipt, Parser,
    check_resources, number, reject_number, require, unique, validate,
)

PACKAGE = "io.syn443.android"
REPOSITORY = Path(__file__).resolve().parent.parent


def adb(*args):
    result = subprocess.run(["adb", *args], capture_output=True, timeout=20, check=False, stdin=subprocess.DEVNULL)
    # Android pidof uses status 1 and empty output for an absent process.
    if (result.returncode == 1 and not result.stdout.strip() and not result.stderr and
            len(args) == 5 and args[0] == "-t" and args[2:4] == ("shell", "pidof") and
            args[4] in {PACKAGE + ":" + role for role in ROLES}):
        raise InvalidReceipt("process")
    require(result.returncode == 0 and not result.stderr and len(result.stdout) <= 262_144, "adb")
    return result.stdout.decode("utf-8").strip()


def usb_transport(serial):
    # Windows can report "unknown" for get-devpath. -d must select exactly one USB device.
    require(adb("-d", "get-serialno") == serial, "usb")
    rows = [line.split() for line in adb("devices", "-l").splitlines()]
    matches = [row for row in rows if row and row[0] == serial]
    require(len(matches) == 1 and matches[0][1:2] == ["device"], "usb")
    ids = [field.removeprefix("transport_id:") for field in matches[0][2:] if field.startswith("transport_id:")]
    require(len(ids) == 1 and re.fullmatch("[1-9][0-9]{0,18}", ids[0]), "transport")
    return ids[0]


class Reader:
    def __init__(self, serial, digest):
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", serial)
                and not serial.lower().startswith(("adb-", "emulator-")), "serial")
        require(re.fullmatch("[0-9a-f]{64}", digest), "apk")
        self.serial, self.digest = serial, digest
        self.transport = usb_transport(serial)
        self.path = self.apk_path()
        self.verify_apk()

    def shell(self, *args):
        return adb("-t", self.transport, "shell", *args)

    def apk_path(self):
        value = self.shell("pm", "path", PACKAGE)
        match = re.fullmatch(r"package:(/data/app/(?:[~A-Za-z0-9_=-]+/)?io\.syn443\.android-[A-Za-z0-9_=-]+/base\.apk)", value)
        require(match, "package")
        return match[1]

    def verify_apk(self):
        # Hash the installed base APK at both ends. Avoid rereading the entire APK at each sample.
        require(self.apk_path() == self.path and
                self.shell("sha256sum", self.path).split() == [self.digest, self.path], "apk")

    def process(self, role):
        pid = self.shell("pidof", PACKAGE + ":" + role)
        require(re.fullmatch("[1-9][0-9]{0,8}", pid), "process")
        stat = self.shell("cat", "/proc/" + pid + "/stat")
        tail = stat.rpartition(") ")[2].split()
        require(stat.startswith(pid + " (") and len(tail) >= 20 and tail[0] in ("S", "R", "D")
                and re.fullmatch("[1-9][0-9]{0,18}", tail[19]), "process")
        return pid, tail[19]  # Linux field 22 distinguishes PID reuse. Never serialized.

    def read(self, method):
        require(method in ("status", "auth-status", "resources"), "operation")
        reply = self.shell("content", "call", "--uri", "content://io.syn443.control", "--method", method)
        match = re.fullmatch(r"Result: Bundle\[\{(?:ok=true, json=(\{.*\})|json=(\{.*\}), ok=true)\}\]", reply)
        require(match, "provider")
        result = json.loads(match[1] or match[2], object_pairs_hook=unique, parse_constant=reject_number)
        require(type(result) is dict, "provider")
        return result

    def boundary(self):
        require(usb_transport(self.serial) == self.transport and self.apk_path() == self.path, "device_changed")
        boot = self.shell("settings", "get", "global", "boot_count")
        require(re.fullmatch("[0-9]{1,10}", boot), "boot")
        processes = tuple(self.process(role) for role in ROLES)
        state = self.read("status")
        require(state.get("phase") in ("Online", "Recovering", "Connecting", "Degraded", "NoNetwork")
                and state.get("desiredOn") is True and state.get("engineActive") is True
                and state.get("engineStateKnown") is True and state.get("testHealth", False) is False, "vpn")
        auth = self.read("auth-status")
        require(auth.get("phase") == "POLICY_CACHED" and auth.get("configured") is True
                and auth.get("canReauthenticate") is False and auth.get("reason") == ""
                and type(auth.get("assignedPolicy")) is dict
                and auth["assignedPolicy"].get("runtimeAuthorized") is True, "session")
        return int(boot), number(state.get("generation"), 1), processes, number(auth.get("generation"), 1)


def collect(reader, *, session, scenario, interval_ms, late_ms):
    trial = scenario == "trial"
    duration = 2 * interval_ms if trial else DURATION_MS["mixed"]
    samples = []
    record = dict(schemaVersion=1, scenario=scenario, samples=samples)
    if trial:
        record["physicalAcceptance"] = "not_evaluated"
    owner = reader.boundary()
    for index in range(1 + (duration + interval_ms - 1) // interval_ms):
        due = min(index * interval_ms, duration)
        if index:
            # Anchor every slot to the first device sample. Never accumulate host sleep drift.
            wait = observed + (start + due - elapsed) - time.monotonic_ns() // 1_000_000
            if wait > 0:
                time.sleep(wait / 1000)
            require(reader.boundary() == owner, "owner_changed")
        report = reader.read("resources")
        observed = time.monotonic_ns() // 1_000_000
        require(reader.boundary() == owner, "owner_changed")
        elapsed = check_resources(report, samples[-1]["resources"] if samples else None)
        if not index:
            start = elapsed
        require(due <= elapsed - start <= due + late_ms, "schedule")
        samples.append(dict(session=session, bootCount=owner[0], generation=owner[1], resources=report))
    reader.verify_apk()
    raw = json.dumps(record, separators=(",", ":")).encode("utf-8")
    require(len(raw) <= MAX_BYTES, "size")
    digest = hashlib.sha256(raw).hexdigest()
    if not trial:
        # Preflight only. The operator independently pins this digest at capture.
        validate(raw, sha256=digest, session=session, scenario=scenario, interval_ms=interval_ms, late_ms=late_ms)
    return raw, dict(scenario=scenario, samples=len(samples), elapsedMs=elapsed - start,
                     physicalAcceptance="not_evaluated", sha256=digest)


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--collect-usb", action="count", required=True)
    for name in ("serial", "apk-sha256", "session", "scenario", "interval-ms", "late-ms", "output"):
        parser.add_argument("--" + name, required=True, action="append")
    try:
        options = vars(parser.parse_args(argv))
        require(options.pop("collect_usb") == 1 and all(len(v) == 1 for v in options.values()), "arguments")
        plan = {key: values[0] for key, values in options.items()}
        target = Path(plan.pop("output"))
        require(target.is_absolute() and target.parent.is_dir() and not os.path.lexists(target)
                and not target.resolve().is_relative_to(REPOSITORY), "output")
        serial, digest = plan.pop("serial"), plan.pop("apk_sha256")
        require(re.fullmatch("[0-9a-f]{32}", plan["session"]) and plan["scenario"] in ("trial", "mixed"), "plan")
        interval = plan["interval_ms"] = number(int(plan["interval_ms"]), MIN_INTERVAL_MS, DURATION_MS["mixed"])
        final = (DURATION_MS["mixed"] % interval or interval) if plan["scenario"] == "mixed" else interval
        late = plan["late_ms"] = number(int(plan["late_ms"]), 0, final - 1)
        require(final + late >= MIN_INTERVAL_MS, "sampler_interval")
        raw, summary = collect(Reader(serial, digest), **plan)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(target, flags, 0o600), "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        print(json.dumps(summary, sort_keys=True))
        return 0
    except InvalidReceipt as error:
        print("AC13 collection rejected (" + str(error) + ")", file=sys.stderr)
    except (OSError, ValueError, OverflowError, RecursionError, subprocess.SubprocessError, KeyboardInterrupt):
        print("AC13 collection failed", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
