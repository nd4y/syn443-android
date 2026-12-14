"""Offline consistency checks for the resource series in AC13. No device I/O."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys


MIN_INTERVAL_MS = 30_000  # ResourceSampler.MIN_INTERVAL_MS
DURATION_MS = {"mixed": 24 * 3_600_000, "idle": 8 * 3_600_000}
ROLES = ("controller", "engine")
MAX_BYTES = 8 * 1024 * 1024  # Parser limit, not a product resource target.
LONG_MAX = (1 << 63) - 1


class InvalidReceipt(ValueError):
    """Only fixed reasons may reach the operator console."""


def require(condition, reason):
    if not condition:
        raise InvalidReceipt(reason)


def fields(value, names):
    require(type(value) is dict and value.keys() == set(names.split()), "fields")


def number(value, low=0, high=LONG_MAX):
    require(type(value) is int and low <= value <= high, "counter")
    return value


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate_key")
        result[key] = value
    return result


def reject_number(_):
    raise InvalidReceipt("not_integer")


def integer(text):
    require(len(text) <= 19 and not text.startswith("-"), "integer_range")
    return number(int(text))


def read_receipt(raw, sha256):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, "size")
    require(type(sha256) is str and hashlib.sha256(raw).hexdigest() == sha256, "digest")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_int=integer,
                          parse_float=reject_number, parse_constant=reject_number)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise InvalidReceipt("json") from None


def check_process(row, role, current, previous):
    fields(row, "role state cpuTimeMs rssBytes threads fileDescriptors window")
    require(row["role"] == role and row["state"] == "available", "process")
    cpu = number(row["cpuTimeMs"])
    require(number(row["rssBytes"]) % 1024 == 0, "rss_units")
    if row["threads"] is not None:
        number(row["threads"], 1, (1 << 31) - 1)
    if row["fileDescriptors"] is not None:
        number(row["fileDescriptors"], 0, 4096)
    window = row["window"]
    fields(window, "state elapsedMs awakeMs cpuMs cpuPermille")
    if previous is None and window["state"] == "baseline":
        require(all(window[k] is None for k in ("elapsedMs", "awakeMs", "cpuMs", "cpuPermille")), "baseline")
        return

    # The first uncached sample may already have a measured window. Only the
    # following windows can be checked against a preceding in-series sample.
    require(window["state"] == "measured", "discontinuity")
    elapsed = number(window["elapsedMs"], MIN_INTERVAL_MS, current["sampledElapsedMs"])
    awake = number(window["awakeMs"], 0, min(elapsed, current["sampledUptimeMs"]))
    used = number(window["cpuMs"], 0, cpu)
    # Match Window.cpuPermille, including JVM Double arithmetic and truncation.
    require(number(window["cpuPermille"]) == int(float(used) * 1000 / elapsed), "cpu_rate")
    if previous is not None:
        prior = previous["processes"][ROLES.index(role)]
        wall_delta = current["sampledElapsedMs"] - previous["sampledElapsedMs"]
        up_delta = current["sampledUptimeMs"] - previous["sampledUptimeMs"]
        require(0 <= up_delta <= wall_delta + previous["clockReadSpanMs"] + 1, "clock")
        require((elapsed, awake, used) == (wall_delta, min(wall_delta, up_delta),
                                          cpu - prior["cpuTimeMs"]), "window")


def check_resources(report, previous):
    fields(report, "schemaVersion sampledElapsedMs sampledUptimeMs clockReadSpanMs sampleAgeMs cached minIntervalMs processes")
    require(number(report["schemaVersion"]) == 1, "resource_version")
    require(report["cached"] is False and number(report["sampleAgeMs"]) == 0, "stale")
    require(number(report["minIntervalMs"]) == MIN_INTERVAL_MS, "sampler_interval")
    elapsed = number(report["sampledElapsedMs"])
    number(report["sampledUptimeMs"], 0, elapsed)
    number(report["clockReadSpanMs"], 0, min(1000, elapsed))
    rows = report["processes"]
    require(type(rows) is list and len(rows) == len(ROLES), "roles")
    for role, row in zip(ROLES, rows):
        check_process(row, role, report, previous)
    return elapsed


def validate(raw, *, sha256, session, scenario, interval_ms, late_ms):
    """Use the independent run plan and digest, never limits from the receipt."""
    require(type(session) is str and re.fullmatch("[0-9a-f]{32}", session), "session")
    require(type(scenario) is str and scenario in DURATION_MS, "scenario")
    duration = DURATION_MS[scenario]
    number(interval_ms, MIN_INTERVAL_MS, duration)
    # Schedule from the original start, including a final partial slot.
    final_gap = duration % interval_ms or interval_ms
    number(late_ms, 0, final_gap - 1)
    require(final_gap + late_ms >= MIN_INTERVAL_MS, "sampler_interval")
    count = 1 + (duration + interval_ms - 1) // interval_ms

    record = read_receipt(raw, sha256)
    fields(record, "schemaVersion scenario samples")
    require(number(record["schemaVersion"]) == 1 and record["scenario"] == scenario, "plan")
    samples = record["samples"]
    require(type(samples) is list and len(samples) == count, "sample_count")
    previous = None
    summary = {}
    for index, sample in enumerate(samples):
        fields(sample, "session bootCount generation resources")
        require(sample["session"] == session, "session")
        owner = (number(sample["bootCount"]), number(sample["generation"], 1))
        resources = sample["resources"]
        elapsed = check_resources(resources, previous)
        if index == 0:
            start, initial_owner = elapsed, owner
        require(owner == initial_owner, "ownership")
        due = min(index * interval_ms, duration)
        require(due <= elapsed - start <= due + late_ms, "schedule")
        for row in resources["processes"]:
            rss = row["rssBytes"]
            stats = summary.setdefault(row["role"], {"firstRssBytes": rss, "peakRssBytes": rss, "cpuMs": 0})
            stats["lastRssBytes"] = rss
            stats["peakRssBytes"] = max(stats["peakRssBytes"], rss)
            if previous is not None:
                stats["cpuMs"] += row["window"]["cpuMs"]
        previous = resources

    return {"resourceSeries": "consistent", "physicalAcceptance": "not_evaluated",
            "scenario": scenario, "samples": count, "elapsedMs": elapsed - start, "roles": summary}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise InvalidReceipt("arguments")


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--sha256", required=True, action="append")
    parser.add_argument("--session", required=True, action="append")
    parser.add_argument("--scenario", required=True, action="append", choices=tuple(DURATION_MS))
    parser.add_argument("--interval-ms", type=int, required=True, action="append")
    parser.add_argument("--late-ms", type=int, required=True, action="append")
    try:
        args = vars(parser.parse_args(argv))
        path = args.pop("receipt")
        require(all(len(values) == 1 for values in args.values()), "arguments")
        with path.open("rb") as source:
            raw = source.read(MAX_BYTES + 1)
        plan = {key: values[0] for key, values in args.items()}
        print(json.dumps(validate(raw, **plan), sort_keys=True))
        return 0
    except InvalidReceipt as error:
        print("Invalid AC13 resource series (" + str(error) + ")", file=sys.stderr)
    except (OSError, ValueError, OverflowError):
        print("Unreadable AC13 resource series", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
