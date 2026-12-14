"""Directional timing for a predeclared known-good handover plan (ENG-07).

The caller verifies the physical underlay and fresh application traffic.
This summary covers the timed cycles only. It cannot establish AC12 acceptance.
"""

_TRANSPORTS = ("CELLULAR", "WIFI")
_FIELDS = {"index", "transport", "outcome", "elapsedMs"}
_INVALID = "Invalid handover evidence"
_TARGET_MS = 15_000
_DEADLINE_MS = 65_000


def _valid_interval(outcome, elapsed):
    if outcome in ("not_started", "underlay_unavailable"):
        return elapsed is None
    if type(elapsed) is not int:
        return False
    if outcome == "passed":
        return 0 < elapsed <= _DEADLINE_MS
    if outcome == "timeout":
        return elapsed >= _DEADLINE_MS
    return outcome == "failed" and elapsed >= 0


def _measurement(row, index, target):
    if (type(row) is not dict or len(row) != len(_FIELDS)
            or any(type(key) is not str for key in row) or row.keys() != _FIELDS):
        raise ValueError(_INVALID)
    outcome, elapsed = row["outcome"], row["elapsedMs"]
    if (type(row["index"]) is not int or row["index"] != index
            or type(row["transport"]) is not str or row["transport"] != target
            or type(outcome) is not str or not _valid_interval(outcome, elapsed)):
        raise ValueError(_INVALID)
    return outcome, elapsed


def summarize(rows, *, cycles, first_target):
    """Count a missing suffix as not started and keep the full denominator per target.

    above15s counts successful recoveries over the target. A failure or missing
    measurement prevents that direction from reporting a percentile.
    """
    if (type(cycles) is not int or not 1 <= cycles <= 50
            or type(first_target) is not str or first_target not in _TRANSPORTS
            or type(rows) is not list or len(rows) > 2 * cycles):
        raise ValueError(_INVALID)

    directions = {
        target: {"planned": cycles, "passed": 0, "failed": 0, "timeout": 0,
                 "underlay_unavailable": 0, "not_started": 0, "above15s": 0, "p95Ms": None}
        for target in _TRANSPORTS
    }
    timings = {target: [] for target in _TRANSPORTS}
    start = _TRANSPORTS.index(first_target)
    for position in range(2 * cycles):
        target = _TRANSPORTS[(start + position) % 2]
        counts = directions[target]
        if position >= len(rows):
            counts["not_started"] += 1
            continue
        outcome, elapsed = _measurement(rows[position], position + 1, target)
        counts[outcome] += 1
        if outcome == "passed":
            timings[target].append(elapsed)
            if elapsed > _TARGET_MS:
                counts["above15s"] += 1

    rank = (95 * cycles + 99) // 100
    for target, values in timings.items():
        if len(values) == cycles:
            directions[target]["p95Ms"] = sorted(values)[rank - 1]
    passed = all(d["p95Ms"] is not None and d["p95Ms"] <= _TARGET_MS for d in directions.values())
    return {"directions": directions, "sloPassed": passed}
