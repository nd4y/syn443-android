"""Verify the isolated NetBird interrupted-registration run without publishing its log."""
import json
import math
import re
import sys
from pathlib import Path

from recovery_slo import unique_fields

PACKAGE = "io.syn443/netbird-hosted"
TEST = "TestHostedNetBirdRegistrationInterruption"
CASES = (
    TEST + "/accepted_before_start_commit",
    TEST + "/process_stopped_with_attempt_only",
    TEST + "/same_peer_keyless_delivery",
)
# -test.v=test2json flushes sequential subtests as each one finishes.
EXPECTED = (
    ("start", None), ("run", TEST),
    *((action, case) for case in CASES for action in ("run", "pass")),
    ("pass", TEST), ("pass", None),
)
MAX_BYTES = 4 * 1024 * 1024
MAX_LINE = 16 * 1024
MAX_EVENTS = 16_384


def _invalid_constant(_):
    raise ValueError


def _event(line):
    record = json.loads(line.decode("utf-8"), object_pairs_hook=unique_fields,
                        parse_constant=_invalid_constant)
    if not isinstance(record, dict) or record.get("Package") != PACKAGE:
        raise ValueError
    if record.keys() - {"Action", "Package", "Time", "Test", "Output", "Elapsed"}:
        raise ValueError
    action, case = record.get("Action"), record.get("Test")
    if not isinstance(action, str) or ("Test" in record and not isinstance(case, str)):
        raise ValueError
    if "Time" in record and (not isinstance(record["Time"], str) or not 1 <= len(record["Time"]) <= 64):
        raise ValueError
    if "Elapsed" in record:
        elapsed = record["Elapsed"]
        if action not in ("pass", "fail", "skip") or type(elapsed) not in (int, float) or not math.isfinite(elapsed) or elapsed < 0:
            raise ValueError
    # Output is opaque. It can never supply an event, a stage name or a diagnosis.
    if action == "output":
        if not isinstance(record.get("Output"), str):
            raise ValueError
    elif "Output" in record:
        raise ValueError
    return action, case, record.get("Output")


# The following labels can narrow a failed stage. They cannot establish
# success, and no free-form text is ever copied to the report.
PROBLEMS = {
    CASES[0]: {
        "sender exited during registration": "sender_exit",
        "sender did not report acceptance": "sender_timeout",
        "provider did not record two unique peer assignments and one use each": "provider_assignment",
        "missing sealed sender identity": "identity_missing",
        "interruption happened after the owner committed success": "late_interruption",
    },
    CASES[2]: {
        "existing peer did not reconnect without setup": "keyless_reconnect",
        "fresh live receipt did not match the interrupted owner": "changed_identity",
        "keyless Start did not commit the correct owner": "owner_commit",
        "keyless recovery did not deliver exactly once over P2P": "delivery",
        "provider assignments or setup usage changed": "changed_provider",
    },
}


def failure(stream, exit_code):
    """Return only a fixed failure label, or None once the entire run is verified."""
    step = size = count = 0
    active = []
    details = {}
    try:
        while line := stream.readline(MAX_LINE + 1):
            size += len(line)
            count += 1
            if len(line) > MAX_LINE or size > MAX_BYTES or count > MAX_EVENTS:
                return "size_limit"
            if step == len(EXPECTED) or not line.endswith(b"\n"):
                return "invalid_report"
            action, case, output = _event(line)
            if action == "output":
                if step == 0 or (case is not None and case not in active):
                    return "invalid_report"
                if case in PROBLEMS:
                    frame = re.fullmatch(r"overlay_interruption_test[.]go:[1-9][0-9]{0,5}: (.{1,96})", output.strip())
                    if frame and frame[1] in PROBLEMS[case]:
                        details[case] = PROBLEMS[case][frame[1]] if case not in details else None
                continue
            if action == "fail" and EXPECTED[step] == ("pass", case) and details.get(case):
                return case + " " + details[case]
            if (action, case) != EXPECTED[step]:
                return EXPECTED[step][1] or "package"
            if case is not None:
                if action == "run":
                    active.append(case)
                else:
                    active.pop()
            step += 1
    except (ValueError, OverflowError, RecursionError, OSError):
        return "invalid_report"
    if step != len(EXPECTED):
        return EXPECTED[step][1] or "package"
    if type(exit_code) is not int or exit_code != 0:
        return "process"
    return None


def main(args):
    reason = "invalid_input"
    try:
        if len(args) == 2 and re.fullmatch(r"0|[1-9][0-9]{0,2}", args[1]):
            path = Path(args[0])
            if not path.is_symlink() and path.is_file() and path.stat().st_size <= MAX_BYTES:
                with path.open("rb") as stream:
                    reason = failure(stream, int(args[1]))
    except (OSError, ValueError, OverflowError):
        reason = "invalid_input"
    if reason is not None:
        print("FAILED", reason)
        return 1
    for case in (*CASES, TEST):
        print(case, "PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
