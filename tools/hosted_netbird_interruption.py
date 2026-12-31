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
LOCAL = "TestHostedNetBirdLocalRegistrationInterruption"
LOCAL_CASES = (
    LOCAL + "/accepted_before_start_commit",
    LOCAL + "/process_stopped_with_attempt_only",
    LOCAL + "/same_peer_keyless_recovery",
    LOCAL + "/local_peer_dns",
    LOCAL + "/local_peer_tcp_udp",
    LOCAL + "/same_assignments_after_retirement",
)


def _expected(root, cases):
    # -test.v=test2json flushes sequential subtests as each one finishes.
    return (
        ("start", None), ("run", root),
        *((action, case) for case in cases for action in ("run", "pass")),
        ("pass", root), ("pass", None),
    )


EXPECTED = _expected(TEST, CASES)
LOCAL_EXPECTED = _expected(LOCAL, LOCAL_CASES)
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
    LOCAL: {
        "invalid local router peer": "router_peer",
        "cannot encode local router": "router_config",
        "cannot construct local router": "router_construct",
        "cannot decode local router": "router_decode",
        "cannot initialize local router SDK": "router_sdk",
        "cannot start local router": "router_start",
        "missing recovery outbound": "router_outbound",
        "local router attempted a physical socket": "router_socket",
    },
    LOCAL_CASES[0]: {
        "sender exited during registration": "sender_exit",
        "sender did not report acceptance": "sender_timeout",
        "provider did not record two unique peer assignments and one use each": "provider_assignment",
        "missing local setup attempt": "attempt_missing",
        "local owner was not interrupted before registration commit": "late_interruption",
    },
    LOCAL_CASES[2]: {
        "existing peer did not reconnect without setup": "keyless_reconnect",
        "local recovery did not commit the original owner using IP-only bootstrap": "owner_commit",
    },
    LOCAL_CASES[3]: {
        "cold IP was not rejected by local router": "cold_route",
        "local router did not reject the cold IP in time": "cold_timeout",
        "local peer address was not cold before DNS": "cold_setup",
        "local DNS no longer identified the connected peer": "reverse_mapping",
        "local router lost the selected overlay path": "router_path",
        "local router challenge unavailable": "router_unavailable",
        "cold IP selected an outbound": "cold_outbound",
        "unassigned private DNS did not return a matching refusal": "zone_boundary",
        "unexpected physical DNS exchange": "physical_dns",
    },
    LOCAL_CASES[4]: {
        "routed keyless TCP delivery failed": "routed_tcp",
        "routed keyless UDP delivery failed": "routed_udp",
        "local router did not select the peer domain exactly once per transport": "routed_selection",
        "local router challenge failed": "routed_challenge",
        "local router did not retire the challenge": "routed_retirement",
        "local router challenge expired": "routed_deadline",
        "local router lost the selected overlay path": "router_path",
        "local router challenge unavailable": "router_unavailable",
        "cold IP selected an outbound": "cold_outbound",
        "keyless TCP delivery failed": "tcp",
        "keyless UDP delivery failed": "udp",
        "unexpected final delivery count or path": "delivery",
    },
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


def failure(stream, exit_code, *, local=False):
    """Return only a fixed failure label, or None once the entire run is verified."""
    expected = LOCAL_EXPECTED if local else EXPECTED
    step = size = count = 0
    active = []
    details = {}
    try:
        while line := stream.readline(MAX_LINE + 1):
            size += len(line)
            count += 1
            if len(line) > MAX_LINE or size > MAX_BYTES or count > MAX_EVENTS:
                return "size_limit"
            if step == len(expected) or not line.endswith(b"\n"):
                return "invalid_report"
            action, case, output = _event(line)
            if action == "output":
                if step == 0 or (case is not None and case not in active):
                    return "invalid_report"
                if case in PROBLEMS:
                    source = r"overlay_interruption_test"
                    if local:
                        source = r"overlay_(?:(?:local_)?interruption|local_router)_test"
                    frame = re.fullmatch(source + r"[.]go:[1-9][0-9]{0,5}: (.{1,96})", output.strip())
                    if frame and frame[1] in PROBLEMS[case]:
                        details[case] = PROBLEMS[case][frame[1]] if case not in details else None
                continue
            if (local and action == "fail" and case == LOCAL and details.get(case)
                    and expected[step] == ("run", LOCAL_CASES[2])):
                return case + " " + details[case]
            if action == "fail" and expected[step] == ("pass", case) and details.get(case):
                return case + " " + details[case]
            if (action, case) != expected[step]:
                return expected[step][1] or "package"
            if case is not None:
                if action == "run":
                    active.append(case)
                else:
                    active.pop()
            step += 1
    except (ValueError, OverflowError, RecursionError, OSError):
        return "invalid_report"
    if step != len(expected):
        return expected[step][1] or "package"
    if type(exit_code) is not int or exit_code != 0:
        return "process"
    return None


def main(args):
    local = bool(args) and args[0] == "--local"
    if local:
        args = args[1:]
    reason = "invalid_input"
    try:
        if len(args) == 2 and re.fullmatch(r"0|[1-9][0-9]{0,2}", args[1]):
            path = Path(args[0])
            if not path.is_symlink() and path.is_file() and path.stat().st_size <= MAX_BYTES:
                with path.open("rb") as stream:
                    reason = failure(stream, int(args[1]), local=local)
    except (OSError, ValueError, OverflowError):
        reason = "invalid_input"
    if reason is not None:
        print("FAILED", reason)
        return 1
    cases, root = (LOCAL_CASES, LOCAL) if local else (CASES, TEST)
    for case in (*cases, root):
        print(case, "PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
