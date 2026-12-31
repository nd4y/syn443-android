"""Sanitized timing evidence for one isolated Linux VLESS emergency attempt."""
import argparse
import json
import re
from collections import Counter
from pathlib import Path

from recovery_slo import ROOT, unique_fields, write

PACKAGE = "io.syn443/netbird-hosted"
TEST = "TestHostedNetBirdEmergencyRelay"
DNS_CASES = tuple(TEST + "/managed_peer_dns/resolver_" + name
                  for name in ("tcp", "udp", "tls", "https", "quic", "h3"))
CASES = (TEST + "/first_overlay_endpoint", TEST + "/second_overlay_endpoint",
         *DNS_CASES, TEST + "/managed_peer_dns", TEST + "/closed_vless_no_direct_fallback",
         TEST + "/managed_identity_restart_without_key", TEST)
SETUP_TIMEOUT_REASONS = {
    "local management did not return a server key over TLS",
    "second SDK peer did not publish both userspace listeners",
}
REASONS = SETUP_TIMEOUT_REASONS | {
    "management, signal and the same relayed SDK peer were not observed",
    "first nonce lacks relay and VLESS ingress evidence",
    "successful endpoint probes lack corroborating relay and VLESS ingress evidence",
    "previous NetBird SDK shutdown was not confirmed",
    "stopped managed owner retained a live registration",
    "closed VLESS entrance did not drain",
    "missing restored managed outbound",
    "managed peer did not reconnect over P2P without VLESS",
    "managed peer identity changed across transport restart",
    "managed restart did not prove one fresh delivery with VLESS closed",
    "missing or unbound managed registration",
    "managed registration read timed out",
    "invalid managed identity evidence",
    "second SDK peer did not supply a valid DNS name",
    "managed DNS peer identity did not match",
    "managed DNS transport unavailable",
    "managed numeric DNS exchange failed",
    "numeric DNS deadline",
    "numeric DNS packet too large",
    "numeric DNS certificate error",
    "numeric DNS transport timeout",
    "numeric DNS socket error",
    "numeric DNS transport error",
    "numeric DNS response identity",
    "numeric DNS response rejected",
    "numeric DNS peer counts",
    "numeric DNS inactive carrier",
    "numeric DNS network changed",
    "overlay QUIC datagram limit",
    "overlay QUIC reply before hello",
    "overlay QUIC invalid TLS identity",
    "overlay QUIC stream accepted",
    "overlay QUIC response written",
    "overlay QUIC accepted TLS",
    "overlay QUIC sent datagram",
    "overlay QUIC received hello",
    "overlay QUIC received datagram",
    "overlay QUIC no datagram",
    "managed numeric DNS assignment mismatch",
    "managed numeric DNS withdrawal did not stop routing",
    "managed numeric DNS route changed delivery counts",
    "managed numeric DNS cut was not verified",
    "invalid managed peer route",
    "managed router did not reject another assigned address",
    "managed TCP route did not reach the assigned peer over VLESS",
    "managed UDP route did not reach the assigned peer over VLESS",
    "managed route changed after VLESS closed",
    "physical DNS control failed",
    "SDK peer DNS A mismatch",
    "SDK peer DNS AAAA mismatch",
    "routed peer DNS A mismatch",
    "routed peer DNS AAAA mismatch",
    "unexpected physical DNS exchange",
    "closed VLESS peer DNS check failed",
    "routed peer DNS reply did not reach the assigned listener",
}
RESTART_STAGES = {
    "owner-stopped", "entrance-drained", "outbound-ready", "identity-confirmed",
    "sdk-Configured", "sdk-Starting", "sdk-Started", "sdk-Recovering", "sdk-NeedsAction",
    "sdk-unknown", "status-unavailable", "selected-route", "management-connected", "signal-connected",
    "relay-connected", "target-observed", "target-not-connected", "transport-p2p", "transport-relayed",
    "startup-tls", "startup-dns", "startup-timeout", "startup-transport", "startup-management",
    "startup-authorization", "startup-other", "reason-identity_unavailable", "reason-identity_metadata_unavailable",
    "reason-retry_checkpoint_invalid", "reason-capability_invalid", "reason-retry_scheduled",
    "reason-overlay_unavailable", "reason-enrollment_rejected", "reason-enrollment_required",
    "reason-state_unavailable", "reason-cleanup_unconfirmed",
}
DESTINATION = ROOT / "public-evidence/netbird-emergency/emergency-slo.json"
TARGET_MS = 30_000
FIXTURE_TIMEOUT_MS = 115_000
PREFIX = "SYN443_HOSTED_EMERGENCY"
MARKER = re.compile(r"overlay_wire_test\.go:\d+: " + PREFIX + r" (start|(measured|failed|timeout) ([0-9]{1,6}))")


def summarize(lines, exit_code):
    results, phases, reasons = Counter(), [], set()
    terminal = []
    invalid, timed_out, setup_timed_out = False, False, False
    for line in lines:
        try:
            record = json.loads(line, object_pairs_hook=unique_fields)
        except (TypeError, ValueError):
            if PREFIX in line:
                invalid = True
            continue
        if not isinstance(record, dict):
            continue
        case, action = record.get("Test"), record.get("Action")
        if case in CASES and action in ("pass", "fail", "skip"):
            results[case, action] += 1
            terminal.append((record.get("Package"), case))
        output = record.get("Output", "")
        if not isinstance(output, str):
            continue
        observed = {reason for reason in REASONS if reason in output}
        reasons.update(observed)
        if case == CASES[-2] and action == "output" and record.get("Package") == PACKAGE:
            stage = re.fullmatch(r"overlay_wire_test\.go:\d+: managed restart: ([a-zA-Z0-9_-]+)", output.strip())
            if stage and stage[1] in RESTART_STAGES:
                reasons.add("managed restart: " + stage[1])
        if case == TEST and action == "output" and observed & SETUP_TIMEOUT_REASONS:
            setup_timed_out = True
        timed_out |= output.startswith("panic: test timed out after ")
        if PREFIX in output:
            marker = (MARKER.fullmatch(output.strip()) if case == TEST and action == "output"
                      and record.get("Package") == PACKAGE else None)
            if not marker or len(phases) >= 2:
                invalid = True
            elif marker[1] == "start":
                phases.append(("start", None))
            else:
                phases.append((marker[2], int(marker[3])))

    if invalid or (phases and phases[0][0] != "start"):
        outcome, elapsed = "invalid_report", None
    elif len(phases) == 2:
        outcome, elapsed = phases[1]
        if elapsed is None or not 0 < elapsed <= FIXTURE_TIMEOUT_MS:
            outcome, elapsed = "invalid_report", None
    elif phases:
        outcome, elapsed = ("timeout" if timed_out else "interrupted"), None
    else:
        outcome, elapsed = ("setup_timeout" if timed_out or setup_timed_out else "not_started"), None
    # Require the peer DNS check before cutting VLESS and proving recovery.
    fixture_passed = (exit_code == 0 and terminal == [(PACKAGE, case) for case in CASES]
                      and results == Counter({(case, "pass"): 1 for case in CASES}))
    return report(outcome, elapsed, fixture_passed), results, reasons


def report(outcome, elapsed, fixture_passed):
    p95 = elapsed if fixture_passed and outcome == "measured" else None
    return {
        "schemaVersion": 1,
        "scenario": "hosted_linux_vless_emergency_overlay_start",
        "environment": "isolated_linux_loopback_fixture",
        "pathAvailability": "prepared_tls_vless_ingress_and_expected_sdk_peer",
        "start": "emergency_overlay_adapter_start_requested",
        "end": "first_nonce_echo_corroborated_by_expected_relay_and_vless_ingress",
        "percentileRule": "nearest_rank",
        "denominator": 1,
        "targetMs": TARGET_MS,
        "fixtureHardTimeoutMs": FIXTURE_TIMEOUT_MS,
        "fixturePassed": fixture_passed,
        "p95Ms": p95,
        "targetMet": None if p95 is None else p95 <= TARGET_MS,
        "samples": [{"outcome": outcome, "elapsedMs": elapsed}],
    }


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--consume", nargs=2, metavar=("RAW", "EXIT_CODE"))
    mode.add_argument("--ensure-report", action="store_true")
    args = parser.parse_args()
    if args.ensure_report:
        if not DESTINATION.exists():
            write(DESTINATION, report("unobserved", None, False))
        return
    raw, status = args.consume
    with Path(raw).open(encoding="utf-8") as stream:
        value, results, reasons = summarize(stream, int(status))
    write(DESTINATION, value)
    for case in CASES:
        print(case, "PASS" if results[case, "pass"] == 1 else "FAILED OR NOT REACHED")
    for reason in sorted(reasons):
        print(reason)
    if not value["fixturePassed"]:
        raise SystemExit("Hosted NetBird emergency relay proof failed")
    if value["p95Ms"] is None:
        raise SystemExit("Hosted NetBird emergency timing receipt missing or invalid")
    print("Hosted Linux emergency overlay timing:", value["p95Ms"], "ms")


if __name__ == "__main__":
    main()
