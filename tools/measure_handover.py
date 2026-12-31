"""Observe a planned known-good handover without changing radios or VPN intent."""
import argparse
import json
import os
import re
import sys
import time

from handover_metrics import summarize
from handover_probe import authorized, confirm_probe, ready
from handover_usb import UsbReader

OTHER = {"CELLULAR": "WIFI", "WIFI": "CELLULAR"}
RECOVERY_MS = 65_000
UNDERLAY_MS = 90_000
MAX_INT = (1 << 53) - 1


def require(condition):
    if not condition:
        raise ValueError("Invalid handover state")


def elapsed(clock, start):
    delta = clock() - start
    require(delta >= 0)
    return (delta + 999_999) // 1_000_000


def _controls(reader):
    # Keep sequential readers compatible. A failed pair must never be retried
    # as individual calls, which could mix two different observations.
    pair = getattr(reader, "status_and_auth", None)
    if pair is not None:
        return pair()
    return reader.status(), reader.auth()


def _transport_trace(outcome, milestones, start_ms, response_ms):
    # The USB reader also owns a remote address. Never merge the whole reader
    # result into evidence. Only closed, numeric timing and status fields leave it.
    keys = ("dnsMs", "tcpMs", "tlsMs", "ttfbMs", "totalMs")
    require(type(milestones) is dict and set(milestones) == set(keys))
    code, status = outcome["curl_exit"], outcome["http_status"]
    require(type(code) is int and 0 <= code <= 255)
    require(type(status) is int and (status == 0 or 100 <= status <= 599))
    require(0 <= start_ms <= response_ms)
    trace = dict(startMs=start_ms, responseMs=response_ms, curlExit=code, httpStatus=status)
    prev = 0
    missing = False
    for key in keys:
        value = milestones[key]
        if value is None:
            require(code != 0 and key != "totalMs")
            missing = True
        else:
            require(type(value) is int and prev <= value <= 10_000)
            require(value > 0 or key == "totalMs" and code != 0)
            require(not missing or key == "totalMs")
            prev = value
        trace[key] = value
    return trace


def _prior_checks(before, after):
    """Project only a fresh, correlated status sample. Never copy raw device fields."""
    def counter(n):
        return type(n) is int and 0 <= n <= MAX_INT

    sample = before.get("internetChecks")
    if (type(sample) is not dict or sample.get("current") is not True
            or not counter(sample.get("schemaVersion")) or sample["schemaVersion"] != 1
            or not counter(sample.get("ageMs")) or sample["ageMs"] > 30_000):
        return None
    batch = sample.get("lastBatch")
    if type(batch) is not dict or not counter(batch.get("sampledElapsedMs")):
        return None
    for name, source, current in (
        ("intentGeneration", before["generation"], after["generation"]),
        ("networkEpoch", before["networkEpoch"], after["networkEpoch"]),
        ("activationGeneration", before["policy"].get("activationGeneration"),
         after["policy"].get("activationGeneration")),
    ):
        if (not all(counter(v) for v in (source, current, batch.get(name)))
                or not source == current == batch[name]):
            return None
    checks = batch.get("checks")
    if type(checks) is not list or not 1 <= len(checks) <= 8:
        return None
    projected = []
    for index, row in enumerate(checks):
        if type(row) is not dict or not counter(row.get("index")) or row["index"] != index:
            return None
        outcome = row.get("outcome")
        retried = row.get("handshakeRetried", False)
        failure = row.get("firstHandshakeFailure")
        if (outcome not in ("PASS", "FAIL", "UNAVAILABLE", "CANCELLED", "DEADLINE")
                or type(retried) is not bool
                or "firstHandshakeFailure" in row and
                (not retried or failure not in ("EOF", "TIMEOUT", "TRANSPORT"))):
            return None
        projected.append(dict(outcome=outcome, handshakeRetried=retried, firstHandshakeFailure=failure))
    return dict(ageMs=sample["ageMs"], checks=projected)


def observe(reader, *, cycles, first_target, revision, expected_config,
            emit, clock=time.monotonic_ns, sleep=time.sleep, timings=False):
    # Declare the whole denominator before USB access. Do not collect only
    # completed transitions or promote a retry to a new first observation.
    rows = []
    traces = []
    rejected = {}
    require(type(timings) is bool)
    summarize(rows, cycles=cycles, first_target=first_target)
    require(type(revision) is int and 0 < revision <= MAX_INT)
    require(type(expected_config) is str and re.fullmatch("[a-f0-9]{64}", expected_config))
    plan = dict(plan="known_good", cycles=cycles, firstTarget=first_target,
                underlayMs=UNDERLAY_MS, recoveryMs=RECOVERY_MS, targetMs=15_000)
    if timings:
        plan["transportTimings"] = True
    emit(plan)
    target = OTHER[first_target]
    last_epoch = 0
    index = 0
    active = None
    stage = "baseline"
    try:
        require(reader.physical(target))
        initial, login = _controls(reader)
        generation = initial.get("generation")
        session = login.get("generation")
        require(type(generation) is int and 0 <= generation <= MAX_INT)
        require(type(session) is int and 0 < session <= MAX_INT and authorized(login, revision))

        def checked_controls():
            status, auth = _controls(reader)
            require(status.get("desiredOn") is True and type(status.get("generation")) is int
                    and status["generation"] == generation)
            require(authorized(auth, revision) and type(auth.get("generation")) is int
                    and auth["generation"] == session)
            return status, auth

        owner_uid = None

        def reject(reason, response_ms):
            # Only completed transition probes. Keep one local timing per
            # reason, never the device snapshots or the HTTPS response.
            if index:
                group = rejected.setdefault((index, reason), dict(
                    index=index, reason=reason, count=0, elapsedMs=response_ms))
                group["count"] += 1

        def sample(start):
            """Keep the HTTPS completion time only if the subsequent checks confirm its path."""
            nonlocal owner_uid
            before, _ = checked_controls()
            guard = dict(generation=generation, previous_epoch=last_epoch, transport=target,
                         revision=revision, expected_config=expected_config)
            if not ready(before, **guard):
                return None
            # VPN ownership and the usable underlying link must agree in one
            # snapshot on each side. Never reuse the initial link observation.
            timeline = traces[-1] if timings and index else None
            if timeline is not None and timeline["firstReadyMs"] is None:
                timeline["firstReadyMs"] = elapsed(clock, start)
            owner = reader.owned_for(target)
            if not owner or owner.transport != target or elapsed(clock, start) >= RECOVERY_MS:
                return None
            # A new VPN network may be created during recovery, but the
            # package identity must still match the initial successful probe.
            if owner_uid is None:
                owner_uid = owner.uid
            require(owner.uid == owner_uid)
            trace = None
            if timeline is not None:
                start_ms = elapsed(clock, start)
                if timeline["firstOwnedMs"] is None:
                    timeline["firstOwnedMs"] = start_ms
                if start_ms >= RECOVERY_MS:
                    return None
                timeline["attempts"] += 1
                timeline["last"] = None
                outcome, milestones = reader.probe_timed()
                response_ms = elapsed(clock, start)
                trace = _transport_trace(outcome, milestones, start_ms, response_ms)
                if timeline["first"] is None:
                    timeline["first"] = trace
                timeline["last"] = trace
            elif timings:
                # Validate curl support before asking for the first switch.
                start_ms = elapsed(clock, start)
                outcome, milestones = reader.probe_timed()
                response_ms = elapsed(clock, start)
                _transport_trace(outcome, milestones, start_ms, response_ms)
            else:
                outcome = reader.probe()
                response_ms = elapsed(clock, start)
            end_owner = reader.owned_for(target)
            after, auth = checked_controls()
            # Preserve check history even on a rejected curl attempt. This
            # diagnostic never grants credit or triggers a new device read.
            if (trace is not None and end_owner is not None and end_owner.identity == owner.identity
                    and ready(after, **guard)):
                checks = _prior_checks(before, after)
                if checks is not None:
                    trace["policyChecksBefore"] = checks

            def confirmed(snapshot):
                return confirm_probe(before=before, after=after, auth=auth, tun_before=owner.tun,
                                     tun_after=snapshot.tun, **guard, **outcome)

            if end_owner is None or end_owner.identity != owner.identity:
                reject("owner_changed", response_ms)
            elif not confirmed(end_owner):
                if not ready(after, **guard):
                    reject("after_not_ready", response_ms)
                elif after["networkEpoch"] != before["networkEpoch"]:
                    reject("epoch_changed", response_ms)
                else:
                    reject("confirmation_failed", response_ms)
            elif not reader.physical(target):
                reject("physical_changed", response_ms)
            else:
                # The control reads can outlast a switch to another network of
                # the same type. Check the original VPN and underlay again.
                final = reader.owned_for(target)
                if final is None or final.identity != owner.identity:
                    reject("owner_changed", response_ms)
                elif final.tun != end_owner.tun and not confirmed(final):
                    # An unrelated route change is harmless if the same remote
                    # address is still covered by this TUN.
                    reject("confirmation_failed", response_ms)
                else:
                    if trace is not None:
                        trace["validatedMs"] = elapsed(clock, start)
                    return after["networkEpoch"], response_ms
            return None

        # The initial working path is mandatory and excluded from p95.
        start = clock()
        baseline = sample(start)
        require(baseline is not None and baseline[1] <= RECOVERY_MS)
        last_epoch = baseline[0]
        for index in range(1, cycles * 2 + 1):
            target = OTHER[target]
            stage = "underlay"
            emit(dict(index=index, switchTo=target))
            started = clock()
            while not reader.physical(target):
                if elapsed(clock, started) >= UNDERLAY_MS:
                    break
                sleep(0.5)
            if elapsed(clock, started) >= UNDERLAY_MS:
                rows.append(dict(index=index, transport=target, outcome="underlay_unavailable",
                                 elapsedMs=None))
                break
            active = clock()
            stage = "recovery"
            if timings:
                traces.append(dict(index=index, transport=target, firstReadyMs=None, firstOwnedMs=None,
                                   attempts=0, first=None, last=None))
            while True:
                proof = sample(active) if elapsed(clock, active) < RECOVERY_MS else None
                ms = proof[1] if proof is not None else elapsed(clock, active)
                if proof is not None and ms <= RECOVERY_MS:
                    last_epoch = proof[0]
                    rows.append(dict(index=index, transport=target, outcome="passed",
                                     elapsedMs=max(1, ms)))
                    break
                if ms >= RECOVERY_MS:
                    rows.append(dict(index=index, transport=target, outcome="timeout", elapsedMs=ms))
                    break
                sleep(0.65)
            if rows[-1]["outcome"] != "passed":
                break
            emit(dict(result=rows[-1].copy()))
        stage = "complete" if len(rows) == cycles * 2 and rows[-1]["outcome"] == "passed" else stage
    except (ValueError, OSError, TypeError, KeyError, AttributeError, KeyboardInterrupt):
        if stage == "recovery" and len(rows) < index:
            rows.append(dict(index=index, transport=target, outcome="failed",
                             elapsedMs=elapsed(clock, active)))
        elif stage == "underlay" and len(rows) < index:
            rows.append(dict(index=index, transport=target, outcome="underlay_unavailable", elapsedMs=None))
    summary = summarize(rows, cycles=cycles, first_target=first_target)
    # An interrupted final emit may already have appended all the timings.
    report = dict(summary, stage=stage, rows=rows, rejectedProbes=list(rejected.values()),
                  sloPassed=stage == "complete" and summary["sloPassed"])
    if timings:
        report["transportTimings"] = traces
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--cycles", required=True, type=int, choices=range(1, 51))
    parser.add_argument("--first-target", required=True, choices=OTHER.keys())
    parser.add_argument("--revision", required=True, type=int)
    parser.add_argument("--timings", action="store_true", help="Include bounded numeric HTTPS stage timings")
    args = parser.parse_args(argv)

    def emit(value):
        print(json.dumps(value, separators=(",", ":")), flush=True)

    try:
        reader = UsbReader(os.environ["SYN443_USB_SERIAL"])
        result = observe(reader, cycles=args.cycles, first_target=args.first_target,
                         revision=args.revision, expected_config=os.environ["SYN443_CONFIG_SHA256"],
                         emit=emit, timings=args.timings)
        emit(result)
        return 0 if result["stage"] == "complete" and result["sloPassed"] else 1
    except (KeyError, ValueError, OSError, KeyboardInterrupt):
        print("Handover measurement unavailable", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
