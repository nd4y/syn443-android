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


def observe(reader, *, cycles, first_target, revision, expected_config,
            emit, clock=time.monotonic_ns, sleep=time.sleep):
    # Declare the whole denominator before USB access. Do not collect only
    # completed transitions or promote a retry to a new first observation.
    rows = []
    rejected = {}
    summarize(rows, cycles=cycles, first_target=first_target)
    require(type(revision) is int and 0 < revision <= MAX_INT)
    require(type(expected_config) is str and re.fullmatch("[a-f0-9]{64}", expected_config))
    emit(dict(plan="known_good", cycles=cycles, firstTarget=first_target,
              underlayMs=UNDERLAY_MS, recoveryMs=RECOVERY_MS, targetMs=15_000))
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
            owner = reader.owned_for(target)
            if not owner or owner.transport != target or elapsed(clock, start) >= RECOVERY_MS:
                return None
            # A new VPN network may be created during recovery, but the
            # package identity must still match the initial successful probe.
            if owner_uid is None:
                owner_uid = owner.uid
            require(owner.uid == owner_uid)
            outcome = reader.probe()
            response_ms = elapsed(clock, start)
            end_owner = reader.owned_for(target)
            after, auth = checked_controls()
            if end_owner is None or end_owner.identity != owner.identity:
                reject("owner_changed", response_ms)
            elif not confirm_probe(before=before, after=after, auth=auth, tun_before=owner.tun,
                                   tun_after=end_owner.tun, **guard, **outcome):
                if not ready(after, **guard):
                    reject("after_not_ready", response_ms)
                elif after["networkEpoch"] != before["networkEpoch"]:
                    reject("epoch_changed", response_ms)
                else:
                    reject("confirmation_failed", response_ms)
            elif not reader.physical(target):
                reject("physical_changed", response_ms)
            else:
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
    return dict(summary, stage=stage, rows=rows, rejectedProbes=list(rejected.values()),
                sloPassed=stage == "complete" and summary["sloPassed"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--cycles", required=True, type=int, choices=range(1, 51))
    parser.add_argument("--first-target", required=True, choices=OTHER.keys())
    parser.add_argument("--revision", required=True, type=int)
    args = parser.parse_args(argv)

    def emit(value):
        print(json.dumps(value, separators=(",", ":")), flush=True)

    try:
        reader = UsbReader(os.environ["SYN443_USB_SERIAL"])
        result = observe(reader, cycles=args.cycles, first_target=args.first_target,
                         revision=args.revision, expected_config=os.environ["SYN443_CONFIG_SHA256"],
                         emit=emit)
        emit(result)
        return 0 if result["stage"] == "complete" and result["sloPassed"] else 1
    except (KeyError, ValueError, OSError, KeyboardInterrupt):
        print("Handover measurement unavailable", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
