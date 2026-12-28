"""Exercise a reviewed import or a cold schedule recovery on a disposable Actions AVD."""
import os
import subprocess
import sys
import time

PACKAGE = "io.syn443.android"
DRIVER = PACKAGE + ".test/io.syn443.android.EnrollmentDriver"
FAILURES = frozenset({
    "unsupported", "package_failed", "document_failed", "initial_failed", "package_check_failed",
    "stale_failed", "import_failed", "selection_failed", "pending_failed", "restore_failed",
    "replay_failed", "replacement_failed", "home_failed",
})
SCHEDULE_FAILURES = frozenset({
    "unsupported", "schedule_state_failed", "schedule_missing", "schedule_modes_failed", "schedule_replace_failed", "schedule_retire_failed",
})


class FixtureError(Exception):
    """Only fixed messages may reach the Actions log."""


def adb(*args, missing=False, timeout=15):
    result = subprocess.run(["adb", "-e", *args], capture_output=True, timeout=timeout)
    if missing and result.returncode == 1 and not result.stdout.strip() and not result.stderr.strip():
        return None
    if result.returncode:
        raise FixtureError("emulator command failed")
    return result.stdout.strip()


def check_target():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("SYN443_CI_AVD") != "syn443-ci":
        raise FixtureError("disposable Actions runner required")
    if (adb("emu", "avd", "name").splitlines() != [b"syn443-ci", b"OK"] or
            adb("shell", "getprop", "ro.hardware") not in (b"goldfish", b"ranchu")):
        raise FixtureError("unexpected emulator")


def phase(name):
    if name in ("import", "restore"):
        failures = FAILURES
    elif name == "seed":
        failures = ("unsupported", "seed_failed")
    elif name == "schedule":
        failures = SCHEDULE_FAILURES
    else:
        raise FixtureError("unknown stage")
    check_target()
    raw = adb("shell", "am", "instrument", "-w", "-e", "localRoutePhase", name, DRIVER,
              timeout=105 if name == "schedule" else 75)
    # These phases emit a terminal result only. Permit the framework's
    # empty stream marker, never traffic progress or another phase's result.
    fields = [line for line in raw.replace(b"\r\n", b"\n").split(b"\n") if line] if len(raw) <= 4096 else []
    empty_stream = b"INSTRUMENTATION_RESULT: stream="
    if empty_stream in fields[:-1]:
        fields.remove(empty_stream)
    prefix = b"INSTRUMENTATION_RESULT: localRoutePhase="
    success = b"schedule_modes_ok" if name == "schedule" else name.encode("ascii") + b"_ok"
    if fields == [prefix + success, b"INSTRUMENTATION_CODE: -1"]:
        return
    for stage in failures:
        if fields == [prefix + stage.encode("ascii"), b"INSTRUMENTATION_CODE: 0"]:
            raise FixtureError(name + " rejected at " + stage)
    raise FixtureError(name + " did not return its unique success receipt")


def run(arguments=()):
    mode = tuple(arguments)
    if mode not in ((), ("--schedule",)):
        raise FixtureError("unknown mode")
    schedule = mode == ("--schedule",)
    started = time.monotonic()
    phase("seed" if schedule else "import")
    check_target()
    if adb("shell", "am", "force-stop", PACKAGE):
        raise FixtureError("unexpected force-stop response")
    # This process owns both the transient review and the encrypted store.
    for attempt in range(10):
        pid = adb("shell", "pidof", PACKAGE + ":controller", missing=True)
        if pid is None:
            break
        if not pid or not all(p.isdigit() for p in pid.split()):
            raise FixtureError("controller retirement could not be verified")
        if attempt != 9:
            time.sleep(0.2)
    else:
        raise FixtureError("previous controller survived force-stop")
    if schedule:
        phase("schedule")
        print("Local subscription mode round trip preserved denial and both scheduled sources", flush=True)
        print("Local subscription seed, cold schedule recovery, replacement and retirement passed", flush=True)
        return
    phase("restore")
    # Reject a slow run where the ten-minute review could already have expired.
    # The stale-install failure must demonstrate loss of the in-memory review.
    if time.monotonic() - started >= 600:
        raise FixtureError("review lifetime exceeded")
    print("Local route import, controller retirement and cold restore passed", flush=True)


if __name__ == "__main__":
    try:
        run(sys.argv[1:])
    except (OSError, subprocess.SubprocessError, FixtureError) as error:
        print("Local route acceptance failed:", str(error) if isinstance(error, FixtureError) else "runner unavailable",
              file=sys.stderr)
        raise SystemExit(1) from None
