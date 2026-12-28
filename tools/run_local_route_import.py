"""Exercise a reviewed import and a cold controller read on a disposable Actions AVD."""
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
    if name not in ("import", "restore"):
        raise FixtureError("unknown stage")
    check_target()
    raw = adb("shell", "am", "instrument", "-w", "-e", "localRoutePhase", name, DRIVER, timeout=75)
    fields = [line.strip() for line in raw.splitlines() if line.startswith(b"INSTRUMENTATION_")]
    marker = b"INSTRUMENTATION_RESULT: localRoutePhase=" + name.encode("ascii") + b"_ok"
    # Allow status lines from the runner, never a second final value or a conflicting end code.
    results = [line for line in fields if line.startswith(b"INSTRUMENTATION_RESULT: localRoutePhase=")]
    codes = [line for line in fields if line.startswith(b"INSTRUMENTATION_CODE:")]
    if (results != [marker] or codes != [b"INSTRUMENTATION_CODE: -1"] or fields[-1] != codes[0] or
            b"INSTRUMENTATION_FAILED" in raw or b"INSTRUMENTATION_ABORTED" in raw or
            b"INSTRUMENTATION_RESULT: shortMsg=" in raw):
        # Only known stage names, never arbitrary runner responses.
        for stage in FAILURES:
            if results == [b"INSTRUMENTATION_RESULT: localRoutePhase=" + stage.encode("ascii")]:
                raise FixtureError(name + " rejected at " + stage)
        raise FixtureError(name + " did not return its unique success receipt")


def run():
    started = time.monotonic()
    phase("import")
    check_target()
    adb("shell", "am", "force-stop", PACKAGE)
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
    phase("restore")
    # Reject a slow run where the ten-minute review could already have expired.
    # The stale-install failure must demonstrate loss of the in-memory review.
    if time.monotonic() - started >= 600:
        raise FixtureError("review lifetime exceeded")
    print("Local route import, controller retirement and cold restore passed", flush=True)


if __name__ == "__main__":
    try:
        run()
    except (OSError, subprocess.SubprocessError, FixtureError) as error:
        print("Local route acceptance failed:", str(error) if isinstance(error, FixtureError) else "runner unavailable",
              file=sys.stderr)
        raise SystemExit(1) from None
