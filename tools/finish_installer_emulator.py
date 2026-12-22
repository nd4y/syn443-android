"""Bound shutdown of the one disposable installer AVD inside a hosted CI job."""
import os
from pathlib import Path
import select
import signal
import subprocess


SERIAL = "emulator-5554"
AVD = "syn443-ci"


def owned_emulator(process, sdk):
    """Only the runner's SDK QEMU with the exact AVD and console port."""
    try:
        path = (process / "exe").resolve(strict=True)
        expected = sdk.resolve(strict=True) / "emulator/qemu/linux-x86_64"
        if (process.stat().st_uid != os.geteuid() or path.parent != expected
                or path.name not in {"qemu-system-x86_64", "qemu-system-x86_64-headless"}):
            return False
        argv = (process / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")[1:]
        return (argv.count(b"-avd") == argv.count(b"-port") == 1
                and argv[argv.index(b"-avd") + 1] == AVD.encode()
                and argv[argv.index(b"-port") + 1] == b"5554")
    except (OSError, IndexError, RuntimeError):
        return False


def require_fixture(env, adb):
    if (env.get("GITHUB_ACTIONS") != "true" or env.get("SYN443_RUNNER") != "github-hosted"
            or env.get("SYN443_CI_AVD") != AVD or env.get("RUNNER_OS") != "Linux"):
        raise RuntimeError("Expected disposable Linux installer runner")
    if (adb("emu", "avd", "name").splitlines() != [AVD, "OK"]
            or adb("shell", "getprop", "ro.build.version.sdk").strip() != "35"):
        raise RuntimeError("Unexpected installer AVD")


def stop(adb, wait, send):
    # Closing the console is only a request. The runner may otherwise keep
    # waiting for a QEMU process whose output pipes have stayed open.
    response = adb("emu", "kill")
    if not response.startswith("OK"):
        raise RuntimeError("Emulator did not acknowledge shutdown")
    if wait(30):
        return
    print("Installer emulator acknowledged shutdown but did not exit", flush=True)
    for sig, seconds in ((signal.SIGTERM, 10), (signal.SIGKILL, 5)):
        try:
            send(sig)
        except ProcessLookupError:
            pass
        if wait(seconds):
            return
    raise RuntimeError("Installer emulator exit could not be confirmed")


def main():
    def adb(*args):
        result = subprocess.run(["adb", "-s", SERIAL, *args], timeout=15, capture_output=True, check=True)
        return result.stdout.decode("utf-8")

    require_fixture(os.environ, adb)
    sdk = Path(os.environ["ANDROID_HOME"])
    matches = [p for p in Path("/proc").iterdir() if p.name.isdigit() and owned_emulator(p, sdk)]
    if len(matches) != 1:
        # Other SDK launch layouts stay under the action's own cleanup.
        print("Installer emulator not uniquely identified, deferring to runner shutdown", flush=True)
        return
    proc = matches[0]
    fd = os.pidfd_open(int(proc.name))
    try:
        if not owned_emulator(proc, sdk):
            raise RuntimeError("Installer process changed")
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        stop(adb, lambda seconds: bool(poller.poll(seconds * 1000)),
             lambda sig: signal.pidfd_send_signal(fd, sig))
        print("Installer emulator exit confirmed", flush=True)
    finally:
        os.close(fd)


if __name__ == "__main__":
    main()
