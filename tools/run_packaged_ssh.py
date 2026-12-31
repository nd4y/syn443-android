"""Pair the SSH diagnostic and a separate live TUN witness on a disposable Actions AVD."""
import base64
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import selectors
import subprocess
import sys
import time

from run_local_route_import import DRIVER, PACKAGE, FixtureError, adb, check_target
from run_local_route_traffic import remaining, stage
from run_vpn_process_faults import call, pid

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "tools" / "packaged_ssh_fixture"
PROGRAM = "syn443-packaged-ssh"
MARKER = "Packaged VLESS and pinned SSH channel, wrong host pin and direct-path traps passed"
TUN_MARKER = "Packaged SSH to XHTTP DNS witness, pin refusal and fallback traps passed"
KEY_PREFIX = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"


def runner():
    if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_OS") != "Linux"
            or os.environ.get("SYN443_CI_AVD") != "syn443-ci" or not os.environ.get("RUNNER_TEMP")):
        raise FixtureError("disposable Linux Actions runner required")
    base = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    if base == base.parent or not base.is_dir():
        raise FixtureError("temporary directory unavailable")
    return base


def source_pins():
    """The host peer uses the same SSH module and checksums as the Android engine."""
    bridge = ROOT / "native" / "bridge"
    current = (MODULE / "go.mod").read_text(encoding="utf-8")
    main = (bridge / "go.mod").read_text(encoding="utf-8")
    sums = (MODULE / "go.sum").read_text(encoding="utf-8").splitlines()
    known = (bridge / "go.sum").read_text(encoding="utf-8").splitlines()
    expected = []
    for name in ("golang.org/x/crypto", "golang.org/x/sys"):
        pattern = r"(?m)^[ \t]*(?:require )?" + re.escape(name) + r" (v[0-9.]+)(?: // indirect)?$"
        versions = re.findall(pattern, current)
        if len(versions) != 1 or versions != re.findall(pattern, main):
            raise FixtureError("SSH module pin mismatch")
        for suffix in (" ", "/go.mod "):
            lines = [line for line in known if line.startswith(name + " " + versions[0] + suffix)]
            if len(lines) != 1:
                raise FixtureError("SSH module checksum unavailable")
            expected.extend(lines)
    if sorted(sums) != sorted(expected) or re.search(r"(?m)^\s*(replace|exclude)\b", current):
        raise FixtureError("SSH module checksum mismatch")


def binary_digest(binary):
    if (binary.is_symlink() or not binary.is_file() or not os.access(binary, os.X_OK)
            or not 1 <= binary.stat().st_size <= 32 * 1024 * 1024):
        raise FixtureError("missing SSH fixture")
    return hashlib.sha256(binary.read_bytes()).hexdigest()


def build(base):
    binary = base / PROGRAM
    pin = binary.with_suffix(".sha256")
    if any(p.exists() or p.is_symlink() for p in (binary, pin)):
        raise FixtureError("destination already used")
    source_pins()
    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", CGO_ENABLED="0")
    for args in (["go", "vet", "-mod=readonly", "./..."],
                 ["go", "test", "-mod=readonly", "-count=1", "./..."],
                 ["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", str(binary), "."]):
        subprocess.run(args, cwd=MODULE, env=env, timeout=160, check=True)
    digest = binary_digest(binary)
    with pin.open("x", encoding="ascii") as output:
        output.write(digest)


def port(value):
    if not re.fullmatch(rb"[1-9][0-9]{3,4}", value) or not 1024 <= int(value) <= 65535:
        raise FixtureError("unexpected fixture port")
    return value.decode("ascii")


def launch_args(data):
    match = re.fullmatch(rb"READY ([0-9]{4,5}) ([A-Za-z0-9+/]{68}) ([A-Za-z0-9+/]{68})\n", data)
    if not match or match[2] == match[3]:
        raise FixtureError("invalid server startup receipt")
    for value in (match[2], match[3]):
        key = base64.b64decode(value, validate=True)
        if len(key) != 51 or not key.startswith(KEY_PREFIX) or key[-32:] == bytes(32):
            raise FixtureError("invalid public fixture key")
    # Only the ephemeral public pins and a loopback port cross into the AVD.
    return ("shell", "am", "instrument", "-w", "-e", "packagedSshPort", port(match[1]),
            "-e", "packagedSshHost", match[2].decode("ascii"),
            "-e", "packagedSshOther", match[3].decode("ascii"), DRIVER)


class DeviceRejection(FixtureError):
    def __init__(self, step):
        self.step = step
        super().__init__("device rejected at " + step)


def device_channel(device):
    lines = [s for s in device.replace(b"\r\n", b"\n").split(b"\n") if s] if len(device) <= 4096 else []
    empty = b"INSTRUMENTATION_RESULT: stream="
    if empty in lines[:-1]:
        lines.remove(empty)
    if len(lines) == 2 and lines[1] == b"INSTRUMENTATION_CODE: 0":
        failure = re.fullmatch(
            rb"INSTRUMENTATION_RESULT: packagedSsh=failed-"
            rb"(setup|permission|(?:valid|invalid)-(?:entry|header(?:-(?:vless|options|connect|marker|response))?|"
            rb"check|outcome|close|traps|"
            rb"(?:outbound|inbound)(?:-(?:prefix|read(?:-(?:timeout|reset|socket|io|empty|progress|limit))?|"
            rb"write|shutdown))?))", lines[0])
        if failure:
            raise DeviceRejection(failure[1].decode("ascii"))
    if len(lines) != 2 or lines[1] != b"INSTRUMENTATION_CODE: -1":
        raise FixtureError("missing device success")
    match = re.fullmatch(rb"INSTRUMENTATION_RESULT: packagedSsh=passed-([0-9]{4,5})", lines[0])
    if not match:
        raise FixtureError("missing device channel")
    port(match[1])
    return match[1]


def verify_receipts(device, host):
    if host != b"PASS " + device_channel(device) + b"\n":
        raise FixtureError("unmatched SSH channel")


def read_reply(stream, deadline, startup):
    """Use one unbuffered pipe. Require EOF after the single terminal receipt."""
    data = bytearray()
    limit = 192 if startup else 16
    with selectors.DefaultSelector() as selector:
        selector.register(stream, selectors.EVENT_READ)
        while True:
            if not selector.select(remaining(deadline)):
                raise FixtureError("SSH peer deadline exceeded")
            part = os.read(stream.fileno(), limit + 1 - len(data))
            if not part:
                if startup:
                    raise FixtureError("SSH peer did not start")
                return bytes(data)
            data.extend(part)
            if len(data) > limit:
                raise FixtureError("excessive SSH peer output")
            if startup and b"\n" in data:
                return bytes(data)


def rejected_peer_result(server, deadline, *, drain):
    """Diagnose a failed device receipt. Never substitute a host result for it."""
    try:
        # A late SYN2 read failure can precede the peer's 300 ms quiet check.
        # Bound the entire observation, including EOF on both small pipes.
        cutoff = min(deadline, time.monotonic() + 0.5)
        code = server.poll()
        if code is None:
            if not drain:
                return "pending"
            code = server.wait(timeout=remaining(cutoff))
        result = read_reply(server.stdout, cutoff, False)
        error = read_reply(server.stderr, cutoff, False)
        if code == 0 and not error:
            match = re.fullmatch(rb"PASS ([0-9]{4,5})\n", result)
            if match:
                port(match[1])
                return "pass_unpaired"
        if code == 1 and not result:
            return {b"wrong_pin_eof\n": "wrong_pin_eof", b"wrong_pin\n": "wrong_pin",
                    b"handshake\n": "handshake"}.get(error, "unknown")
    except subprocess.TimeoutExpired:
        return "pending"
    except Exception:
        # An invalid, excessive or unavailable diagnostic cannot replace the
        # original failure or disclose any bytes or exception detail.
        pass
    return "unknown"


@contextmanager
def peer(base, *, tun=False):
    binary = base / PROGRAM
    pin = binary.with_suffix(".sha256")
    if (pin.is_symlink() or not pin.is_file() or pin.stat().st_size != 64
            or pin.read_text(encoding="ascii") != binary_digest(binary)):
        raise FixtureError("unverified SSH fixture")
    command = [str(binary), "tun"] if tun else [str(binary)]
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          bufsize=0, stderr=subprocess.DEVNULL if tun else subprocess.PIPE) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.kill()


def fixture_api():
    check_target()
    # Match the matrix entry, not merely a supported Android version.
    expected = {"29": b"29", "35": b"35", "37.0": b"37"}.get(os.environ.get("SYN443_SSH_MATRIX_API"))
    if expected is None or adb("shell", "getprop", "ro.build.version.sdk") != expected:
        raise FixtureError("unexpected fixture API")


def reverse_routes():
    """Reject ambiguous output; never remove a mapping owned by another test."""
    raw = adb("reverse", "--list")
    if len(raw) > 16384 or any(c not in (9, 10, 13) and not 32 <= c <= 126 for c in raw):
        raise FixtureError("invalid reverse list")
    routes = {}
    for line in raw.splitlines():
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) != 3 or fields[1] in routes or len(routes) >= 64:
            raise FixtureError("ambiguous reverse mapping")
        routes[fields[1]] = fields[2]
    return routes


@contextmanager
def tun_peer():
    """Only the lifecycle phase may use this fixed host-to-AVD loopback bridge."""
    base = runner()
    fixture_api()
    with peer(base, tun=True) as server:
        args = launch_args(read_reply(server.stdout, time.monotonic() + 5, True))
        _, _, number, _, _, host, _, _, other = args[4:-1]
        endpoint = "tcp:" + number
        route = endpoint.encode("ascii")
        before = reverse_routes()
        if route in before:
            raise FixtureError("reverse mapping already present")
        adb("reverse", "--no-rebind", endpoint, endpoint)
        try:
            if reverse_routes() != {**before, route: route}:
                raise FixtureError("incomplete reverse mapping")
            # The diagnostic packagedSsh* keys trigger a different driver.
            yield ["-e", "tunSshPort", number, "-e", "tunSshHost", host, "-e", "tunSshOther", other]
            deadline = time.monotonic() + 8
            result = read_reply(server.stdout, deadline, False)
            if result != b"PASS TUN\n" or server.wait(timeout=remaining(deadline)) != 0:
                raise FixtureError("missing SSH tunnel receipt")
        finally:
            if reverse_routes().get(route) != route:
                raise FixtureError("reverse mapping ownership lost")
            adb("reverse", "--remove", endpoint)
            if reverse_routes() != before:
                raise FixtureError("reverse mapping cleanup failed")
    print(TUN_MARKER, flush=True)


def fresh():
    fixture_api()
    # A new controller has no phase until its first intent.
    state = call("status", timeout=12)
    if not (state.get("desiredOn") is False and state.get("phase", "Off") == "Off"
            and type(state.get("generation")) is int and state["generation"] == 0
            and state.get("engineStateKnown") is True and state.get("engineActive") is False
            and not pid(":engine", timeout=5)):
        raise FixtureError("unexpected engine authority")


def prepare_standalone_network(base):
    # The preceding reinstall clears grants from the separate traffic fixture.
    # This diagnostic alone connects to the emulator's host alias. Its two APKs
    # are removed by the shell harness even when the exchange fails.
    if os.environ.get("SYN443_SSH_MATRIX_API") != "37.0":
        return
    if runner() != base or PACKAGE != "io.syn443.android":
        raise FixtureError("unexpected standalone fixture")
    fixture_api()
    # adb -e must resolve exactly one emulator. Pin that same serial for the
    # only permission change, scoped to the debug target in the primary user.
    serial = adb("get-serialno")
    if not re.fullmatch(rb"emulator-[1-9][0-9]{0,4}", serial):
        raise FixtureError("unexpected standalone emulator")
    uid = adb("shell", "run-as", PACKAGE, "id", "-u")
    if not re.fullmatch(rb"1[0-9]{4}", uid):
        raise FixtureError("unexpected standalone UID")
    fixture_api()
    if adb("get-serialno") != serial:
        raise FixtureError("standalone emulator changed")
    result = subprocess.run(["adb", "-s", serial.decode("ascii"), "shell", "pm", "grant", "--user", "0",
                             PACKAGE, "android.permission.ACCESS_LOCAL_NETWORK"], capture_output=True, timeout=15)
    if result.returncode or result.stdout.strip() or result.stderr.strip():
        raise FixtureError("standalone local network permission failed")
    if adb("get-serialno") != serial or adb("shell", "run-as", PACKAGE, "id", "-u") != uid:
        raise FixtureError("standalone target changed")


def run(base):
    with stage("preflight"):
        prepare_standalone_network(base)
        fresh()
    with stage("host and packaged SSH"), peer(base) as server:
        deadline = time.monotonic() + 70
        args = launch_args(read_reply(server.stdout, time.monotonic() + 5, True))
        reply = adb(*args, timeout=min(54, remaining(deadline)))
        # Do not keep a waiting listener alive on an early device failure.
        try:
            device_channel(reply)
        except DeviceRejection as failure:
            outcome = rejected_peer_result(server, deadline, drain=failure.step.startswith("invalid-inbound-read-"))
            raise FixtureError(f"{failure} (peer={outcome})") from None
        result = read_reply(server.stdout, deadline, False)
        if server.wait(timeout=remaining(deadline)) != 0:
            raise FixtureError("SSH fixture refused the exchange")
        if read_reply(server.stderr, deadline, False):
            raise FixtureError("unexpected SSH fixture diagnostics")
        verify_receipts(reply, result)
    with stage("retirement"):
        fresh()
    print(MARKER, flush=True)


def main(args):
    try:
        if args == ["prepare"]:
            build(runner())
        elif args == ["run"]:
            run(runner())
        else:
            raise FixtureError("unknown mode")
        return 0
    except FixtureError as error:
        print("Packaged SSH failed:", str(error), file=sys.stderr)
    except Exception:
        print("Packaged SSH failed: runner unavailable", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
