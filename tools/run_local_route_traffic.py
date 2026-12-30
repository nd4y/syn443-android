"""Join a real TUN route decision to a single TCP exchange on a disposable Actions AVD."""
from contextlib import ExitStack, contextmanager
import os
import re
import secrets
import selectors
import socket
import subprocess
import sys
import time

import local_datagram_wire
from run_local_route_import import DRIVER, PACKAGE, FixtureError, adb, check_target
from run_vpn_process_faults import await_condition, call, vpn_stopped

PEER = PACKAGE + ".test"
RECEIVED = "cache/local-route-traffic-received"
FAILURES = frozenset({
    b"unsupported", b"package_failed", b"document_failed", b"import_failed",
    b"traffic_start_failed", b"traffic_match_failed", b"traffic_delivery_failed", b"local_permission_failed",
    b"traffic_reply_failed", b"traffic_selection_failed", b"traffic_seed_failed", b"traffic_addresses_failed",
})
# The ordinary engine is replaced only before the TCP fixture signals readiness.
ENGINE_FAILURES = frozenset({
    b"traffic_engine_initial_failed", b"traffic_engine_import_failed", b"traffic_engine_preview_failed",
    b"traffic_engine_reimport_failed", b"traffic_engine_stale_failed", b"traffic_engine_recheck_failed",
    b"traffic_engine_review_failed", b"traffic_engine_matrix_failed", b"traffic_engine_install_failed",
})
STATUS = b"INSTRUMENTATION_STATUS: localRoutePhase="
RESULT = b"INSTRUMENTATION_RESULT: localRoutePhase="


def prepare():
    check_target()
    sdk = adb("shell", "getprop", "ro.build.version.sdk")
    if not re.fullmatch(rb"[1-9][0-9]", sdk):
        raise FixtureError("unknown emulator SDK")
    packages = (PACKAGE, PEER)
    uids = [adb("shell", "run-as", package, "id", "-u") for package in packages]
    if uids[0] == uids[1] or not all(re.fullmatch(rb"1[0-9]{4}", value) for value in uids):
        raise FixtureError("distinct application UIDs required")
    # Permission changes can kill an instrumented process. The shell harness
    # uninstalls both disposable APKs immediately after this scenario.
    if int(sdk) >= 37:
        for package in packages:
            check_target()
            if adb("shell", "pm", "grant", package, "android.permission.ACCESS_LOCAL_NETWORK"):
                raise FixtureError("local network permission failed")


@contextmanager
def process(*args):
    with subprocess.Popen(["adb", "-e", "shell", *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.kill()


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise FixtureError("fixture deadline exceeded")
    return seconds


def output(child, deadline, budget):
    # Bound the entire read, not just the wait for each individual line.
    with selectors.DefaultSelector() as selector:
        selector.register(child.stdout, selectors.EVENT_READ)
        while True:
            if not selector.select(remaining(deadline)):
                raise FixtureError("emulator output timed out")
            chunk = os.read(child.stdout.fileno(), min(4096, budget + 1))
            if not chunk:
                break
            if len(chunk) > budget:
                raise FixtureError("unexpected emulator output length")
            budget -= len(chunk)
            yield chunk
    if child.wait(timeout=remaining(deadline)) != 0:
        raise FixtureError("emulator process failed")


@contextmanager
def stage(label):
    """Callers supply fixed stages. Never log subprocess data or OS exceptions."""
    try:
        yield
    except FixtureError:
        raise
    except (TimeoutError, subprocess.TimeoutExpired):
        raise FixtureError(label + " timed out") from None
    except (OSError, subprocess.SubprocessError):
        raise FixtureError(label + " unavailable") from None
    except Exception:
        raise FixtureError(label + " rejected") from None


def peer_receipt(client, nonce, deadline):
    raw = b"".join(output(client, deadline, 512)).rstrip(b"\r\n")
    if raw == b"Result: Bundle[{result=" + nonce + b"_ok}]":
        return
    failed = re.fullmatch(rb"Result: Bundle\[\{result=invalid_local_(argument|reply|"
                          rb"(?:timeout_)?(?:uid|permission|before|connect|write|read|eof|after))\}\]", raw)
    if failed:
        raise FixtureError("test UID rejected " + failed[1].decode("ascii"))
    raise FixtureError("TCP response mismatch")


def exchange(server):
    nonce = secrets.token_hex(16).encode("ascii")
    request = b"SYN443 request " + nonce + b"\n"
    reply = b"SYN443 response " + nonce + b"\n"
    deadline = time.monotonic() + 18
    port = server.getsockname()[1]
    if not 1024 <= port <= 65535:
        raise FixtureError("invalid listener port")
    # Use an Android component running as the test APK, not a shell process
    # with a changed UID. It verifies the local VPN before and after the socket.
    with process("content", "call", "--uri", "content://" + PEER + ".traffic", "--method", "local-probe",
                 "--arg", str(port) + "-" + nonce.decode("ascii")) as client, \
            selectors.DefaultSelector() as selector:
        selector.register(server, selectors.EVENT_READ)
        selector.register(client.stdout, selectors.EVENT_READ)
        ready = selector.select(remaining(deadline))
        if not ready:
            raise FixtureError("test UID or listener timed out")
        if not any(key.fileobj is server for key, _ in ready):
            # A provider refusal can arrive before accept. A positive receipt
            # here would not prove the TCP challenge crossed the tunnel.
            peer_receipt(client, nonce, deadline)
            raise FixtureError("test UID replied before exchange")
        with stage("TCP accept"):
            server.settimeout(remaining(deadline))
            connection, peer = server.accept()
        with connection:
            if peer[0] != "127.0.0.1":
                raise FixtureError("unexpected TCP peer")
            pending = request
            with stage("TCP challenge"):
                while pending:
                    connection.settimeout(remaining(deadline))
                    part = connection.recv(len(pending) + 1)
                    if not part or not pending.startswith(part):
                        raise FixtureError("TCP challenge mismatch")
                    pending = pending[len(part):]
            with stage("TCP answer"):
                connection.settimeout(remaining(deadline))
                connection.sendall(reply)
        with stage("test UID receipt"):
            peer_receipt(client, nonce, deadline)
        selector.unregister(client.stdout)
        if selector.select(0):
            raise FixtureError("extra test UID connection")


def datagram_receipt(client, nonce, deadline):
    raw = b"".join(output(client, deadline, 512)).rstrip(b"\r\n")
    if raw == b"Result: Bundle[{result=" + nonce + b"_v6_blocked_ok}]":
        return
    failed = re.fullmatch(
        rb"Result: Bundle\[\{result=invalid_datagram_(argument|(?:timeout_)?(?:uid|permission|before|"
        rb"ipv6_(?:before|after)|(?:dns_)?udp_(?:connect|send|read|reply)|dns_tcp_(?:connect|write|read|reply)|after))\}\]", raw)
    if failed:
        raise FixtureError("datagram UID rejected " + failed[1].decode("ascii"))
    raise FixtureError("datagram receipt mismatch")


def datagrams(primary, fallback):
    # Both listeners are ephemeral and on runner loopback. The target uses the
    # built-in emulator alias. DNS must choose the *first* matching resolver,
    # even when another rule and the final resolver cover the same suffix.
    nonce = secrets.token_hex(16).encode("ascii")
    port = primary.getsockname()[1]
    deadline = time.monotonic() + 22
    with process("content", "call", "--uri", "content://" + PEER + ".traffic", "--method", "local-datagram",
                 "--arg", str(port) + "-" + nonce.decode("ascii")) as client, \
            selectors.DefaultSelector() as selector:
        for fd in (primary, fallback, client.stdout):
            selector.register(fd, selectors.EVENT_READ)

        # The OS may ask for reachability in the background. Discard such
        # requests without replying, recording names or forwarding anything.
        background = 0

        def receive(sock):
            sock.settimeout(remaining(deadline))
            packet, address = sock.recvfrom(4097)
            if address[0] != "127.0.0.1" or not 1 <= address[1] <= 65535 or not 0 < len(packet) <= 4096:
                raise FixtureError("unexpected datagram source or size")
            return packet, address

        def discard():
            nonlocal background
            packet, _ = receive(fallback)
            if nonce in packet.lower():
                raise FixtureError("test DNS reached fallback")
            background += 1
            if background > 64:
                raise FixtureError("too many unrelated datagrams")

        step = 0
        while step < 3:
            ready = selector.select(remaining(deadline))
            if not ready:
                raise FixtureError("datagram listener timed out")
            for key, _ in ready:
                if key.fileobj is fallback:
                    discard()
                elif key.fileobj is client.stdout:
                    datagram_receipt(client, nonce, deadline)
                    raise FixtureError("datagram UID replied early")
                else:
                    with stage(("UDP exchange", "DNS over UDP", "DNS over TCP")[step]):
                        packet, address = receive(primary)
                        answer = local_datagram_wire.reply(packet, nonce, step)
                        if primary.sendto(answer, address) != len(answer):
                            raise FixtureError("datagram response truncated")
                        step += 1
        datagram_receipt(client, nonce, deadline)
        selector.unregister(client.stdout)
        while pending := selector.select(0):
            for key, _ in pending:
                if key.fileobj is not fallback:
                    raise FixtureError("extra test datagram")
                discard()


def instrument(port, step, fallback=None):
    # Keep one instrumented UID alive to read private counters before and
    # after the exchange. Starting another instrumentation can stop the VPN.
    ready, armed = STATUS + b"traffic_ready", STATUS + b"traffic_armed"
    expected = [ready]
    if fallback is not None:
        expected.extend((STATUS + b"traffic_switched", STATUS + b"traffic_addresses"))
    expected += [armed, STATUS + (b"traffic_udp_reply_counted" if fallback is not None else b"traffic_tcp_reply_counted"),
                 RESULT + b"traffic_ok", b"INSTRUMENTATION_CODE: -1"]
    position = 0

    def accept(line):
        nonlocal position
        line = line.rstrip(b"\r")
        if (b"INSTRUMENTATION_FAILED" in line or b"INSTRUMENTATION_ABORTED" in line or
                line.startswith((b"INSTRUMENTATION_RESULT: shortMsg=", b"INSTRUMENTATION_STATUS: Error="))):
            raise FixtureError("instrumentation aborted")
        if position == len(expected) and line.startswith(b"INSTRUMENTATION_"):
            raise FixtureError("extra instrumentation receipt")
        # A runner may omit or repeat progress reports. A negative status
        # (including -1 here) is a failure even if the final CODE is -1.
        if line.startswith(b"INSTRUMENTATION_STATUS_CODE"):
            if not re.fullmatch(rb"INSTRUMENTATION_STATUS_CODE: [012]", line):
                raise FixtureError("invalid instrumentation status code")
            return
        if not line.startswith((STATUS, RESULT, b"INSTRUMENTATION_CODE:")):
            return
        if line != expected[position]:
            if line.startswith(RESULT):
                reason = line[len(RESULT):]
                if reason in FAILURES or (fallback is None and position == 0 and reason in ENGINE_FAILURES):
                    raise FixtureError("instrumentation rejected " + reason.decode("ascii"))
            raise FixtureError("unexpected instrumentation receipt")
        if line == ready:
            step(0)
        elif line == armed:
            step(1)
        position += 1

    check_target()
    phase = "datagram" if fallback is not None else "traffic"
    extra = ("-e", "fixtureFallbackPort", str(fallback)) if fallback is not None else ()
    with process("am", "instrument", "-w", "-e", "localRoutePhase", phase,
                 "-e", "fixturePort", str(port), *extra, DRIVER) as runner:
        pending = b""
        # Include setup and final readback around the two bounded device
        # phases (55s for activation, up to 80s for transfer and acknowledgement).
        for chunk in output(runner, time.monotonic() + 180, 65_536):
            *lines, pending = (pending + chunk).split(b"\n")
            for line in lines:
                accept(line)
        if pending:
            accept(pending)
        if position != len(expected):
            raise FixtureError("incomplete instrumentation receipt")


def link_observation(link):
    """Keep only closed, epoch-scoped fields of Android's optional physicalLink."""
    if type(link) is not dict:
        return None
    transport = link.get("transport")
    if type(transport) is not str or transport not in ("WIFI", "CELLULAR", "OTHER"):
        return None
    families = tuple(link.get(key) for key in ("ipv4Address", "ipv4Default", "ipv6Address", "ipv6Default"))
    if any(type(value) is not bool for value in families):
        return None
    observed = {"transport": transport, "family/default": families}
    if transport == "WIFI":
        for key in ("androidValidated", "metered"):
            if type(link.get(key)) is not bool:
                return None
            observed[key] = link[key]
    return observed


def epoch_change(before, after):
    # Only describe visible differences. The epoch itself remains the sole network fence.
    if before is None or after is None:
        category = "unknown"
    elif before["transport"] != after["transport"]:
        return "transport changed during trial"
    else:
        changes = [key for key in ("family/default", "androidValidated", "metered")
                   if before.get(key) != after.get(key)]
        category = changes[0] if len(changes) == 1 else "indeterminate"
    return "network epoch changed during trial (physicalLink: " + category + ")"


def live(start):
    state = call("status", timeout=5)
    if (state.get("desiredOn") is not True or state.get("engineStateKnown") is not True or
            state.get("engineActive") is not True or state.get("generation") != start["generation"] or
            state.get("configRevision") != start["configRevision"]):
        raise FixtureError("route owner changed during trial")
    epoch = state.get("networkEpoch")
    if type(epoch) is not int or epoch < 0:
        raise FixtureError("missing network epoch")
    return epoch, link_observation(state.get("physicalLink"))


def run(datagram=False):
    with stage("emulator setup"):
        prepare()
    with ExitStack() as stack:
        def listener(kind):
            sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
            sock.bind(("127.0.0.1", 0))
            if not 1024 <= sock.getsockname()[1] <= 65535:
                raise FixtureError("invalid listener port")
            return sock

        server = listener(socket.SOCK_DGRAM if datagram else socket.SOCK_STREAM)
        fallback = None
        if datagram:
            fallback = listener(socket.SOCK_DGRAM)
            if server.getsockname()[1] == fallback.getsockname()[1]:
                raise FixtureError("DNS listeners must be distinct")
        else:
            server.listen(1)
        connecting = False
        start = None

        def step(position):
            nonlocal connecting, start
            check_target()
            if position == 0:
                with stage("synthetic health setup"):
                    before = call("test-health", "synthetic-http", timeout=8)
                if before.get("testHealth") is not True or before.get("desiredOn") is not False:
                    raise FixtureError("synthetic VPN fixture unavailable")
                connecting = True
                with stage("VPN start"):
                    start = call("connect", timeout=12)
                if (start.get("desiredOn") is not True or type(start.get("generation")) is not int or
                        not re.fullmatch("[a-f0-9]{64}", start.get("configRevision", "")) or
                        start["configRevision"] != before.get("configRevision")):
                    raise FixtureError("VPN start not confirmed")
            else:
                with stage("preflight status"):
                    epoch, initial_link = live(start)
                with stage("application traffic"):
                    if fallback is None:
                        exchange(server)
                    else:
                        datagrams(server, fallback)
                with stage("postflight status"):
                    current, final_link = live(start)
                    if current != epoch:
                        raise FixtureError(epoch_change(initial_link, final_link))
                # Only after the full exchange may the app compare the two
                # TUN snapshots and finish. A TCP echo alone cannot pass.
                with stage("delivery acknowledgement"):
                    if adb("shell", "run-as", PACKAGE, "touch", RECEIVED, timeout=5):
                        raise FixtureError("delivery acknowledgement failed")

        try:
            with stage("instrumentation"):
                instrument(server.getsockname()[1], step, fallback.getsockname()[1] if fallback is not None else None)
        finally:
            if connecting:
                # A lost Connect acknowledgement is still a possible start.
                check_target()
                with stage("VPN stop"):
                    call("disconnect", timeout=10)
                with stage("VPN shutdown"):
                    await_condition(vpn_stopped, timeout=30)
    if datagram:
        print("Local active selector switch and stale selection refusal passed", flush=True)
        print("Local TUN distinguished current and pending addresses for two subscriptions", flush=True)
        print("Local TUN counted one UDP session with a confirmed response path", flush=True)
        print("Local TUN test UID UDP reply through the selected group member passed", flush=True)
        print("Local TUN test UID blocked IPv6 route before and after IPv4 UDP delivery", flush=True)
        print("Local TUN test UID UDP, ordered DNS A/UDP and AAAA/TCP and shutdown passed", flush=True)
    else:
        print("Local TUN counted one TCP session with a confirmed response path", flush=True)
        print("Local TUN test UID TCP reply through the observed direct exit passed", flush=True)
        print("Local TUN rule, test UID TCP delivery and VPN shutdown passed", flush=True)


def main(arguments=()):
    try:
        if list(arguments) == ["--datagram"]:
            run(datagram=True)
        elif not arguments:
            run()
        else:
            raise FixtureError("unknown local traffic trial")
        return 0
    except FixtureError as error:
        # All FixtureError messages are constants or exact allowlisted stages.
        print("Local route traffic failed:", str(error), file=sys.stderr)
    except Exception:
        # Never pass through provider replies, process output or OS exceptions.
        print("Local route traffic failed: runner unavailable", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
