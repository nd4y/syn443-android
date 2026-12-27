"""Exercise owner consent on the normal release, before creating the CI fixture identity."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from emulator_policy_ui import classified_focus_snapshot, tap, tree
from run_vpn_process_faults import adb
from syn443ctl import ControlError, Device, LOCAL_READ_URI, URI

PACKAGE = "io.syn443.android"
TEST_PACKAGE = PACKAGE + ".test"
PROVIDER_HEADING = b"ContentProvider Authorities:"
PROVIDER_ENTRY = b"[io.syn443.operator.read]:"
PROVIDER_COMPONENT = re.compile(rb"Provider\{[0-9a-f]+ io\.syn443\.android/\.vpn\.OperatorReadProvider\}")
TRANSPORT_ERRORS = (b"device offline", b"device unauthorized", b"no devices/emulators found", b"protocol fault")


def verify_static_operator_transport(root):
    """Check the owned Binder entry points and the production inbound registry.

    A shell socket listing can omit other UIDs. This is source evidence only,
    never a runtime claim based on empty or inaccessible TCP tables.
    """
    vpn = root / "app/src/main/kotlin/io/syn443/android/vpn"
    listener = re.compile(
        r"\b(?:ServerSocket|SSLServerSocket|ServerSocketFactory|SSLServerSocketFactory|"
        r"ServerSocketChannel|AsynchronousServerSocketChannel|createServerSocket|"
        r"listen|embeddedServer|HttpServer|HttpsServer|NanoHTTPD|ServerBootstrap)\b"
    )
    for name in ("OperatorReadProvider", "ControlProvider"):
        source = (vpn / (name + ".kt")).read_text(encoding="utf-8")
        if (not re.search(rf"\bclass\s+{name}\s*:\s*ContentProvider\s*\(", source)
                or not re.search(r"\boverride\s+fun\s+call\s*\(", source)
                or not re.search(r"\bBinder\s*\.\s*getCallingUid\s*\(\s*\)", source)
                or listener.search(source)):
            raise AssertionError("Operator provider transport requires review")

    # Only the TUN constructor may populate the registry handed to this box.
    engine = (root / "native/bridge/engine.go").read_text(encoding="utf-8")
    if (not re.search(r'\btunin\s+"github.com/sagernet/sing-box/protocol/tun"', engine)
            or not re.search(r"\bir\s*:=\s*inbound\.NewRegistry\(\)", engine)
            or not re.search(r"\btunin\.RegisterInbound\(ir\)", engine)
            or not re.search(r"\bbox\.Context\(ctx,\s*ir,", engine)
            or len(re.findall(r"\bir\b", engine)) != 3):
        raise AssertionError("Production TUN inbound registry requires review")


def content_reply_class(result):
    exit_ok = result.returncode == 0
    if len(result.stdout) > 262_144 or len(result.stderr) > 32_768:
        return {"exitOk": exit_ok, "bundleMarker": None, "response": "oversized"}
    bundle = any(line.startswith(b"Result: Bundle[") for line in result.stdout.splitlines())
    message = result.stderr if bundle else result.stderr + b"\n" + result.stdout
    if any(marker in message for marker in TRANSPORT_ERRORS) or re.search(rb"adb: device [^\r\n]+ not found", message):
        response = "transport_error"
    elif b"android.os.DeadObjectException" in message:
        response = "dead_object"
    elif b"Could not find provider: io.syn443.operator.read" in message:
        response = "provider_not_found"
    elif result.stdout.strip() in (b"Result: null", b"No result found."):
        response = "no_result"
    else:
        response = "bundle" if bundle else "missing_bundle"
    return {"exitOk": exit_ok, "bundleMarker": bundle, "response": response}


def package_provider_class(result):
    if result is None or result.returncode != 0 or len(result.stdout) > 262_144:
        return "unknown"
    lines = result.stdout.splitlines()
    if not any(line.strip().startswith(b"Package [io.syn443.android] (") for line in lines):
        return "unknown"
    section = False
    for index, line in enumerate(lines):
        if line.strip() == PROVIDER_HEADING:
            section = True
        elif section and not line.startswith(b" "):
            section = False
        elif section and line.strip() == PROVIDER_ENTRY:
            if index + 1 < len(lines) and PROVIDER_COMPONENT.fullmatch(lines[index + 1].strip()):
                return "registered"
    return "not_recognized"


class InstallerOperator(Device):
    reply_class = None

    def _content_call(self, command):
        self.reply_class = None
        result = super()._content_call(command)
        self.reply_class = content_reply_class(result)
        if self.reply_class["bundleMarker"] and result.stderr.strip():
            raise ControlError("adb_failed", 3)
        return result

    def failure_evidence(self):
        def probe(*args):
            try:
                return subprocess.run(["adb", "-s", self.serial, *args], capture_output=True, timeout=4, check=False)
            except (OSError, subprocess.TimeoutExpired):
                return None

        transport = probe("get-state")
        online = None
        if transport is not None:
            state = transport.stdout.strip()
            if transport.returncode == 0 and state == b"device":
                online = True
            elif state in (b"offline", b"unauthorized") or content_reply_class(transport)["response"] == "transport_error":
                online = False
        package = probe("shell", "dumpsys", "package", PACKAGE) if online else None
        return {
            "adbOnlineAtReadback": online,
            "releaseProvider": package_provider_class(package),
            "contentReply": self.reply_class,
        }


def _visible_bounds(node, width, height):
    shape = re.fullmatch(r"\[([0-9]{1,6}),([0-9]{1,6})\]\[([0-9]{1,6}),([0-9]{1,6})\]",
                         node.get("bounds", ""))
    if shape:
        left, top, right, bottom = map(int, shape.groups())
        if 0 <= left < right <= width and 0 <= top < bottom <= height:
            return left, top, right, bottom
    return None


def operator_ui_class(root, label, width, height):
    """Closed synthetic fixture observations; never UI text, bounds or owners."""
    result = {"hierarchy": "unavailable", "ownedNodes": 0, "target": "absent"}
    if root is None or root.tag != "hierarchy":
        return result
    nodes = list(root.iter("node"))
    if len(nodes) > 2048:
        return {**result, "hierarchy": "oversized"}
    own = [node for node in nodes if node.get("package") == PACKAGE]
    targets = [node for node in own if label in (node.get("text"), node.get("content-desc"))]
    result.update(hierarchy="ready", ownedNodes=min(2, len(own)))
    if len(targets) > 1:
        result["target"] = "ambiguous"
    elif targets:
        result["target"] = "visible" if _visible_bounds(targets[0], width, height) else "clipped_or_empty"
    return result


def operator_screen_class(windows, power):
    result = {"focus": "unrecognized", "wakefulness": "unknown", "keyguard": None}
    if isinstance(windows, bytes) and len(windows) <= 1_048_576:
        result["focus"] = classified_focus_snapshot(windows)["category"]
        values = re.findall(rb"(?m)^\s*mCurrentFocus=([^\r\n]+)", windows)
        if len(values) == 1 and result["focus"] == "unrecognized":
            value = values[0].strip()
            component = re.fullmatch(rb"Window\{[0-9a-f]+ u[0-9]{1,5} ([A-Za-z0-9_.]+)/([A-Za-z0-9_.$]+)\}", value)
            if component:
                package, activity = component.groups()
                if package == PACKAGE.encode():
                    result["focus"] = {
                        b".MainActivity": "app_main", b"io.syn443.android.MainActivity": "app_main",
                        b".support.DiagnosticsActivity": "app_diagnostics",
                        b"io.syn443.android.support.DiagnosticsActivity": "app_diagnostics",
                    }.get(activity, "app_other")
                elif package == b"com.android.systemui":
                    result["focus"] = "system_ui"
                elif package in (b"com.android.permissioncontroller", b"com.google.android.permissioncontroller"):
                    result["focus"] = "permission_ui"
                else:
                    result["focus"] = "other_app"
            elif re.fullmatch(rb"Window\{[0-9a-f]+ u[0-9]{1,5} (?:NotificationShade|StatusBar)\}", value):
                result["focus"] = "system_ui"
        keyguard = re.findall(rb"\bmKeyguardShowing=(true|false)\b", windows)
        if len(keyguard) == 1:
            result["keyguard"] = keyguard[0] == b"true"
    if isinstance(power, bytes) and len(power) <= 262_144:
        wake = re.findall(rb"(?m)^\s*mWakefulness=([A-Za-z]+)\s*$", power)
        if len(wake) == 1:
            result["wakefulness"] = {b"Awake": "awake", b"Asleep": "asleep", b"Dozing": "dozing",
                                     b"Dreaming": "dreaming"}.get(wake[0], "unknown")
    return result


def _operator_screen():
    def probe(service):
        try:
            value = subprocess.run(["adb", "-e", "shell", "dumpsys", service],
                                   capture_output=True, timeout=4, check=False)
            return value.stdout if value.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            return None
    return operator_screen_class(probe("window"), probe("power"))


def operator_ui_failure(root, label, width, height):
    return {
        "control": {"Диагностический архив": "diagnostics", "Разрешить на 15 минут": "grant",
                    "Отозвать доступ": "revoke"}.get(label, "unknown"),
        "lastHierarchy": operator_ui_class(root, label, width, height),
        "currentScreen": _operator_screen(),
    }


def _operator_window(label):
    """Fresh u0 focus is mandatory even if the previous dump belonged to SYN443."""
    try:
        raw = adb("shell", "dumpsys", "window", "displays", timeout=3)
    except (OSError, subprocess.SubprocessError):
        return None, "focus_unavailable"
    snapshot = classified_focus_snapshot(raw)
    if snapshot["focusCount"] != 1:
        return None, "focus_not_unique"
    if snapshot["category"] != "unrecognized":
        return None, "focus_blocked"
    if re.search(rb"\bm(?:KeyguardShowing|AodShowing|KeyguardGoingAway)=true\b", raw):
        return None, "focus_locked"
    focus = re.search(rb"(?m)^\s*mCurrentFocus=([^\r\n]+)", raw)[1].strip()
    activity = b".MainActivity" if label == "Диагностический архив" else b".support.DiagnosticsActivity"
    component = re.fullmatch(rb"Window\{([a-f0-9]+) u0 io\.syn443\.android/([A-Za-z0-9_.]+)\}", focus)
    if component and component[2] in (activity, PACKAGE.encode() + activity):
        return component[1], None
    return None, "focus_mismatch"


def _consent_control(root):
    """Classify the toggle without exporting text, coordinates or package names."""
    if root is None or root.tag != "hierarchy" or len(root.findall("node")) != 1:
        return "unavailable"
    nodes = list(root.iter("node"))
    if len(nodes) > 2048 or any(n.get("package") != PACKAGE for n in nodes):
        return "untrusted"
    labels = {"Разрешить на 15 минут": "grant", "Отозвать доступ": "revoke", "Проверить доступ": "inspect"}
    actions = [(kind, node) for node in nodes for label, kind in labels.items()
               if label in (node.get("text"), node.get("content-desc"))]
    if len(actions) > 1:
        return "ambiguous"
    if any(n.get("text") == "Не удалось проверить доступ." for n in nodes):
        return "inspect_failed"
    if any(n.get("text") == "Доступ разрешён на ограниченное время." for n in nodes):
        if not actions:
            return "granted_message"
        if actions[0][0] != "revoke":
            return "ambiguous"
    if not actions:
        return "absent"
    action, node = actions[0]
    parents = {child: parent for parent in nodes for child in parent}
    while node is not None:
        if node.get("enabled") == "false" or node.get("visible-to-user", "true") != "true":
            return "disabled_or_hidden"
        node = parents.get(node)
    return action


def _scroll_step(area, forward):
    left, top, right, bottom = area
    start, end = top + (bottom - top) * 7 // 10, top + (bottom - top) * 4 // 10
    if not forward:
        start, end = end, start
    return (left + right) // 2, start, end


def _operator_action(root, label, width, height):
    """Return an owned hit or scroll and a closed observation for this frame."""
    state = operator_ui_class(root, label, width, height)
    if state["hierarchy"] != "ready":
        return None, None, state["hierarchy"]
    if len(root.findall("node")) != 1:
        return None, None, "root_not_unique"
    nodes = list(root.iter("node"))
    if any(node.get("package") != PACKAGE for node in nodes):
        return None, None, "unowned_hierarchy"
    consent = label != "Диагностический архив"
    if consent:
        expected = "grant" if label == "Разрешить на 15 минут" else "revoke"
        control = _consent_control(root)
        # Grant inserts a new line above the button and can push revoke below
        # the viewport. That line authorizes finding revoke, never another grant.
        find_revoke = expected == "revoke" and control == "granted_message" and state["target"] == "absent"
        if control not in ("absent", expected) and not find_revoke:
            return None, None, "consent_" + control
    scrolls = [n for n in nodes if n.get("scrollable") == "true"]
    if state["target"] == "visible":
        parents = {child: parent for parent in nodes for child in parent}
        target = node = next(n for n in nodes if label in (n.get("text"), n.get("content-desc")))
        button = None
        column = None
        while node is not None:
            if node.get("enabled") == "false" or node.get("visible-to-user", "true") != "true":
                return None, None, "inactive_ancestor"
            if node.get("scrollable") == "true":
                column = node
            if node.get("clickable") == "true":
                if button is not None or column is not None:
                    return None, None, "ambiguous_button"
                button = node
            node = parents.get(node)
        if button is None or button.get("enabled") != "true":
            return None, None, "no_enabled_button"
        if scrolls and scrolls != [column]:
            return None, None, "ambiguous_scroll"
        area = _visible_bounds(column, width, height) if column is not None else (0, 0, width, height)
        bounds = _visible_bounds(button, width, height)
        text = _visible_bounds(target, width, height)
        if not area or not bounds or not text:
            return None, None, "invalid_bounds"
        left, top, right, bottom = area
        if not (left <= bounds[0] <= text[0] < text[2] <= bounds[2] <= right and
                bounds[1] <= text[1] < text[3] <= bounds[3]):
            return None, None, "unowned_label"
        if text[3] <= top or text[1] >= bottom:
            return None, None, "outside_viewport"
        # A label can be offset within its clickable ancestor. Use the label
        # centre only if no other clickable control covers the same point.
        x, y = (text[0] + text[2]) // 2, (text[1] + text[3]) // 2
        for other in nodes:
            if other is button or other.get("clickable") != "true":
                continue
            box = _visible_bounds(other, width, height)
            if box and box[0] <= x < box[2] and box[1] <= y < box[3]:
                return None, None, "overlapping_button"
        # The diagnostics Column scrolls inside safeDrawingPadding. An enabled
        # consent label can be visible while its larger Compose touch target
        # crosses a viewport edge. Only reveal it, then require two new frames.
        inside = top <= bounds[1] and bounds[3] <= bottom
        margin = max(8, (bottom - top) // (8 if consent and column is not None else 64))
        near_top, near_bottom = bounds[1] - top < margin, bottom - bounds[3] < margin
        if not inside or near_top or near_bottom:
            if (near_top != near_bottom and (inside or consent) and column is not None
                    and column.get("enabled") == "true" and right - left >= width // 2 and bottom - top >= height // 2):
                reason = ("edge_" if inside else "clipped_") + ("bottom" if near_bottom else "top")
                return None, _scroll_step(area, near_bottom), reason
            return None, None, "unsafe_edge"
        hit = button if text == bounds else target
        return (hit, bounds, text, area), None, "candidate"
    if state["target"] != "absent":
        return None, None, state["target"]
    # Both activities use one scrolling Compose column. Wait for a busy or
    # changing consent button in place instead of scrolling past it.
    if len(scrolls) != 1 or scrolls[0].get("enabled") != "true" or scrolls[0].get("visible-to-user") == "false":
        return None, None, "no_enabled_scroll"
    area = _visible_bounds(scrolls[0], width, height)
    if not area or area[2] - area[0] < width // 2 or area[3] - area[1] < height // 2:
        return None, None, "invalid_viewport"
    visible = {n.get("text") for n in scrolls[0].iter("node")
               if n.get("visible-to-user", "true") == "true" and _visible_bounds(n, width, height)}
    if label == "Диагностический архив":
        before = {"Secure Your Network", "VPN включён", "VPN выключен", "Сообщить о проблеме"}
        after = {"Вход в SYN443", "Конфигурация VPN", "Привязать по приглашению или QR", "Чат с администратором",
                 "Обновление приложения", "Маршруты и диагностика"}
    else:
        if visible & {"Проверить доступ", "Разрешить на 15 минут", "Отозвать доступ"}:
            return None, None, "consent_changing"
        before = {"Диагностика", "Собрать архив", "В SYN443 не отправлен", "Чтение через ADB",
                  "Доступ разрешён на ограниченное время."}
        after = {"Статус для поддержки", "Предложения поддержки"}
    if bool(visible & before) == bool(visible & after):
        return None, None, "no_unique_direction"
    forward = bool(visible & before)
    return None, _scroll_step(area, forward), "before_target" if forward else "past_target"


def press(label):
    assert label in ("Диагностический архив", "Разрешить на 15 минут", "Отозвать доступ")
    width, height = map(int, re.findall(r"(\d+)x(\d+)", adb("shell", "wm", "size").decode())[-1])
    previous = last_tree = None
    observations = []
    for attempt in range(9):
        last_tree = tree()
        button, swipe, reason = _operator_action(last_tree, label, width, height)
        window = None
        if button is not None or swipe is not None:
            window, blocked = _operator_window(label)
            if blocked:
                reason = blocked
        target = (window, button[1:]) if window is not None and button is not None else None
        if target is not None and target == previous:
            tap(button[0])
            return
        if previous is not None and target is not None:
            reason = "window_changed" if previous[0] != window else "geometry_changed"
        observations.append(reason)
        previous = target
        if attempt < 8:
            if window is not None and swipe is not None:
                x, start, end = swipe
                adb("shell", "input", "swipe", str(x), str(start), str(x), str(end), "330")
            time.sleep(.25)
    evidence = operator_ui_failure(last_tree, label, width, height)
    evidence["attempts"] = observations
    print("Release operator UI evidence", json.dumps(evidence, sort_keys=True), flush=True)
    raise AssertionError("Release diagnostics control did not appear")


def _shell_call(client, uri, method, arg=None):
    # Probe the installed provider directly. CLI-side validation would reject
    # these methods before they reached Binder, even on an unsafe release.
    command = ["adb", "-s", client.serial, "shell", "content", "call", "--uri", uri, "--method", method]
    if arg is not None:
        command.extend(["--arg", arg])
    try:
        return client._content_call(command)
    except (ControlError, OSError, subprocess.SubprocessError):
        raise AssertionError("Release provider probe failed: " + method) from None


def _expect_read_bundle(result, first, second):
    expected = (b"Result: Bundle[{" + first + b", " + second + b"}]",
                b"Result: Bundle[{" + second + b", " + first + b"}]")
    if result.returncode != 0 or result.stderr or result.stdout.rstrip(b"\r\n") not in expected:
        raise AssertionError("Unexpected release read provider receipt")


def _expect_private_denial(result):
    # API 35 content may print a SecurityException without setting a nonzero
    # exit status. A hidden/missing provider or a transport failure is no proof.
    if (result.returncode not in (0, 1) or len(result.stdout) + len(result.stderr) > 32_768
            or (result.stdout.strip() and result.stderr.strip())):
        raise AssertionError("Unexpected private provider transport")
    lines = (result.stderr or result.stdout).strip().splitlines()
    if lines and re.fullmatch(rb"Error while accessing provider: ?io\.syn443\.control", lines[0]):
        lines.pop(0)
    if (not lines or not re.fullmatch(
            rb"java\.lang\.SecurityException: Permission Denial: opening provider "
            rb"io\.syn443\.android\.vpn\.ControlProvider from .{1,256} \(pid=\d+, uid=2000\) "
            rb"that is not exported from UID \d+", lines[0])
            or any(line.strip() and not line.lstrip().startswith((
                b"at ", b"Caused by: android.os.RemoteException: Remote stack trace:", b"... "))
                   for line in lines[1:])):
        raise AssertionError("Missing Android denial for the private release provider")


def _stopped_stamp(status):
    if (status.get("desiredOn") is not False or type(status.get("generation")) is not int
            or status["generation"] < 0 or status.get("phase") not in ("Off", "unknown")
            or ("engineActive" in status and status["engineActive"] is not False)):
        raise AssertionError("Stopped release state not confirmed")
    return status["generation"], status["phase"], status.get("engineActive")


def assert_shell_writes_denied(client, status):
    baseline = _stopped_stamp(status)
    _expect_read_bundle(_shell_call(client, LOCAL_READ_URI, "network-apply-status"),
                        b"ok=true", b'json={"schemaVersion":1,"availability":"unavailable","generation":null,'
                        b'"networkEpoch":null,"sentElapsedMs":null,"appliedElapsedMs":null}')
    # This is a fresh, unenrolled release. Inline import has a valid local
    # profile. File methods must be denied before any private staging lookup.
    raw = b'{"outbounds":[{"type":"direct","tag":"fixture"}],"route":{"final":"fixture"}}'
    ticket = "none:" + hashlib.sha256(raw).hexdigest() + ":" + "0" * 32
    for method, arg in (("connect", None), ("import", base64.b64encode(raw).decode("ascii")),
                        ("import-file", None), ("config-apply-file", ticket)):
        _expect_read_bundle(_shell_call(client, LOCAL_READ_URI, method, arg),
                            b"ok=false", b"error=command_rejected")
        _expect_private_denial(_shell_call(client, URI, method, arg))
        if _stopped_stamp(client.call("status")) != baseline:
            raise AssertionError("Shell request changed release VPN state")
    if client.call("config-render") != {"schemaVersion": 1, "availability": "unavailable"}:
        raise AssertionError("Shell request changed release configuration availability")


def denied(client):
    for method, arg in (("status", None), ("capabilities", None), ("logs", None),
                        ("overlay-status", "netbird"), ("overlay-health", "netbird"), ("routes-status", None),
                        ("auth-status", None), ("config-render", None), ("routes-cooldown-status", None),
                        ("routes-stability-status", None)):
        try:
            client.call(method, arg)
        except ControlError as err:
            if err.code == "local_consent_required":
                continue
            failure = f"Unconsented {method} returned {err.code}"
        else:
            failure = "Unconsented release read succeeded"
        print("Release operator ADB evidence", json.dumps(client.failure_evidence(), sort_keys=True), flush=True)
        raise AssertionError(failure)
    _expect_read_bundle(_shell_call(client, LOCAL_READ_URI, "network-apply-status"),
                        b"ok=false", b"error=local_consent_required")


def _consent_timeout(client, enabled, observed, after_foreign_uid):
    """Read-only diagnostics after the assertion has already failed."""
    screen = _operator_screen()
    provider = client.failure_evidence()
    control = "unavailable"
    if (provider["adbOnlineAtReadback"] is True and screen["focus"] == "app_diagnostics"
            and screen["keyguard"] is not True and screen["wakefulness"] not in ("asleep", "dozing")):
        try:
            control = _consent_control(tree())
        except (AssertionError, OSError, subprocess.SubprocessError):
            pass
    evidence = {"check": "retained" if after_foreign_uid else "grant" if enabled else "revoke",
                "lastStatus": observed, "consentControl": control, "currentScreen": screen, "provider": provider}
    print("Release operator consent evidence", json.dumps(evidence, sort_keys=True), flush=True)


def await_grant(client, enabled, *, after_foreign_uid=False):
    deadline = time.monotonic() + 12
    observed = "unavailable"
    while time.monotonic() < deadline:
        try:
            result = client.call("status")
            if enabled:
                return result
            observed = "read_allowed"
        except ControlError as err:
            if err.code != "local_consent_required":
                raise
            if not enabled:
                return
            observed = "local_consent_required"
        time.sleep(.15)
    _consent_timeout(client, enabled, observed, after_foreign_uid)
    raise AssertionError("Release did not acknowledge the local consent change")


def assert_foreign_uid_denied(client, status):
    assert not adb("shell", "pm", "list", "packages", "--user", "0", TEST_PACKAGE).strip()
    fixture = Path(__file__).resolve().parent.parent / "app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk"
    assert b"Success" in adb("install", "-t", str(fixture), timeout=120)
    try:
        component = TEST_PACKAGE + "/io.syn443.android.acceptance.ForeignOperatorActivity"
        assert b"Status: ok" in adb("shell", "am", "start", "-W", "-n", component)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            receipt = subprocess.run(
                ["adb", "-e", "shell", "run-as", TEST_PACKAGE, "cat", "no_backup/foreign-operator-result"],
                capture_output=True, timeout=5, check=False)
            if not receipt.returncode:
                assert receipt.stdout in {b"", b"denied"}, "The ordinary app received an unexpected provider result"
                if receipt.stdout == b"denied":
                    break
            else:
                assert b"No such file or directory" in receipt.stderr, "Separate UID fixture could not return a result"
            time.sleep(.15)
        else:
            raise AssertionError("Separate UID fixture did not return a result")
        current = await_grant(client, True, after_foreign_uid=True)
        assert _stopped_stamp(current) == _stopped_stamp(status)
        assert isinstance(client.call("logs")["events"], list)
    finally:
        assert b"Success" in adb("uninstall", TEST_PACKAGE, timeout=30)


def open_unconsented_release(client):
    adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
    adb("shell", "wm", "dismiss-keyguard")
    assert b"Status: ok" in adb("shell", "am", "start", "-W", "-n", PACKAGE + "/.MainActivity")
    denied(client)


def run():
    assert os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("SYN443_CI_AVD") == "syn443-ci"
    verify_static_operator_transport(Path(__file__).resolve().parents[1])
    assert adb("emu", "avd", "name").splitlines() == [b"syn443-ci", b"OK"]
    assert adb("shell", "getprop", "ro.hardware").strip() in {b"ranchu", b"goldfish"}
    assert adb("shell", "getprop", "ro.build.version.sdk").strip() == b"35"
    assert not adb("shell", "pm", "list", "packages", "--user", "0", PACKAGE).strip()
    serial = subprocess.check_output(["adb", "-e", "get-serialno"], text=True, timeout=12).strip()
    assert re.fullmatch("emulator-[0-9]+", serial)
    client = InstallerOperator(serial, 12, local_read=True)
    unsigned = Path(os.environ["RUNNER_TEMP"]) / "syn443-release-input" / "app-release-unsigned.apk"
    signing = Path(os.environ["ANDROID_HOME"]) / "build-tools/36.0.0/apksigner"
    with tempfile.TemporaryDirectory() as directory:
        signed = Path(directory) / "ci-release.apk"
        subprocess.run([str(signing), "sign", "--ks", str(Path.home() / ".android/debug.keystore"),
                        "--ks-key-alias", "androiddebugkey", "--ks-pass", "pass:android",
                        "--out", str(signed), str(unsigned)], check=True, timeout=90)
        subprocess.run([str(signing), "verify", str(signed)], check=True, timeout=40)
        assert b"Success" in adb("install", str(signed), timeout=120)
        try:
            open_unconsented_release(client)
            press("Диагностический архив")
            press("Разрешить на 15 минут")
            status = await_grant(client, True)
            capabilities = client.call("capabilities")
            assert capabilities["operations"] == ["capabilities", "status", "logs"]
            assert capabilities["optionalOperations"] == ["overlay-status", "routes-status", "auth-status",
                                                           "config-render", "routes-cooldown-status", "routes-stability-status",
                                                           "overlay-health"]
            netbird = client.call("overlay-status", "netbird")
            assert set(netbird) == {"schemaVersion", "provider", "implementation", "configured", "control", "controlTransport"}
            assert netbird["control"] == netbird["controlTransport"] == "unknown"
            command = [sys.executable, str(Path(__file__).with_name("syn443ctl.py")), "--serial", client.serial,
                       "--local-read", "overlay-status", "--provider", "netbird"]
            projection = json.loads(subprocess.check_output(command, timeout=20))
            assert projection["result"] == netbird
            health_command = command[:command.index("overlay-status")] + ["overlay-health", "--provider", "netbird"]
            health = client.call("overlay-health", "netbird")
            assert health == dict(netbird, network="unknown", dataPlane="unknown", peerScope="unknown",
                                  peerPath="unknown", routes="unknown")
            assert json.loads(subprocess.check_output(health_command, timeout=20))["result"] == health
            route_command = command[:command.index("overlay-status")] + ["routes-status"]
            login_command = command[:command.index("overlay-status")] + ["auth-status"]
            login = client.call("auth-status")
            assert set(login) <= {"schemaVersion", "phase", "reason", "busy", "canReauthenticate"}
            assert login["phase"] in {"SIGNED_OUT", "unknown"} and login["schemaVersion"] == 1
            assert json.loads(subprocess.check_output(login_command, timeout=20))["result"] == login
            config_command = command[:command.index("overlay-status")] + ["config-render"]
            empty_render = {"schemaVersion": 1, "availability": "unavailable"}
            assert client.call("config-render") == empty_render
            assert json.loads(subprocess.check_output(config_command, timeout=20))["result"] == empty_render
            route_health = client.call("routes-status")
            assert json.loads(subprocess.check_output(route_command, timeout=20))["result"] == route_health
            assert all(row["state"] == "off" for row in route_health["routes"])
            stability_command = command[:command.index("overlay-status")] + ["routes-stability-status"]
            assert client.call("routes-stability-status") == route_health
            assert json.loads(subprocess.check_output(stability_command, timeout=20))["result"] == route_health
            cooldown_command = command[:command.index("overlay-status")] + ["routes-cooldown-status"]
            empty_cooldown = {"schemaVersion": 1, "availability": "unavailable", "routes": []}
            assert client.call("routes-cooldown-status") == empty_cooldown
            assert json.loads(subprocess.check_output(cooldown_command, timeout=20))["result"] == empty_cooldown
            for reserved in ("tailscale", "zerotier"):
                assert client.call("overlay-status", reserved) == {"schemaVersion":1,"provider":reserved,"implementation":"not_implemented"}
                assert client.call("overlay-health", reserved) == {"schemaVersion":1,"provider":reserved,"implementation":"not_implemented"}
            assert (PACKAGE + ":engine").encode() not in adb("shell", "ps", "-A", "-o", "NAME").splitlines()
            assert status["desiredOn"] is False and type(status["generation"]) is int
            assert isinstance(client.call("logs")["events"], list)
            assert_shell_writes_denied(client, status)
            assert_foreign_uid_denied(client, status)
            press("Отозвать доступ")
            await_grant(client, False)
            denied(client)
            press("Разрешить на 15 минут")
            assert await_grant(client, True)["schemaVersion"] == 1
            adb("shell", "am", "force-stop", PACKAGE)
            adb("shell", "am", "start", "-W", "-n", PACKAGE + "/.MainActivity")
            denied(client)
        finally:
            assert b"Success" in adb("uninstall", PACKAGE, timeout=30)
    print("ordinaryReleaseLocalOperatorGrantAndProcessRestart: passed", flush=True)
    print("ordinaryReleasePassiveOverlayWithoutNativeOwner: passed", flush=True)
    print("ordinaryReleasePassiveRouteHealthWithoutNativeOwner: passed", flush=True)
    print("ordinaryReleasePassiveRouteCooldownWithoutNativeOwner: passed", flush=True)
    print("releaseAdbLoginStatusUsesConsentAndReturnsOnlyCurrentPublicFields: passed", flush=True)
    print("releaseAdbConsentDeniesForeignUidOnBothProviders: passed", flush=True)
    print("releaseAdbReadConsentDeniesShellWritesOnBothProviders: passed", flush=True)
    print("releaseOperatorStaticTransportBoundary: passed", flush=True)
    print("releaseConfigRenderRequiresConsentAndReportsUnavailableWithoutEngine: passed", flush=True)


if __name__ == "__main__":
    run()
