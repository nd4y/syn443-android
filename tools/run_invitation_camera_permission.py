"""Exercise the system camera prompt on a fresh, disposable Actions emulator."""
import os
import re
import secrets
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

from emulator_policy_ui import anr_owner_diagnostic, tap, tree
from run_vpn_process_faults import PACKAGE, ROOT, adb


def require_initial_camera_denied():
    # PackageManager reads the installed permission without starting or stopping
    # the target process immediately before its first visible Activity.
    user = adb('shell', 'am', 'get-current-user').strip()
    assert re.fullmatch(rb'[0-9]{1,5}', user), 'Unknown emulator user'
    result = adb('shell', 'dumpsys', 'package', 'check-permission',
                 'android.permission.CAMERA', PACKAGE, user.decode('ascii')).strip()
    assert result == b'-1', 'Expected PackageManager to report camera permission denied'


PERMISSION_OWNERS = {'com.android.permissioncontroller', 'com.google.android.permissioncontroller',
                     'com.android.packageinstaller'}
LAUNCHERS = {
    ('com.android.launcher3', 'com.android.launcher3.Launcher'),
    ('com.android.launcher3', 'com.android.launcher3.uioverrides.QuickstepLauncher'),
    ('com.google.android.apps.nexuslauncher', 'com.google.android.apps.nexuslauncher.NexusLauncherActivity'),
}
FALSE_VALUE = re.compile(rb'[ \t]*=[ \t]*false(?=[ \t\r\n]|,(?:\s|$)|$)')


def unlocked(activity, windows):
    # Android releases place this field in different dumps. Accept consistent
    # false markers, including comma-separated records. Ambiguous input is closed.
    seen = False
    for report in (activity, windows):
        for flag in re.finditer(rb'\bm(KeyguardShowing|AodShowing|KeyguardGoingAway|ShowingLockscreen)\b', report):
            if not FALSE_VALUE.match(report, flag.end()):
                return False
            seen |= flag[1] == b'KeyguardShowing'
    return seen


def _preinstall_read(deadline, stage, *args, limit=3, missing=None):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise AssertionError('Pre-install launcher not ready: deadline')
    try:
        raw = adb(*args, timeout=min(remaining, limit))
    except subprocess.CalledProcessError as error:
        # Only the exact shell ENOENT for this fresh path can mean no root.
        if (missing is not None and error.returncode == 1 and isinstance(error.output, bytes)
                and error.output.rstrip(b'\r\n') == b'cat: ' + missing + b': No such file or directory'):
            return None
        raise AssertionError('Pre-install launcher: ' + stage + '_failed') from None
    except subprocess.TimeoutExpired:
        raise AssertionError('Pre-install launcher: ' + stage + '_timeout') from None
    except OSError:
        raise AssertionError('Pre-install launcher: ' + stage + '_transport') from None
    if len(raw) > 1_048_576:
        raise AssertionError('Pre-install launcher: ' + stage + '_oversized')
    return raw


def preinstall_tree(deadline):
    """One fresh observation. Only the launcher loop owns the readiness budget."""
    if _preinstall_read(deadline, 'hardware', 'shell', 'getprop', 'ro.hardware').strip() not in (b'ranchu', b'goldfish'):
        raise AssertionError('Expected disposable emulator')
    path = '/data/local/tmp/syn443-launcher-' + secrets.token_hex(8) + '.xml'
    # Reserve cleanup time even if the hierarchy call times out.
    _preinstall_read(deadline - 2, 'clear', 'shell', 'rm', '-f', path)
    try:
        report = _preinstall_read(deadline - 2, 'dump', 'shell', 'uiautomator', 'dump', path, limit=15)
        raw = _preinstall_read(deadline - 2, 'read', 'shell', 'cat', path, missing=path.encode('ascii'))
    finally:
        _preinstall_read(deadline, 'cleanup', 'shell', 'rm', '-f', path, limit=2)
    # Some cold images return exit status zero with no file before an idle
    # accessibility root exists. Never treat a claimed write as an empty sample.
    status = report.strip()
    pending = {
        b'ERROR: null root node returned by UiTestAutomationBridge.': 'null_root',
        b'ERROR: null root node returned by UiAutomation.': 'null_root',
        b'ERROR: could not get idle state.': 'not_idle',
    }.get(status)
    if raw is None:
        if status and pending is None:
            raise AssertionError('Pre-install launcher: unexpected_missing_file')
        return None, pending or 'missing_file'
    if pending is not None or status.startswith(b'ERROR:'):
        raise AssertionError('Pre-install launcher: contradictory_dump')
    try:
        root = ET.fromstring(raw)
    except (ET.ParseError, ValueError, LookupError):
        raise AssertionError('Pre-install launcher: invalid_xml') from None
    if root.tag != 'hierarchy':
        raise AssertionError('Pre-install launcher: invalid_xml')
    return root, None


def focused_window(*, preinstall_deadline=None):
    """The window ID stays local. Only fixed categories may reach the report."""
    def read(*args):
        if preinstall_deadline is not None:
            return _preinstall_read(preinstall_deadline, 'focus', *args)
        return adb(*args, timeout=3)

    try:
        activity = read('shell', 'dumpsys', 'activity', 'activities')
        # Older images can expose the lock state only in the full window dump.
        section = ('displays',) if b'mKeyguardShowing' in activity else ()
        windows = read('shell', 'dumpsys', 'window', *section)
    except (OSError, subprocess.SubprocessError):
        return 'unavailable', None
    if max(len(activity), len(windows)) > 1_048_576:
        return 'unavailable', None
    # During boot a crash dialog can own focus even when uiautomator has no
    # root. Check every focus line before filtering Keyguard or ambiguous data.
    if preinstall_deadline is not None and re.search(
            rb'(?m)^[ \t]*mCurrentFocus=[^\r\n]* (?:Application Not Responding|Application Error|Application Crash):',
            windows):
        raise AssertionError('The disposable emulator displayed an application crash or ANR before APK installation')
    if not unlocked(activity, windows):
        return 'keyguard', None
    focus = re.findall(rb'(?m)^[ \t]*mCurrentFocus=([^\r\n]*)', windows)
    if len(focus) != 1:
        return 'ambiguous', None
    match = re.fullmatch(rb'Window\{([a-f0-9]+) u0 ([A-Za-z0-9_.]+)/([A-Za-z0-9_.$]+)\}', focus[0].strip())
    if not match:
        return 'unknown', None
    package, name = (value.decode('ascii') for value in match.group(2, 3))
    if name.startswith('.'):
        name = package + name
    identity = package, name, match[1]
    if package == PACKAGE and name == PACKAGE + '.EnrollmentActivity':
        return 'enrollment', identity
    if (package, name) in LAUNCHERS:
        return 'launcher', identity
    if package in PERMISSION_OWNERS and name in {
            owner + '.permission.ui.GrantPermissionsActivity' for owner in PERMISSION_OWNERS}:
        return 'permission', identity
    return 'foreign', None


def display_size(*, preinstall_deadline=None):
    raw = (adb('shell', 'wm', 'size', timeout=3) if preinstall_deadline is None else
           _preinstall_read(preinstall_deadline, 'size', 'shell', 'wm', 'size'))
    sizes = re.findall(rb'(?m)^(?:Physical|Override) size: ([1-9]\d{0,4})x([1-9]\d{0,4})\r?$', raw)
    if not 1 <= len(sizes) <= 2:
        raise AssertionError('Unknown camera fixture display')
    return tuple(map(int, sizes[-1]))


def visible_bounds(node, size):
    if node.get('visible-to-user', 'true') != 'true':
        return None
    match = re.fullmatch(r'\[(\d{1,5}),(\d{1,5})\]\[(\d{1,5}),(\d{1,5})\]', node.get('bounds', ''))
    if not match:
        return None
    left, top, right, bottom = map(int, match.groups())
    if 0 <= left < right <= size[0] and 0 <= top < bottom <= size[1]:
        return left, top, right, bottom
    return None


def camera_state(report):
    rows = re.findall(rb'(?m)^[ \t]*android[.]permission[.]CAMERA: granted=(true|false)(?:, flags=\[([^\]\r\n]*)\])?[ \t]*\r?$', report)
    if len(rows) != 1:
        raise AssertionError('Expected one installed camera permission record')
    granted, flags = rows[0]
    return granted == b'true', b'USER_SET' in {value.strip() for value in flags.split(b'|')}


def installed_camera_state():
    report = adb('shell', 'dumpsys', 'package', PACKAGE)
    permission = b'android.permission.CAMERA'
    if re.search(rb'(?m)^\s*android[.]permission[.]CAMERA:', report):
        return camera_state(report)
    # A fresh installation can list CAMERA only among requested permissions.
    # Verify the target package and its actual denied grant before treating a
    # missing runtime row as undecided. Only an explicit USER_SET row can pass denial.
    name = re.escape(PACKAGE.encode('ascii'))
    assert re.search(rb'(?m)^\s*Package \[' + name + rb'\] \(', report), 'No target package record'
    assert re.search(rb'(?m)^[ \t]*' + re.escape(permission) + rb'[ \t]*\r?$', report), 'Camera request absent'
    require_initial_camera_denied()
    return False, False


def camera_deny_target(nodes):
    owners = {node.get('package') for node in nodes}
    if len(owners) != 1 or not owners <= PERMISSION_OWNERS:
        return None
    owner, = owners
    # Google builds can keep the AOSP resource namespace.
    namespaces = {owner, owner.replace('com.google.android.', 'com.android.')}
    prompts = [node for node in nodes if node.get('resource-id', '').endswith(':id/permission_message')]
    if (len(prompts) != 1 or prompts[0].get('visible-to-user', 'true') != 'true'
            or prompts[0].get('resource-id') not in {name + ':id/permission_message' for name in namespaces}):
        return None
    text = prompts[0].get('text', '').casefold()
    if not re.search(r'\bsyn443\b', text) or not re.search(r'\b(camera|take pictures|record videos?)\b', text):
        return None
    candidates = [node for node in nodes if node.get('resource-id', '').endswith(':id/permission_deny_button')]
    if len(candidates) != 1:
        return None
    button, = candidates
    if (button.get('enabled') == 'true' and button.get('clickable') == 'true'
            and button.get('visible-to-user', 'true') == 'true'
            and button.get('resource-id') in {name + ':id/permission_deny_button' for name in namespaces}):
        return button
    return None


ERROR_CONTROLS = {'aerr_close', 'aerr_wait', 'aerr_report'}
CRASH_PROCESSES = {
    b'io.syn443.android': 'syn443_app',
    b'io.syn443.android:controller': 'syn443_controller',
    b'io.syn443.android:engine': 'syn443_engine',
    **{name.encode('ascii'): 'permission_controller' for name in PERMISSION_OWNERS},
    b'com.android.systemui': 'system_ui',
    b'com.android.settings': 'settings',
}
CRASH_EVENT = re.compile(
    rb'([0-9]{9,12})[.][0-9]{3,6}\s+[0-9]+\s+[0-9]+\s+I\s+am_crash\s*:\s*'
    rb'\[[0-9]{1,5},[0-9]{1,10},([A-Za-z0-9_.:]{1,160}),[^\r\n]*\]'
)


def recent_crash_event_categories(report, now):
    # These observations are adjacent in time only. They do not bind the
    # dialog to one of the events or reveal the process name or error text.
    if len(report) > 1_048_576:
        return ['oversized']
    categories = set()
    for line in report.splitlines():
        if b'am_crash' not in line:
            continue
        match = CRASH_EVENT.fullmatch(line.strip())
        if match is None:
            categories.add('unrecognized')
            continue
        if now - 120 <= int(match[1]) <= now:
            categories.add(CRASH_PROCESSES.get(match[2], 'other'))
    return sorted(categories)


def observe_recent_crash_events():
    try:
        clock = adb('shell', 'date', '+%s', timeout=2).strip()
        if not re.fullmatch(rb'[0-9]{9,12}', clock):
            return ['unavailable']
        report = adb('shell', 'logcat', '-d', '-b', 'events', '-v', 'epoch', '-t', '2048',
                     'am_crash:I', "'*:S'", timeout=3)
        return recent_crash_event_categories(report, int(clock))
    except (OSError, subprocess.SubprocessError):
        return ['unavailable']


def fail_on_error_dialog(nodes, stage):
    controls = sorted({node.get('resource-id', '').rsplit('/', 1)[-1] for node in nodes} & ERROR_CONTROLS)
    if not controls:
        return
    anr_evidence = {}
    owner = anr_owner_diagnostic(evidence=anr_evidence)
    print('Camera test system dialog: ' + repr({
        'stage': stage, 'controls': controls, 'visibleOwner': visible_owner(nodes),
        'anrOwner': owner, 'anrEvidence': anr_evidence,
        'recentCrashEvents': observe_recent_crash_events(),
    }), flush=True)
    raise AssertionError('The disposable emulator displayed an application crash or ANR')


def camera_layout(nodes, target, size):
    # camera_deny_target has already verified the unique camera prompt and
    # owner. Remember the whole choice layout, including nearby allow buttons.
    message = next(n for n in nodes if n.get('resource-id', '').endswith(':id/permission_message'))
    prompt = visible_bounds(message, size)
    deny = visible_bounds(target, size)
    if prompt is None or deny is None:
        return None
    left, top, right, bottom = deny
    if max(left, prompt[0]) < min(right, prompt[2]) and max(top, prompt[1]) < min(bottom, prompt[3]):
        return None
    x, y = (left + right) // 2, (top + bottom) // 2
    others = []
    for node in nodes:
        if (node is target or node.get('enabled') != 'true' or node.get('clickable') != 'true'
                or node.get('visible-to-user', 'true') != 'true'):
            continue
        resource = node.get('resource-id', '')
        if ':id/permission_' not in resource or not resource.endswith('_button'):
            continue
        bounds = visible_bounds(node, size)
        if bounds is None or (bounds[0] <= x < bounds[2] and bounds[1] <= y < bounds[3]):
            return None
        others.append((resource, bounds))
    return size, prompt, deny, tuple(sorted(others))


def short_press(target):
    # Keep the pointer still over the same verified control for several frames.
    left, top, right, bottom = map(int, re.findall(r'\d+', target.get('bounds')))
    x, y = str((left + right) // 2), str((top + bottom) // 2)
    adb('shell', 'input', 'touchscreen', 'swipe', x, y, x, y, '100', timeout=3)


def denial_observation(root, nodes, size):
    target = camera_deny_target(nodes)
    layout = camera_layout(nodes, target, size) if target is not None else None
    focus, window = focused_window()
    if target is None:
        return None, None, 'no_target', focus
    if layout is None or root.get('rotation', '0') != '0':
        return None, None, 'unsafe_layout', focus
    if focus != 'permission' or window is None or window[0] != target.get('package'):
        return None, None, 'wrong_window', focus
    return target, (window, layout), 'ready', focus


def denial_change(previous, current):
    if previous is None:
        return 'first'
    if previous[0] != current[0]:
        return 'window_changed'
    if previous[1] != current[1]:
        return 'layout_changed'
    return 'same_ready'


def last_press_observation(pressed, deadline):
    """One read-only sample, never a new input target or a permission receipt."""
    # The ordinary tree() retries for up to 25 s. Reserve time instead for one
    # fresh dump, cleanup, the two focus reads and another permission poll.
    if deadline - time.monotonic() < 18:
        return 'no_budget'
    try:
        if adb('shell', 'getprop', 'ro.hardware', timeout=1).strip() not in (b'ranchu', b'goldfish'):
            return 'unavailable'
        try:
            size = display_size()
        except AssertionError:
            return 'unavailable'
        if deadline - time.monotonic() < 14:
            return 'no_budget'
        path = '/data/local/tmp/syn443-denial-' + secrets.token_hex(8) + '.xml'
        try:
            adb('shell', 'uiautomator', 'dump', path, timeout=5)
            raw = adb('shell', 'cat', path, timeout=1)
        finally:
            adb('shell', 'rm', '-f', path, timeout=1)
        if len(raw) > 1_048_576:
            return 'unavailable'
        root = ET.fromstring(raw)
        if root.tag != 'hierarchy':
            return 'unavailable'
        if deadline - time.monotonic() < 7:
            return 'no_budget'
        _, current, category, focus = denial_observation(root, list(root.iter('node')), size)
        if focus == 'unavailable':
            return 'unavailable'
        if current is None:
            return category
        return denial_change(pressed, current)
    except (OSError, subprocess.SubprocessError, ET.ParseError, ValueError, LookupError):
        return 'unavailable'


def deny_camera():
    started = time.monotonic()
    deadline = started + 45
    stable = None
    attempts = 0
    last_tap = -2.0
    press_ms = []
    dispatch_ms = []
    pressed = None
    changes = []
    after_last = None
    checks_after_tap = 0
    observed = set()
    # The deadline closes the input window. A final press still needs one
    # bounded PackageManager read, even if dispatch or settling crossed it.
    while time.monotonic() < deadline or (attempts and checks_after_tap == 0):
        # PackageManager can be slow on a cold image. Read it before taking
        # the UI snapshot, never between the last focus check and the tap.
        granted, user_set = installed_camera_state()
        assert not granted, 'Camera was granted during the denial scenario'
        if attempts:
            checks_after_tap += 1
        if user_set:
            assert attempts > 0, 'Unexpected camera decision before denial'
            return
        if time.monotonic() >= deadline:
            break
        # A delayed PackageManager decision must win over a retry. Never
        # retain a snapshot from the quiet period as the basis for a press.
        if time.monotonic() - last_tap < 2:
            time.sleep(.3)
            continue
        if attempts >= 3:
            if after_last is None:
                after_last = last_press_observation(pressed, deadline)
            time.sleep(.3)
            continue
        size = display_size()
        root = tree()
        nodes = list(root.iter('node'))
        fail_on_error_dialog(nodes, 'deny permission')
        target, observation, category, focus = denial_observation(root, nodes, size)
        observed.add((visible_owner(nodes), category, focus))
        now = time.monotonic()
        if now >= deadline:
            break
        if observation is not None and observation == stable:
            if attempts == 1:
                short_press(target)
            else:
                tap(target)
            attempts += 1
            press_ms.append(int((now - started) * 1000))
            last_tap = time.monotonic()
            dispatch_ms.append(int((last_tap - now) * 1000))
            changes.append(denial_change(pressed, observation))
            pressed = observation
            checks_after_tap = 0
            stable = None
        else:
            stable = observation
        time.sleep(.3)
    raise AssertionError(
        f'Camera denial was not acknowledged; taps={attempts}, press_ms={press_ms}, '
        f'pm_reads_after_last_tap={checks_after_tap}, observations={sorted(observed)[:8]}, '
        f'dispatch_ms={dispatch_ms}, changes={changes}, after_last={after_last or "not_sampled"}'
    )


def visible_owner(nodes):
    packages = {n.get('package') for n in nodes}
    if PACKAGE in packages:
        return 'enrollment'
    if packages & {'com.google.android.permissioncontroller','com.android.permissioncontroller','com.android.packageinstaller'}:
        return 'permission'
    if packages & {'com.android.launcher3','com.google.android.apps.nexuslauncher'}:
        return 'launcher'
    if 'com.android.systemui' in packages:
        return 'system_ui'
    return 'other'


def display_state():
    # Keep the disposable emulator and shell caller checks in both processes.
    # A fresh marker binds the finite reply to this observation.
    marker = secrets.token_hex(8)
    try:
        raw = adb('shell', 'content', 'call', '--uri', 'content://' + PACKAGE + '.test.traffic',
                  '--method', 'enrollmentDisplay', '--arg', marker, timeout=4).strip()
    except (OSError, subprocess.SubprocessError):
        return 'unavailable'
    for state in ('awake', 'asleep', 'off', 'locked'):
        if raw == ('Result: Bundle[{result=' + marker + '_' + state + '}]').encode('ascii'):
            return state
    return 'unavailable'


def await_launcher(deadline):
    last = None
    category = 'unavailable'
    while time.monotonic() < deadline:
        status = display_state()
        if status == 'awake':
            category, window = focused_window()
            if category == 'launcher' and window is not None and window == last and time.monotonic() < deadline:
                return
            last = window if category == 'launcher' else None
        else:
            last = None
            category = 'display_' + status
        time.sleep(.3)
    raise AssertionError('Enrollment display not ready: ' + category)


def start_enrollment(deadline):
    await_launcher(deadline)
    try:
        start = adb('shell', 'am', 'start', '-W', '-n', PACKAGE + '/.EnrollmentActivity',
                    '-f', '0x10008000')
    except subprocess.TimeoutExpired:
        raise AssertionError('Enrollment launch: command_timeout') from None
    except (OSError, subprocess.SubprocessError):
        raise AssertionError('Enrollment launch: command_failed') from None
    statuses = re.findall(rb'(?m)^[ \t]*Status:[ \t]*([^\r\n]*)', start)
    if re.search(rb'(?m)^[ \t]*(?:Error[: ]|Exception |Security exception:)', start):
        category = 'activity_error'
    elif len(statuses) != 1:
        category = 'ambiguous_status' if statuses else 'missing_status'
    elif statuses[0].strip() == b'ok':
        return
    else:
        category = 'activity_timeout' if statuses[0].strip() == b'timeout' else 'unknown_status'
    raise AssertionError('Enrollment launch: ' + category)


def find_node(predicate, stage, reveal=False, recover_initial_focus=False):
    deadline = time.monotonic() + 45
    observed = set()
    retry_after = time.monotonic() + 8
    while time.monotonic() < deadline:
        nodes = list(tree().iter('node'))
        fail_on_error_dialog(nodes, stage)
        matches = [node for node in nodes if node.get('enabled') == 'true' and predicate(node)]
        owner = visible_owner(nodes)
        packages = {node.get('package') for node in nodes}
        size = display_size() if packages == {PACKAGE} else None
        focus, window = focused_window()
        observed.add((owner, focus, min(2, len(matches))))
        if time.monotonic() >= deadline:
            break
        if recover_initial_focus and focus == 'launcher' and packages == {window[0]} and time.monotonic() >= retry_after:
            recover_initial_focus = False
            start_enrollment(deadline)
            continue
        if focus == 'enrollment' and size is not None:
            if len(matches) == 1 and visible_bounds(matches[0], size):
                return matches[0]
            panes = [node for node in nodes if node.get('scrollable') == 'true']
            if reveal and not matches and len(panes) == 1:
                bounds = visible_bounds(panes[0], size)
                if bounds:
                    left, top, right, bottom = bounds
                    x = str((left + right) // 2)
                    adb('shell','input','swipe',x,str((top + 3*bottom)//4),x,str((3*top + bottom)//4),'250')
        time.sleep(.3)
    raise AssertionError(f'Camera permission stage {stage} lacked a unique visible control; observed {sorted(observed)[:8]}')


def await_preinstall_launcher(deadline):
    """Observe launcher responsiveness before the first install, with no app or test provider."""
    previous = None
    reason = 'deadline'
    while time.monotonic() < deadline:
        before = focused_window(preinstall_deadline=deadline)
        root, pending = preinstall_tree(deadline)
        if root is not None:
            # Inspect every hierarchy, including unknown focus and interrupted transitions.
            fail_on_error_dialog(list(root.iter('node')), 'before APK installation')
            size = display_size(preinstall_deadline=deadline)
        after = focused_window(preinstall_deadline=deadline)
        if time.monotonic() >= deadline:
            break

        category, window = after
        roots = root.findall('node') if root is not None else []
        current = None
        if root is None:
            if reason != pending:
                print('Pre-install launcher pending: ' + pending, flush=True)
            reason = pending
        elif before != after:
            reason = 'focus_changed'
        elif category != 'launcher' or window is None:
            reason = 'launcher_unconfirmed'
        elif (len(roots) != 1 or roots[0].get('package') != window[0] or
              not visible_bounds(roots[0], size)):
            reason = 'root_unconfirmed'
        elif not any(node.get('package') == window[0] and node.get('enabled') == 'true' and
                     visible_bounds(node, size) for node in roots[0].iter('node') if node is not roots[0]):
            reason = 'content_unconfirmed'
        else:
            # Widgets can be hosted by another package. Require the launcher's
            # own visible content twice, bound to the exact same unlocked window.
            current = (window, size)
            if previous == current:
                return
            reason = 'awaiting_stability'
        previous = current
        time.sleep(min(.5, max(0, deadline - time.monotonic())))
    raise AssertionError('Pre-install launcher not ready: ' + reason)


def main(*, before_install=False):
    if not __debug__:
        raise AssertionError('Disposable emulator checks require enabled assertions')
    assert os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('SYN443_CI_AVD') == 'syn443-ci'
    assert adb('emu', 'avd', 'name').splitlines() == [b'syn443-ci', b'OK']
    assert adb('shell', 'getprop', 'ro.hardware').strip() in (b'ranchu', b'goldfish')
    if before_install:
        assert adb('shell', 'id', '-u', timeout=3).strip() == b'2000', 'Expected ordinary emulator shell'
        await_preinstall_launcher(time.monotonic() + 60)
        print('Pre-install launcher ready', flush=True)
        return

    def require_denied():
        report = adb('shell', 'am', 'instrument', '-w', '-e', 'observeCameraPermission', 'true',
                     PACKAGE + '.test/io.syn443.android.EnrollmentDriver')
        assert re.findall(rb'(?m)^INSTRUMENTATION_RESULT: cameraPermission=(\w+)\s*$', report) == [b'denied']
        assert re.findall(rb'(?m)^INSTRUMENTATION_CODE: (-?\d+)\s*$', report) == [b'-1']
    require_initial_camera_denied()
    assert installed_camera_state() == (False, False), 'Camera must start without a user decision'
    adb('shell', 'input', 'keyevent', 'KEYCODE_WAKEUP')
    adb('shell', 'wm', 'dismiss-keyguard')
    fail_on_error_dialog(list(tree().iter('node')), 'before enrollment launch')
    start_enrollment(time.monotonic() + 45)
    try:
        def label(text):
            return lambda n: n.get('package') == PACKAGE and n.get('text') == text
        tap(find_node(label('Сканировать QR'), 'open scanner', reveal=True, recover_initial_focus=True))
        try:
            deny_camera()
        except AssertionError:
            # Closed categories only. No packages, request text, or raw dumps.
            print(f'Camera terminal focus={focused_window()[0]}, display={display_state()}', flush=True)
            raise
        find_node(label('QR из фото'), 'image alternative')
        find_node(lambda n: n.get('package') == PACKAGE and n.get('class') == 'android.widget.EditText', 'paste alternative')
        assert b'EnrollmentActivity' in adb('shell', 'dumpsys', 'activity', 'top')
    finally:
        if focused_window()[0] == 'enrollment':
            adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
    require_denied()
    suite = ET.Element('testsuite', name='InvitationCameraPermission', tests='1', failures='0')
    ET.SubElement(suite, 'testcase', classname='io.syn443.android.InvitationCameraPermission', name='systemDenialReturnsToEnrollmentWithImageAndPaste')
    path = ROOT / 'app/build/outputs/androidTest-results/external/TEST-invitation-camera-permission.xml'
    path.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(suite).write(path, encoding='utf-8', xml_declaration=True)


if __name__ == '__main__':
    if sys.argv[1:] not in ([], ['--before-install']):
        raise SystemExit('Unknown camera check phase')
    main(before_install=bool(sys.argv[1:]))
