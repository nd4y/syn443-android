"""Run the already scanned APK pair on the disposable Actions emulator."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

from build_manifest import APKS, apk_record
from local_route_fixture import instrumentation_arguments
from run_packaged_ssh import tun_peer
from collect_public_emulator import CLASS, METHOD
from instrumentation_timing import HostReceiptTiming, MAX_RECEIPT_MS, collect_instrumentation


LIFECYCLE_CLASS = 'io.syn443.android.VpnLifecycleTest'
LIFECYCLE_SECONDS = 600
LIFECYCLE_COUNT = 30
TRIAL_HOST_CLASS = 'io.syn443.android.TrialEngineHostTest'
TRIAL_HOST_SECONDS = 90
TRIAL_HOST_CASES = frozenset({
    (TRIAL_HOST_CLASS, 'invalidTrialTransactionsCloseEveryDescriptorWithoutClaimingTheHost'),
    (TRIAL_HOST_CLASS, 'signedTrialHostCannotOutliveItsOriginalBootDeadline'),
    (TRIAL_HOST_CLASS, 'confirmedSessionRestoresOnlyAfterRemoteCandidateExit'),
    (TRIAL_HOST_CLASS, 'oneTunCarriesSignedBaselineCandidateAndRestoredBaseline'),
})
# Group account, overlay, shared ingress and editor navigation checks in
# one bounded invocation using only the ordinary test driver's arguments.
STATE_UI_COUNTS = {
    'io.syn443.android.AccountNavigationTest': 6,
    'io.syn443.android.NetBirdProfileStateTest': 18,
    'io.syn443.android.PackagedSharedIngressTest': 3,
    'io.syn443.android.AdminEditorRouteTest': 6,
}
STATE_UI_CLASSES = tuple(STATE_UI_COUNTS)
STATE_UI_SECONDS = 300
# Editor and trial screens need only the ordinary Wi-Fi fixture on this APK pair.
EDITOR_UI_COUNTS = {
    'io.syn443.android.AdminEditorUiTest': 18,
    'io.syn443.android.AdminTrialUiTest': 3,
    'io.syn443.android.AdminTrialRouteTest': 16,
    'io.syn443.android.AdminTrialConsentTest': 4,
}
EDITOR_UI_CLASSES = tuple(EDITOR_UI_COUNTS)
# The editor grew from 29 to 41 UI cases. Keep about ten seconds per
# case in the shared process without extending the end-to-end ceiling.
EDITOR_UI_SECONDS = 420
ADMIN_LOGIN_CLASSES = ('io.syn443.android.LoginControllerTest',
                       'io.syn443.android.AdminOperationRouteTest')
ADMIN_LOGIN_SECONDS = 600
# Keep the remaining operator screens together and leave login's budget intact.
ADMIN_UI_CLASSES = tuple('io.syn443.android.' + name for name in (
    'AdminActivationInventoryTest', 'AdminAdvisoryResetUiTest', 'AdminComparisonRouteTest',
    'AdminComparisonUiTest', 'AdminEntryControlsTest', 'AdminNativeUiTest',
    'AdminOperationUiTest', 'AdminPanelEntryTest', 'AdminPublicationUiTest', 'ServiceAdminEntryTest',
))
ADMIN_UI_COUNT = 51
ADMIN_UI_SECONDS = 360
# Invitation dialogs and foreground handoffs have a separate invocation on
# the same installed pair. Account for all methods before producing any XML.
INVITATION_CLASSES = tuple('io.syn443.android.' + name for name in (
    'AdminInvitationIpcTest', 'AdminInvitationLinkTest', 'AdminInvitationReturnTest', 'AdminInvitationUiTest',
))
INVITATION_COUNT = 24
INVITATION_SECONDS = 420
# A separate bounded invocation on the same APK pair. No retries or source
# exclusions from the final identity inventory. The evidence gate independently
# checks the exact methods required for every class in this group.
LOCAL_ROUTE_CLASSES = tuple('io.syn443.android.' + name for name in (
    'LocalRouteTrafficReadinessTest', 'LocalMeshAttemptTest',
    'LocalOrderedDnsTest', 'LocalProxyOptionsTest', 'LocalRouteActivityTest', 'LocalRouteControlsTest',
    'LocalRouteInputTest', 'LocalRouteReceiverTest', 'LocalRouteEnvelopeTest',
    'LocalRouteExplanationTest', 'LocalSubscriptionControlsTest', 'LocalSubscriptionJournalTest',
    'LocalSubscriptionPreviewTest', 'LocalSubscriptionWorkTest', 'LocalNetworkPermissionTest', 'LocalRoutePlanTest',
    'LocalWireGuardTest', 'RoutingPlatformTest',
))
LOCAL_ROUTE_SECONDS = 360
# Isolate the encrypted SQL and real media work on the same APK pair. The
# shell still caps the total runtime independently of per-phase ceilings.
CHAT_STORAGE_CLASS = 'io.syn443.android.ChatStorageTest'
CHAT_STORAGE_COUNT = 24
CHAT_STORAGE_SECONDS = 240


def source_inventory(root):
    """Closed current source shape; compiled outcomes must match every identity."""
    identities = set()
    for path in sorted((root / 'app/src/androidTest/kotlin').rglob('*.kt')):
        text = path.read_text(encoding='utf-8')
        methods = re.findall(r'@Test\s+fun\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(', text)
        annotations = len(re.findall(r'@Test\b', text))
        if not methods:
            if annotations:
                raise ValueError('Unsupported instrumented test source inventory')
            continue
        package = re.search(r'^package\s+([A-Za-z0-9_.]+)\s*$', text, re.MULTILINE)
        if (not package or not re.search(r'\bclass\s+' + re.escape(path.stem) + r'\b', text)
                or annotations != len(methods)):
            raise ValueError('Unsupported instrumented test source inventory')
        for method in methods:
            identity = (package[1] + '.' + path.stem, method)
            if identity in identities:
                raise ValueError('Duplicate instrumented source identity')
            identities.add(identity)
    if not LIFECYCLE_COUNT < len(identities) <= 10000 or sum(c == LIFECYCLE_CLASS for c, _ in identities) != LIFECYCLE_COUNT:
        raise ValueError('Incomplete instrumented source inventory')
    return frozenset(identities)


def separate_classes():
    return (LIFECYCLE_CLASS, *ADMIN_LOGIN_CLASSES, *LOCAL_ROUTE_CLASSES, CHAT_STORAGE_CLASS,
            *ADMIN_UI_CLASSES, *INVITATION_CLASSES, *STATE_UI_CLASSES, *EDITOR_UI_CLASSES, TRIAL_HOST_CLASS)


def phase_inventory(expected):
    """Partition by exact class and reject drift before granting any fixture opt-in."""
    trial_host = {identity for identity in expected if identity[0] == TRIAL_HOST_CLASS}
    lifecycle = {identity for identity in expected if identity[0] == LIFECYCLE_CLASS}
    editor_ui = {identity for identity in expected if identity[0] in EDITOR_UI_CLASSES}
    admin_login = {identity for identity in expected if identity[0] in ADMIN_LOGIN_CLASSES}
    state_ui = {identity for identity in expected if identity[0] in STATE_UI_CLASSES}
    admin_ui = {identity for identity in expected if identity[0] in ADMIN_UI_CLASSES}
    invitation = {identity for identity in expected if identity[0] in INVITATION_CLASSES}
    local_routes = {identity for identity in expected if identity[0] in LOCAL_ROUTE_CLASSES}
    chat_storage = {identity for identity in expected if identity[0] == CHAT_STORAGE_CLASS}
    separate = separate_classes()
    ordinary = {identity for identity in expected if identity[0] not in separate}
    if (not ordinary or len(chat_storage) != CHAT_STORAGE_COUNT or not local_routes or not admin_login or not lifecycle
            or len(set(separate)) != len(separate) or len(set(expected)) != len(expected)
            or trial_host != TRIAL_HOST_CASES
            or Counter(owner for owner, _ in state_ui) != STATE_UI_COUNTS
            or Counter(owner for owner, _ in editor_ui) != EDITOR_UI_COUNTS
            or len(admin_ui) != ADMIN_UI_COUNT or {owner for owner, _ in admin_ui} != set(ADMIN_UI_CLASSES)
            or len(invitation) != INVITATION_COUNT or {owner for owner, _ in invitation} != set(INVITATION_CLASSES)
            or {owner for owner, _ in admin_login} != set(ADMIN_LOGIN_CLASSES)
            or {owner for owner, _ in local_routes} != set(LOCAL_ROUTE_CLASSES)):
        raise ValueError('Incomplete instrumentation phase inventory')
    return (ordinary, state_ui, admin_ui, invitation, chat_storage, local_routes,
            editor_ui, admin_login, trial_host, lifecycle)


def verify_phase(suite, expected):
    if (suite.tag != 'testsuite' or suite.get('tests') != str(len(expected))
            or any(case.tag != 'testcase' for case in suite)):
        raise ValueError('Invalid instrumentation phase XML')
    identities = [(case.get('classname'), case.get('name')) for case in suite]
    if len(identities) != len(set(identities)) or set(identities) != set(expected):
        raise ValueError('Instrumentation phase identity inventory mismatch')


def merge_phases(main_suite, state_ui_suite, admin_ui_suite, invitation_suite, chat_suite,
                 local_suite, editor_ui_suite, admin_login_suite, trial_host_suite, lifecycle_suite, expected):
    suite = ET.Element('testsuite', name='Packaged Android instrumentation', tests=str(len(expected)))
    phases = (main_suite, state_ui_suite, admin_ui_suite, invitation_suite, chat_suite,
              local_suite, editor_ui_suite, admin_login_suite, trial_host_suite, lifecycle_suite)
    for phase, identities in zip(phases, phase_inventory(expected), strict=True):
        verify_phase(phase, identities)
        if any(len(case) for case in phase):
            raise ValueError('Unsuccessful instrumentation phase cannot be merged')
        suite.extend(phase)
    verify_phase(suite, expected)
    return suite


def verify_apks(root, manifest, source, run, attempt):
    if (manifest.get('schemaVersion') != 1 or manifest.get('sourceCommit') != source
            or manifest.get('actionsRun') != run or not 1 <= manifest.get('actionsAttempt', 0) <= attempt):
        raise ValueError('APK manifest belongs to another workflow build')
    for path, package in APKS:
        if apk_record(root, path, package) != manifest['artifacts'].get(path.as_posix()):
            raise ValueError('Downloaded APK differs from its build manifest')


class InstrumentationInterrupted(ValueError):
    pass


_FAILURE_CATEGORIES = {
    'androidx.compose.ui.test.ComposeTimeoutException': 'compose_timeout',
    'java.lang.AssertionError': 'assertion',
    'junit.framework.AssertionFailedError': 'assertion',
    'org.junit.ComparisonFailure': 'assertion',
    'java.lang.IllegalStateException': 'invalid_state',
}
_FAILURE_HEADS = {
    **_FAILURE_CATEGORIES,
    'java.lang.ArrayIndexOutOfBoundsException': 'index_error',
    'java.lang.IndexOutOfBoundsException': 'index_error',
    'androidx.compose.runtime.ComposeRuntimeError': 'unknown',
    'java.lang.IllegalArgumentException': 'unknown',
    'java.lang.RuntimeException': 'unknown',
}
_COMPOSE_FAILURES = frozenset(('slot_table', 'compose_change', 'compose_measure'))
_FAILURE_CODES = frozenset(_FAILURE_HEADS.values()) | _COMPOSE_FAILURES | {'compose_assertion', 'lifecycle'}
_MEASURE_THROW = 'androidx.compose.ui.internal.InlineClassHelperKt.throwIllegalArgumentException'
_MEASURE_FRAMES = {
    'androidx.compose.ui.node.MeasureAndLayoutDelegate.measureAndLayout': 'measure_delegate',
    'androidx.compose.ui.platform.AndroidComposeView.measureAndLayout': 'measure_view',
}
_FRAME_LIMIT = 8
_FRAME_LABELS = {
    'androidx.compose.runtime.' + package + method: label
    for package in ('', 'composer.gapbuffer.')
    for method, label in {
        'SlotWriter.moveSlotGapTo': 'move_slot_gap',
        'SlotWriter.moveGroupGapTo': 'move_group_gap',
        'SlotWriter.removeSlots': 'remove_slots',
        'SlotWriter.removeGroup': 'remove_group',
        'SlotWriter.removeGroups': 'remove_groups',
        'SlotWriter.insertSlots': 'insert_slots',
        'SlotWriter.update': 'update_slot',
        'SlotWriter.close': 'close_writer',
        'SlotReader.next': 'read_slot',
        'SlotTable.clear': 'clear_table',
    }.items()
}
_FRAME_LABELS.update({
    **_MEASURE_FRAMES,
    'androidx.compose.ui.platform.AndroidComposeView.dispatchDraw': 'dispatch_draw',
    'androidx.compose.runtime.ComposerKt.removeCurrentGroup': 'remove_current_group',
    'androidx.compose.runtime.changelist.Operation$RemoveCurrentGroup.execute': 'change_remove',
    'androidx.compose.runtime.changelist.ChangeList.executeAndFlushAllPendingChanges': 'flush_changes',
    'androidx.compose.runtime.CompositionImpl.applyChangesInLocked': 'apply_locked',
    'androidx.compose.runtime.CompositionImpl.applyChanges': 'apply_changes',
    'androidx.compose.runtime.CompositionImpl.applyLateChanges': 'apply_late',
    'androidx.compose.runtime.CompositionImpl.dispose': 'dispose',
    'androidx.compose.ui.platform.WrappedComposition.dispose': 'wrapped_dispose',
    'androidx.compose.ui.platform.WrappedComposition.onStateChanged': 'wrapped_state',
})
_FRAME_CODES = frozenset(_FRAME_LABELS.values())


class _InterruptedStack:
    """Keep only closed codes from one stack field, never an exception message or a frame."""
    def __init__(self):
        self.category = None
        self.await_frame = False
        self.measure_candidate = False
        self.inline_layout = False
        self.depth = 0
        self.frames = []

    def header(self, exception):
        if self.category is not None:  # More than one stack header is ambiguous.
            self.category = 'unknown'
            self.await_frame = False
            self.frames.clear()
            return
        self.category = _FAILURE_HEADS.get(exception, 'unknown')
        self.await_frame = exception in _FAILURE_HEADS and self.category != 'compose_timeout'
        self.measure_candidate = exception == 'java.lang.IllegalArgumentException'

    def frame(self, line):
        if not self.await_frame:
            return
        # Use the first direct frame. The pinned Compose UI can put its fixed
        # argument helper immediately before measureAndLayout. Accept only that
        # adjacent pair, never a later wrapper, suppressed error or nested cause.
        text = line.lstrip()
        if not text.startswith('at '):
            if self.depth or text.startswith(('Caused by:', 'Suppressed:')):
                self.await_frame = False
            return
        self.await_frame = False
        if len(text) > 512:
            return
        match = re.fullmatch(r'at ([A-Za-z0-9_.$-]+)\((?:[A-Za-z0-9_.$]+(?::[0-9]+)?|Unknown Source|Native Method)\)', text)
        if not match:
            return
        target = match[1]
        if not self.depth:
            if self.measure_candidate and target == _MEASURE_THROW:
                self.inline_layout = True
                self.depth = 1
                self.await_frame = True
                return
            self._classify(target)
        elif self.inline_layout:
            self.inline_layout = False
            if target not in _MEASURE_FRAMES:
                return
            self._classify(target)
        if self.category in _COMPOSE_FAILURES:
            # Unknown frames consume a position too. Never search deeper or emit
            # an untrusted class, method, file, line number or message.
            self.depth += 1
            self.await_frame = self.depth < _FRAME_LIMIT
            if target in _FRAME_LABELS:
                self.frames.append(_FRAME_LABELS[target])

    def _classify(self, target):
        if self.measure_candidate and target in _MEASURE_FRAMES:
            self.category = 'compose_measure'
        elif re.match(r'androidx\.compose\.runtime\.(?:composer\.gapbuffer\.)?Slot(?:Table|Writer|Reader)[.$]', target):
            self.category = 'slot_table'
        elif target.startswith(('androidx.compose.runtime.changelist.', 'androidx.compose.runtime.CompositionImpl.applyChanges',
                                'androidx.compose.runtime.CompositionImpl.applyLateChanges')):
            self.category = 'compose_change'
        elif self.category == 'assertion' and target.startswith('androidx.compose.ui.test.'):
            self.category = 'compose_assertion'
        elif target.startswith(('androidx.lifecycle.', 'androidx.test.core.app.ActivityScenario.',
                                'androidx.activity.ComponentActivity.')):
            self.category = 'lifecycle'


def interruption(reporter_line, cases, total, active, expected=None, timing=None, previous_failure=None,
                 previous_frames=(), owner_checkpoints=None):
    """Keep the checked-in active name and report a paired outcome only for a known phase."""
    reason = {
        None: 'deadline',
        'INSTRUMENTATION_RESULT: shortMsg=Process crashed.': 'process_crashed',
        'INSTRUMENTATION_RESULT: shortMsg=Process crashed': 'process_crashed',
    }.get(reporter_line, 'runner_stopped')
    summary = f'Android instrumentation {reason}; completed={len(cases)}/{total or 0}'
    if active is None and (not cases or expected is None):
        return InstrumentationInterrupted(summary)
    try:
        inventory = source_inventory(Path(__file__).resolve().parents[1])
    except (OSError, ValueError, RuntimeError):
        # A missing or unreadable checkout must not obscure the original stop.
        return InstrumentationInterrupted(summary)
    if expected is not None:
        if not inventory.issuperset(expected):
            return InstrumentationInterrupted(summary)
        inventory = expected
        _main_receipt_summary(timing, expected, cases, active)
    if active is not None and active in inventory and max(map(len, active)) <= 200:
        summary += '; active=' + '.'.join(active)
    if expected is not None and cases:
        # Insertion order is the order of validated terminal events. A partial
        # next status or the source discovery order must never select a case.
        previous, code = next(reversed(cases.items()))
        outcome = {0: 'pass', -1: 'error', -2: 'failed', -3: 'skipped', -4: 'skipped'}.get(code)
        if outcome and previous in inventory and max(map(len, previous)) <= 200:
            summary += '; previous=' + '.'.join(previous) + '; previous_result=' + outcome
            if code == -2:
                summary += '; previous_failure=' + (previous_failure if previous_failure in _FAILURE_CODES else 'unknown')
                if (previous_failure in _COMPOSE_FAILURES and 0 < len(previous_frames) <= _FRAME_LIMIT
                        and all(label in _FRAME_CODES for label in previous_frames)):
                    summary += '; previous_frames=' + ','.join(previous_frames)
                # Never borrow a checkpoint from a partly reported active case
                # or scan back to an earlier failure that had more information.
                checkpoint = owner_checkpoints.get(previous) if owner_checkpoints else None
                if valid_owner_checkpoint(previous, checkpoint):
                    summary += '; previous_owner=' + ','.join(checkpoint)
    return InstrumentationInterrupted(summary)


VPN_LIFECYCLE_CLASS = 'io.syn443.android.VpnLifecycleTest'
AC21_IDENTITY = (VPN_LIFECYCLE_CLASS, 'retainedTunStopsAndRestoresDnsAndIpv6ForAnotherUid')
HANDOVER_IDENTITY = (VPN_LIFECYCLE_CLASS, 'nativeNetworkAcknowledgementRestoresTrafficWithoutDiagnosticConsent')
AC15_IDENTITY = (VPN_LIFECYCLE_CLASS, 'unavailableNetBirdKeepsSplitDnsPrivateAndAssignedHttpReachableForAnotherUid')
RESOURCE_UI_IDENTITY = ('io.syn443.android.PrototypeTest', 'resourceSnapshotIsExplicitAndVisible')
SUBSCRIPTION_UI_IDENTITY = ('io.syn443.android.LocalSubscriptionControlsTest',
                            'backgroundRevocationWakesIdleSubscriptionsOnlyWhileVisible')
SUBSCRIPTION_UI_STAGES = frozenset(('INITIAL_READ', 'VISIBLE_SIGNAL', 'VISIBLE_RESULT', 'HIDDEN_SIGNAL',
                                    'HIDDEN_IDLE', 'RESUME_READ', 'RESUME_IDLE'))
VIDEO_UI_IDENTITY = ('io.syn443.android.ChatVideoResponsivenessTest',
                     'composerCancelsVideoWhileEncoderStartupIsBlocked')
VIDEO_UI_STAGES = frozenset(('setup', 'pick', 'startup', 'threads', 'progress', 'cancel',
                             'blocked', 'release', 'enabled', 'cleanup'))

VPN_PHASES = {'Off', 'NoNetwork', 'Online', 'Starting', 'Connecting', 'Recovering', 'Degraded',
              'NeedsAction', 'NeedsPermission', 'NeedsLogin', 'NeedsUnlock', 'BlockedByPolicy'}
VPN_REASONS = {'network_unavailable', 'network_changed', 'network_capabilities_changed', 'captive_portal',
               'dns_resolution_failed', 'tls_failed', 'transport_failed', 'transport_eof', 'required_https_ok',
               'native_start_failed', 'native_release_timeout', 'policy_gate_pending', 'health_check_timeout',
               'awaiting_identity_release', 'native_bind_failed', 'native_binding_died', 'native_binding_timeout',
               'native_died', 'native_disconnected', 'native_handshake_failed', 'native_ipc_failed',
               'native_late_start', 'native_null_binding', 'native_progress_timeout', 'native_restart_budget',
               'native_start', 'retry_scheduled', 'user_stop'}
LARGE_TEXT_CLASS = 'io.syn443.android.LargeTextViewportTest'
LARGE_TEXT_METHODS = {
    'vpnPrimaryActionAtLargeTextKeepsStopReachable',
    'adminInventoryAtLargeTextKeepsExplicitNavigationReachable',
    'adminEditorAtLargeTextKeepsReviewedConfirmationReachable',
    'adminComparisonAtLargeTextKeepsLocalConfirmationReachable',
    'diagnosticBundleAtLargeTextKeepsExplicitExportReachable',
    'netbirdAtLargeTextKeepsDiagnosticsAndPagingReachable',
    'chatComposerAtLargeTextKeepsExplicitSendReachable',
}
LARGE_TEXT_STAGES = {'viewport', 'baseline', 'large', 'resize', 'action', 'dialog'}
LARGE_TEXT_CODES = {
    'width', 'reveal', 'layout_action', 'layout_none', 'layout_multiple', 'font_scale', 'overflow',
    'overflow_width_bounded', 'overflow_width_unbounded',
    'overflow_height_bounded', 'overflow_height_unbounded', 'overflow_max_lines',
    'ellipsis', 'line_geometry', 'line_width', 'line_height', 'text_end',
    'line_width_subpixel', 'line_width_at_least_px',
    'text_changed', 'height', 'node', 'visible', 'enabled', 'clickable', 'bounds',
    'target_width', 'target_height', 'horizontal', 'vertical', 'label', 'root',
}


def large_text_checkpoint(stack_head):
    # Exact marker and closed vocabulary only. Do not reflect arbitrary assertion
    # messages, numbers, semantics, labels, device IDs, paths or trailing material.
    match = re.fullmatch(
        r'java\.lang\.AssertionError: SYN443_LARGE_TEXT_V1 stage=([a-z_]{1,32}) code=([a-z_]{1,32})',
        stack_head,
    )
    if match is not None and match[1] in LARGE_TEXT_STAGES and match[2] in LARGE_TEXT_CODES:
        return match[1], match[2]
    return None


def vpn_lifecycle_snapshot(stack_head):
    if len(stack_head) > 512:
        return None
    match = re.match(
        r'java\.lang\.AssertionError: VPN lifecycle deadline exceeded: phase=([^,\r\n]{0,48}), '
        r'reason=([^,\r\n]{0,64}), wifi=(true|false|unknown), ',
        stack_head,
    )
    if match is None:
        return None
    phase, reason, wifi = match.groups()
    tail = stack_head[match.end():]
    fixture_field = r', fixtureWifi=(unavailable_before_test|unavailable_after_enable|association_unavailable)'
    flags = ()
    if tail.startswith('stage='):
        # Do not echo arbitrary assertion text, process IDs or counters.
        flag = r'(true|false|unknown)'
        details = re.fullmatch(
            rf'stage=(setup_stop|connect|scenario|wifi|teardown_stop), desiredOn={flag}, engineStateKnown={flag}, '
            rf'engineActive={flag}, processPresent={flag}, resetReady={flag}, tunnelSeen=(true|false)'
            rf'(?:{fixture_field})?', tail,
        )
        if details is None:
            return None
        *flags, fixture = details.groups()
    elif tail.startswith('desiredOn='):
        # Older APKs included a raw PID in the suffix. Only retain the closed Wi-Fi marker.
        legacy = re.search(fixture_field + r'\Z', tail)
        fixture = legacy[1] if legacy else None
    else:
        return None
    return (phase if phase in VPN_PHASES else 'unknown',
            reason if reason in VPN_REASONS else 'other',
            wifi, fixture, *flags)


def valid_udp_sockets(sockets, size):
    # One isolated call. Only successful sends are recorded, in order.
    return sockets == 'unknown' or (len(sockets) == size and
                                    re.fullmatch(r'(?:n[nr]*)?x*', sockets) is not None)


def ac21_checkpoint(stack_head):
    # Admit only the synthetic outcome, never the per-probe challenge, shell reply or exception text.
    match = re.fullmatch(
        r'java\.lang\.AssertionError: SYN443_AC21_V([1234]) phase=(baseline|no_reader|restored) '
        r'step=(window_before|provider|window_after|receipts) '
        r'result=(none|uid|before|dns_a|dns_aaaa|ipv6|after|unknown|(?:ok|timeout)_(?:ok|timeout)_(?:ok|timeout)) '
        r'receipts=([01]{3})(?: apply=(unchecked|no_reader|incomplete|changed|unavailable|stable) '
        r'a=(missing|pending|sent) aaaa=(missing|pending|sent))?'
        r'(?: named=([01]{2}) sockets=([nrx]{2}|unknown))?'
        r'(?: sender=(stable|changed|no_vpn|no_dns|no_routes|unknown) bgBefore=([01]{2}) bgAfter=([01]{2}))?',
        stack_head,
    )
    if not match:
        return None
    version, phase, step, result, receipts, boundary, a, aaaa, named, sockets, sender, before, after = match.groups()
    if (version in ('3', '4')) != (named is not None) or (version == '4') != (sender is not None):
        return None
    if version == '1':
        return (phase, step, result, receipts) if boundary is None else None
    if boundary is None or (phase == 'no_reader') != (boundary == 'no_reader'):
        return None
    if (a == 'missing') != (receipts[0] == '0') or (aaaa == 'missing') != (receipts[1] == '0'):
        return None
    basic = phase, step, result, receipts, boundary, a, aaaa
    if version == '2':
        return basic
    if not valid_udp_sockets(sockets, 2) or any(m > n for m, n in zip(receipts[:2], named)):
        return None
    if sockets != 'unknown' and result.count('_') == 2 and 'x' in sockets:
        return None
    trace = basic + (named, sockets)
    if version == '3':
        return trace
    # A timeout observation may survive a later probe or post-check error.
    if sender != 'unknown':
        timeout = result.count('_') == 2 and 'timeout' in result.split('_')[:2]
        if not timeout and result not in ('dns_aaaa', 'ipv6', 'after'):
            return None
        if sockets != 'unknown' and sockets[0] == 'x':
            return None
    # No earlier challenge exists before the baseline sample. No dispatch
    # means the worker could only have observed the pre-sample window.
    if phase == 'baseline' and (before[1] == '1' or after[1] == '1'):
        return None
    if step == 'window_before' and (result != 'none' or after != '00'):
        return None
    return trace + (sender, before, after)


def handover_receipt(match, size):
    if not match:
        return None
    version, result, udp, same, named, sockets = match.groups()
    if version == '1':
        return (result, udp, same) if named is None else None
    if named is None or not valid_udp_sockets(sockets, size) or not (udp[0] >= named >= udp[1] >= udp[2]):
        return None
    if sockets != 'unknown' and result in ('ok', 'repeat_timeout', 'timeout'):
        expected = 1 if result == 'timeout' else size
        if len(sockets.rstrip('x')) != expected:
            return None
    return result, udp, same, named, sockets


def handover_checkpoint(stack_head):
    match = re.fullmatch(
        r'java\.lang\.AssertionError: SYN443_HANDOVER_V([12]) phase=baseline '
        r'result=(ready|ok|timeout|repeat_timeout|stale|invalid(?:_uid|_before|_dns_a|_between|_repeat|_after)?) '
        r'udp=([012]{3}) same=([01]{5}|unknown)(?: named=([012]) sockets=([nrx]{2}|unknown))?', stack_head,
    )
    return handover_receipt(match, 2)


def dns_checkpoint(identity, stack_head):
    # Never emit exception messages, queries, addresses, names or process IDs.
    if identity == AC15_IDENTITY:
        match = re.fullmatch(
            r'java\.lang\.AssertionError: SYN443_AC15_V([123]) stage='
            r'(uid|before|dns_a|dns_a_timeout|overlay_a|inside_http|inside_dns_timeout|inside_http_timeout|'
            r'overlay_aaaa|public_aaaa|public_aaaa_timeout|after|unknown) receipts=([01]{7}) same=([01]{5}|unknown)'
            r'(?: named=([01]{3}) sent=([01]{3}) sockets=([nrx]{5}|unknown) overlay=([dtx]{2}|unknown))?'
            r'(?: sender=(stable|changed|no_vpn|no_dns|no_routes|unknown) bgBefore=([01]{2}) bgAfter=([01]{2}))?',
            stack_head,
        )
        if not match:
            return None
        version, stage, bits, same, named, sent, sockets, overlay, sender, before, after = match.groups()
        if (version == '3') != (sender is not None):
            return None
        if version == '1':
            return (stage, bits, same) if named is None else None
        if named is None or not valid_udp_sockets(sockets, 5):
            return None
        if sockets != 'unknown':
            required = {'uid': 0, 'before': 0, 'dns_a_timeout': 1, 'inside_dns_timeout': 3,
                        'inside_http_timeout': 3, 'public_aaaa_timeout': 5, 'after': 5}
            if stage in required and len(sockets.rstrip('x')) != required[stage]:
                return None
        # Per-zone order: public A, inside A, public AAAA.
        matched = bits[1:3] + bits[4]
        if any(not (n >= m >= s) for n, m, s in zip(named, matched, sent)):
            return None
        if overlay != 'unknown':
            if overlay[0] == 'x' and overlay[1] != 'x':
                return None
            if sockets != 'unknown' and any((answer != 'x' and sockets[i] == 'x') or
                                            (answer == 'x' and sockets[i+1] != 'x')
                                            for i, answer in zip((1, 3), overlay)):
                return None
        trace = stage, bits, same, named, sent, sockets, overlay
        if version == '2':
            return trace
        # No sender-side owner exists until the initial tunnel check succeeds.
        if stage in ('uid', 'before', 'unknown') and sender != 'unknown':
            return None
        if bits[0] == '0' and '1' in named + bits[1:6] + before + after:
            return None
        return trace + (sender, before, after)
    elif identity == HANDOVER_IDENTITY:
        match = re.fullmatch(
            r'java\.lang\.AssertionError: SYN443_HANDOVER_CHANGED_V([12]) '
            r'result=(ok|timeout|stale|invalid(?:_uid|_before|_dns_a|_after)?) '
            r'udp=([012]{3}) same=([01]{5}|unknown)(?: named=([012]) sockets=([nx]|unknown))?', stack_head,
        )
        return handover_receipt(match, 1)
    return None


def resource_ui_checkpoint(stack_line):
    match = re.fullmatch(
        r'\s*Suppressed: java\.lang\.AssertionError: SYN443_RESOURCE_UI_V1 '
        r'button=(absent|enabled|disabled|multiple|unavailable) '
        r'result=(absent|present|multiple|unavailable) error=(absent|present|unavailable) '
        r'lifecycle=(DESTROYED|INITIALIZED|CREATED|STARTED|RESUMED|UNKNOWN)', stack_line,
    )
    return match.groups() if match else None


_INVITATION_UI_CASES = {
    'io.syn443.android.AdminInvitationReturnTest': (
        'completedInvitationOpensOnlyFreshOwnerScopedCard', 'completedInvitationRejectsNeighboursAndChangedMembership',
        'completedInvitationDropsLateRepliesOnPauseAndLoginChange', 'recentInvitationRequiresExplicitStatusReadAfterReturn',
        'recentInvitationCannotCrossGenerationOrExpiry',
    ),
    'io.syn443.android.AdminInvitationUiTest': (
        'inventoryOpensANewPrivateVisitAndRetiresItWhenTheLoginChanges',
        'firstIssueRequiresReviewAndManualRetryKeepsTheOriginalRequest',
        'checkedRecipientShowsTheActualDeadlineAndIssuesOnlyAfterReview', 'verifiedAndManualRecipientsNeverShareGrantOrHandle',
        'staleOrReplacedRecipientReviewCannotIssueAnInvitation', 'phoneApprovalAndWithdrawalRequireSeparateFreshLookups',
        'completedInvitationCannotBypassSelectedRecipient', 'expiredConfirmationAndChangedOwnerCannotReuseAReview',
        'sessionChangeOrClosingDiscardsLateInvitationResults',
    ),
}
_INVITATION_HELPERS = {
    'AdminInvitationReturnTest': {'install': 'install', 'enter': 'enter', 'issue': 'issue', 'await': 'await',
                                  'returnToForm': 'return_to_form', 'click': 'touch'},
    'AdminInvitationUiTest': {'open': 'open', 'waitFor': 'await', 'waitForVersion': 'await_version', 'click': 'touch'},
    'AdminInvitationUiTestKt': {'invitationField': 'focus', 'enterInvitationText': 'input',
                                'clickInvitationButton': 'touch', 'activateInvitationButton': 'semantic_action'},
}


def invitation_ui_checkpoint(owner, line):
    # Skip only direct Compose wait frames. The first other line decides permanently:
    # never fall through to a caller, a nested exception or a suppressed stack.
    if re.fullmatch(r'[ \t]*at androidx\.compose\.ui\.test\.(?:'
                    r'AndroidComposeUiTestEnvironment\$AndroidComposeUiTestImpl\.waitUntil\(ComposeUiTest|'
                    r'junit4\.AndroidComposeTestRule\.waitUntil\(AndroidComposeTestRule)'
                    r'(?:\.android)?\.kt:[1-9][0-9]{0,3}\)', line):
        return ''
    frame = re.fullmatch(r'[ \t]*at io\.syn443\.android\.(AdminInvitation(?:ReturnTest|UiTest(?:Kt)?))\.'
                         r'([A-Za-z]+)\((AdminInvitation(?:Return|Ui)Test)\.kt:[1-9][0-9]{0,3}\)', line)
    if (frame and frame[1].removesuffix('Kt') == frame[3]
            and (frame[1] == 'AdminInvitationUiTestKt' or owner == 'io.syn443.android.' + frame[1])):
        return _INVITATION_HELPERS[frame[1]].get(frame[2])
    return None


def _main_receipt_summary(timing, expected, cases, active):
    """Log only confirmed host intervals. Never add partial cases to public artifacts."""
    if (not expected or any(owner == LIFECYCLE_CLASS for owner, _ in expected)
            or timing is None or not timing.valid or not timing.samples
            or len(timing.samples) != 2 * len(cases) + int(active is not None)):
        return
    elapsed = timing.elapsed_ms
    if type(elapsed) is not int or not 0 <= elapsed <= MAX_RECEIPT_MS:
        return
    # parse_run pairs each start with its own terminal code in insertion
    # order. HostReceiptTiming.confirm has checked the matching code stream.
    totals = {}
    previous = 0
    for index, (owner, method) in enumerate(cases):
        if len(owner) > 200 or len(method) > 200:
            return
        start = timing.samples[2 * index][1]
        stop = timing.samples[2 * index + 1][1]
        if not previous <= start <= stop <= elapsed:
            return
        previous = stop
        totals[owner] = totals.get(owner, 0) + stop - start
    current = duration = 'none'
    if active is not None:
        start = timing.samples[-1][1]
        if max(map(len, active)) > 200 or not previous <= start <= elapsed:
            return
        current = '.'.join(active)
        duration = elapsed - start
    top = sorted(totals, key=lambda name: (-totals[name], name))[:3]
    slowest = ','.join(f'{name}={totals[name]}' for name in top) or 'none'
    print(f'Non-lifecycle host receipts completed={len(cases)}/{len(expected)} elapsed_ms={elapsed} '
          f'active={current} active_observed_ms={duration} slowest_completed_ms={slowest}')


def _report_vpn_snapshot(snapshot):
    phase, reason, wifi, fixture, *flags = snapshot
    print(f'VPN lifecycle snapshot: phase={phase}, reason={reason}, wifi={wifi}')
    if flags:
        stage, desired, known, engine, process, reset, seen = flags
        print(f'VPN lifecycle deadline: stage={stage}, desiredOn={desired}, engineStateKnown={known}, '
              f'engineActive={engine}, processPresent={process}, resetReady={reset}, tunnelSeen={seen}')
    if fixture is not None:
        print(f'VPN fixture Wi-Fi: {fixture}')


_ACCOUNT_OWNER = ('io.syn443.android.AccountLifecycleTest', 'recreatedAccountIgnoresLatePortalGrantUntilANewGrantArrives')
_OWNER_STAGES = {
    ('io.syn443.android.NetBirdPagingUiTest', 'peerAndDiagnosticPagingControlsRespectBoundsAndOutstandingRequests'):
        {'START', 'PAGES_OPEN', 'PAGES_REQUEST', 'PEERS_ACK', 'RESULTS_ACK', 'START_PROBE', 'REFRESH_PROBE',
         'CANCEL_REOPEN', 'CANCEL_WAIT', 'CANCEL_REPLACE', 'CANCEL_REJECT', 'CANCEL_QUEUE', 'CANCEL_CLOSED', 'DISPOSE'},
    _ACCOUNT_OWNER: {'START', 'FIRST_GRANT', 'REVOKED', 'HELD_READ', 'RECREATE', 'REPLACEMENT', 'LATE_READ',
                     'NEW_GRANT', 'DISPOSE'},
    ('io.syn443.android.LocalRouteReceiverTest', 'pickerCancellationPreservesRecipientAndRetiredResultsStayWithTheirOwner'):
        {'START', 'FIRST_RECIPIENT', 'FIRST_PICK', 'PICK_CANCELLED', 'REPLACE_RECIPIENT',
         'SECOND_PICK', 'LATE_PICK', 'CURRENT_PICK', 'CLOSE_RECIPIENT', 'DISPOSE'},
}
_OWNER_KINDS = frozenset(('compose_timeout', 'compose_busy', 'app_busy', 'coroutine_busy', 'read_timeout',
                          'missing', 'argument', 'state', 'index', 'multiple', 'assertion', 'other'))
_OWNER_SITES = frozenset(('slots', 'runtime', 'measure', 'semantics', 'espresso', 'lifecycle', 'coroutine', 'app', 'other'))


def valid_owner_checkpoint(identity, checkpoint):
    if not isinstance(checkpoint, tuple) or len(checkpoint) != 3:
        return False
    stage, kind, site = checkpoint
    if kind == 'layout_thread':
        # Only the two explicit LayoutWitness.verify() calls in this owner.
        return identity == _ACCOUNT_OWNER and stage in ('RECREATE', 'NEW_GRANT') and site == 'app'
    return stage in _OWNER_STAGES.get(identity, ()) and kind in _OWNER_KINDS and site in _OWNER_SITES


def owner_checkpoint(identity, stack):
    if len(stack) > 160:
        return None
    match = re.fullmatch(r'java[.]lang[.]AssertionError: SYN443_OWNER_STAGE ([A-Z_]{1,24}) ([a-z_]{1,24}) ([a-z_]{1,24})', stack)
    if match is None:
        return None
    checkpoint = match.groups()
    if valid_owner_checkpoint(identity, checkpoint):
        return checkpoint
    return None


def parse_run(output, *, timed_out=False, timing=None, expected=None):
    """Require a matching start and finish for each AndroidJUnitRunner result."""
    fields = {}
    cases = {}
    active = None
    source_lines = {}
    failure_categories = {}
    compose_frames = {}
    stack_hint = _InterruptedStack()
    previous_failure = None
    previous_frames = ()
    vpn_snapshots = {}
    ac21_checkpoints = {}
    handover_checkpoints = {}
    dns_checkpoints = {}
    large_text_checkpoints = {}
    resource_ui_checkpoints = {}
    invitation_ui_checkpoints = {}
    subscription_ui_checkpoints = {}
    video_ui_checkpoints = {}
    owner_checkpoints = {}
    reading_stack = False
    total = None
    finished = False
    for line in output.splitlines():
        if line.startswith(('INSTRUMENTATION_FAILED:', 'INSTRUMENTATION_ABORTED:', 'INSTRUMENTATION_RESULT: shortMsg=')):
            raise interruption(line, cases, total, active, expected, timing, previous_failure, previous_frames,
                               owner_checkpoints)
        if line.startswith('INSTRUMENTATION_CODE:'):
            if finished or line != 'INSTRUMENTATION_CODE: -1' or fields or active or len(cases) != total:
                raise ValueError('Instrumentation terminated abnormally or with missing outcomes')
            finished = True
        elif line.startswith('INSTRUMENTATION_STATUS: '):
            key, _, value = line.removeprefix('INSTRUMENTATION_STATUS: ').partition('=')
            reading_stack = key == 'stack' and active is not None
            if reading_stack:
                # Retain a fixed category only. The message and arbitrary class names
                # can contain application or user data.
                exception = value.partition(':')[0]
                stack_hint.header(exception)
                category = _FAILURE_CATEGORIES.get(exception)
                if category:
                    failure_categories[active] = category
                if active[1] in _INVITATION_UI_CASES.get(active[0], ()):
                    invitation_ui_checkpoints[active] = ('' if category == 'compose_timeout'
                                                         and active not in invitation_ui_checkpoints else None)
                if expected is not None and active in expected and active in _OWNER_STAGES:
                    owner_checkpoints[active] = owner_checkpoint(active, value) if active not in owner_checkpoints else None
                if active == SUBSCRIPTION_UI_IDENTITY and expected is not None and active in expected:
                    stage = value.removeprefix('java.lang.AssertionError: SYN443_SUBSCRIPTION_STAGE ')
                    subscription_ui_checkpoints[active] = (
                        stage if active not in subscription_ui_checkpoints and stage != value
                        and stage in SUBSCRIPTION_UI_STAGES else None)
                if active == VIDEO_UI_IDENTITY:
                    stage = value.removeprefix('java.lang.AssertionError: SYN443_VIDEO_STAGE ')
                    video_ui_checkpoints[active] = (stage if active not in video_ui_checkpoints
                                                    and stage != value and stage in VIDEO_UI_STAGES else None)
                if active == AC21_IDENTITY:
                    # Multiple stack headers are ambiguous even if only one of them matches.
                    ac21_checkpoints[active] = ac21_checkpoint(value) if active not in ac21_checkpoints else None
                if active == HANDOVER_IDENTITY:
                    handover_checkpoints[active] = handover_checkpoint(value) if active not in handover_checkpoints else None
                if active in (AC15_IDENTITY, HANDOVER_IDENTITY):
                    dns_checkpoints[active] = dns_checkpoint(active, value) if active not in dns_checkpoints else None
                if active[0] == VPN_LIFECYCLE_CLASS:
                    vpn_snapshots[active] = vpn_lifecycle_snapshot(value) if active not in vpn_snapshots else None
                if active[0] == LARGE_TEXT_CLASS and active[1] in LARGE_TEXT_METHODS:
                    checkpoint = large_text_checkpoint(value)
                    if checkpoint is not None:
                        large_text_checkpoints[active] = checkpoint
            if key in ('class', 'test', 'id', 'current', 'numtests'):
                if finished or key in fields:
                    raise ValueError('Repeated or late instrumentation field')
                fields[key] = value
        elif line.startswith('INSTRUMENTATION_STATUS_CODE: '):
            reading_stack = False
            if finished or set(fields) != {'class', 'test', 'id', 'current', 'numtests'}:
                raise ValueError('Incomplete instrumentation status')
            identity = fields['class'], fields['test']
            if fields['id'] != 'AndroidJUnitRunner' or not CLASS.fullmatch(identity[0]) or not METHOD.fullmatch(identity[1]):
                raise ValueError('Unknown instrumentation identity')
            try:
                count, position = int(fields['numtests']), int(fields['current'])
                code = int(line.split(': ', 1)[1])
            except ValueError:
                raise ValueError('Invalid numeric instrumentation status') from None
            if not 1 <= count <= 10000 or (total is not None and total != count) or position != len(cases) + 1 or position > count:
                raise ValueError('Invalid instrumentation test sequence')
            if expected is not None and (identity not in expected or count != len(expected)):
                raise ValueError('Instrumentation phase identity inventory mismatch')
            total = count
            if code == 1 and active is None and identity not in cases:
                active = identity
                stack_hint = _InterruptedStack()
            elif code in (0, -1, -2, -3, -4) and active == identity:
                cases[identity] = code
                previous_failure = stack_hint.category if code == -2 else None
                previous_frames = tuple(stack_hint.frames) if code == -2 else ()
                # Android may finish reporting this failure and continue the
                # suite. Keep the same bounded hints even without a crash.
                if (expected is not None and previous_failure in _COMPOSE_FAILURES
                        and 0 < len(previous_frames) <= _FRAME_LIMIT
                        and all(label in _FRAME_CODES for label in previous_frames)):
                    compose_frames[identity] = (previous_failure, previous_frames)
                active = None
            else:
                raise ValueError('Unpaired instrumentation outcome')
            if timing is not None:
                timing.confirm(identity, code)
            fields.clear()
        elif reading_stack:
            stack_hint.frame(line)
            if invitation_ui_checkpoints.get(active) == '':
                invitation_ui_checkpoints[active] = invitation_ui_checkpoint(active[0], line)
            if active == RESOURCE_UI_IDENTITY and failure_categories.get(active) == 'compose_timeout':
                checkpoint = resource_ui_checkpoint(line)
                if checkpoint is not None:
                    resource_ui_checkpoints[active] = checkpoint if active not in resource_ui_checkpoints else None
            if active not in source_lines:
                classname, test = active
                simple_class = classname.rsplit('.', 1)[-1]
                # Kotlin may put the assertion in a generated lambda frame. Only match the
                # current public test, its own filename and a bounded source line number.
                owner = re.escape(classname)
                method = re.escape(test)
                callable_name = rf"(?:\.{method}(?:\x24lambda[-\x24][0-9]+)*|\x24{method}(?:\x24[0-9]+)+\.invoke)"
                if active == AC21_IDENTITY:
                    callable_name = rf"(?:{callable_name}|\.{method}\x24(?:sample|assertWindow))"
                frame = re.fullmatch(rf"\s*at {owner}{callable_name}\({re.escape(simple_class)}\.kt:([1-9][0-9]{{0,3}})\)\s*", line)
                if frame:
                    source_lines[active] = int(frame[1])
    if timed_out:
        # A stalled owner can consume every subsequent setup deadline. Keep
        # only the earliest complete, sanitized failure from this exact phase.
        if expected and all(owner == VPN_LIFECYCLE_CLASS for owner, _ in expected):
            for position, (identity, code) in enumerate(cases.items(), 1):
                if code in (-1, -2) and vpn_snapshots.get(identity) is not None:
                    print(f'Completed VPN deadline before phase timeout: case={position}')
                    _report_vpn_snapshot(vpn_snapshots[identity])
                    break
        raise interruption(None, cases, total, active, expected, timing, previous_failure, previous_frames,
                           owner_checkpoints)
    if not finished or not cases:
        raise ValueError('Missing instrumentation completion')
    if any(cases.values()):
        _main_receipt_summary(timing, expected, cases, None)
    suite = ET.Element('testsuite', name='Packaged Android instrumentation', tests=str(len(cases)))
    for (classname, method), code in cases.items():
        case = ET.SubElement(suite, 'testcase', classname=classname, name=method)
        if code:
            tag = {-1: 'error', -2: 'failure', -3: 'skipped', -4: 'skipped'}[code]
            ET.SubElement(case, tag, message='AndroidJUnitRunner status ' + str(code))
            print(f'{tag}: {classname}.{method}')
            if (classname, method) in failure_categories:
                print(f'Test failure category: {failure_categories[classname, method]}')
            if (classname, method) in compose_frames:
                kind, frames = compose_frames[classname, method]
                print(f'Compose failure: {kind}; frames=' + ','.join(frames))
            if (classname, method) in source_lines:
                print(f'Test source line: {source_lines[classname, method]}')
            if code == -2 and (stage := invitation_ui_checkpoints.get((classname, method))):
                print('Invitation UI checkpoint: ' + stage)
            if code == -2 and (item := owner_checkpoints.get((classname, method))) is not None:
                print('UI owner evidence: ' + ' '.join(item))
            if code == -2 and (stage := subscription_ui_checkpoints.get((classname, method))):
                print('Subscription UI checkpoint: ' + stage)
            if video_ui_checkpoints.get((classname, method)) is not None:
                print(f'Video cancellation stage: {video_ui_checkpoints[classname, method]}')
            if resource_ui_checkpoints.get((classname, method)) is not None:
                button, result, error, lifecycle = resource_ui_checkpoints[classname, method]
                print(f'Resource UI checkpoint: button={button}, result={result}, error={error}, lifecycle={lifecycle}')
            if code in (-1, -2) and ac21_checkpoints.get((classname, method)) is not None:
                phase, step, result, receipts, *observations = ac21_checkpoints[classname, method]
                line = f'AC21 checkpoint: phase={phase}, step={step}, result={result}, receipts={receipts}'
                if observations:
                    boundary, a, aaaa, *trace = observations
                    line += f', apply={boundary}, a={a}, aaaa={aaaa}'
                    if trace:
                        named, sockets, *link = trace
                        line += f', named={named}, sockets={sockets}'
                        if link:
                            sender, before, after = link
                            line += f', sender={sender}, bgBefore={before}, bgAfter={after}'
                print(line)
            if code in (-1, -2) and handover_checkpoints.get((classname, method)) is not None:
                result, udp, same, *trace = handover_checkpoints[classname, method]
                extra = f', named={trace[0]}, sockets={trace[1]}' if trace else ''
                print(f'Handover baseline: result={result}, received/matched/sent={udp}, '
                      f'same-owner/generation/epoch/tunnel/online={same}{extra}')
            if code in (-1, -2) and dns_checkpoints.get((classname, method)) is not None:
                outcome, bits, same, *trace = dns_checkpoints[classname, method]
                if (classname, method) == AC15_IDENTITY:
                    extra = ''
                    if trace:
                        named, sent, sockets, overlay, *link = trace
                        extra = f', named={named}, sent={sent}, sockets={sockets}, overlay={overlay}'
                        if link:
                            sender, before, after = link
                            extra += f', sender={sender}, bgBefore={before}, bgAfter={after}'
                    print(f'AC15 DNS checkpoint: stage={outcome}, receipts={bits}, same={same}{extra}')
                else:
                    extra = f', named={trace[0]}, sockets={trace[1]}' if trace else ''
                    print(f'Handover changed: result={outcome}, received/matched/sent={bits}, '
                          f'same-owner/generation/epoch/tunnel/online={same}{extra}')
            if code in (-1, -2) and vpn_snapshots.get((classname, method)) is not None:
                _report_vpn_snapshot(vpn_snapshots[classname, method])
            if (classname, method) in large_text_checkpoints:
                stage, checkpoint = large_text_checkpoints[classname, method]
                print(f'Large-text checkpoint: stage={stage}, code={checkpoint}')
    return suite


def deadline_failure(raw, *, timing=None, expected=None):
    # adb can stop halfway through a status line. Only parse complete reporter
    # events; neither malformed data nor a final status can make a timeout pass.
    if raw and len(raw) <= 8 * 1024 * 1024:
        prefix = raw.rpartition(b'\n')[0].decode('utf-8', errors='replace')
        try:
            parse_run(prefix, timed_out=True, timing=timing, expected=expected)
        except InstrumentationInterrupted as ended:
            return ended
        except (ValueError, OverflowError):
            pass
    return interruption(None, {}, None, None)


def run_phase(root, command, seconds, expected):
    timing = HostReceiptTiming.from_source(root, seconds)
    try:
        result = collect_instrumentation(command, timeout=seconds, timing=timing)
    except subprocess.TimeoutExpired as exc:
        error = deadline_failure(exc.stdout, timing=timing, expected=expected)
        timing.write_failure(root, 'deadline')
        raise error from None
    except subprocess.CalledProcessError:
        timing.write_failure(root, 'runner_stopped')
        # CalledProcessError contains every argument. Keep the synthetic
        # transport document out of the public job log even on a lost AVD.
        if 'syn443PreparedRoute' in command:
            raise ValueError('Local route instrumentation did not complete') from None
        raise
    if len(result.stdout) > 8 * 1024 * 1024:
        raise ValueError('Instrumentation result exceeded its output limit')
    try:
        suite = parse_run(result.stdout.decode('utf-8', errors='replace'), timing=timing, expected=expected)
        verify_phase(suite, expected)
    except InstrumentationInterrupted:
        timing.write_failure(root, 'runner_stopped')
        raise
    except ValueError:
        timing.write_failure(root, 'invalid_stream')
        raise
    if any(suite.find('.//' + tag) is not None for tag in ('failure', 'error', 'skipped')):
        # Preserve a complete, source-matched failing phase without presenting
        # it as the full aggregate. Deadline prefixes never become XML cases.
        diagnostic = root / 'public-evidence/emulator/instrumentation-phase-failure.xml'
        diagnostic.parent.mkdir(parents=True, exist_ok=True)
        ET.ElementTree(suite).write(diagnostic, encoding='utf-8', xml_declaration=True)
        timing.write_failure(root, 'case_failure')
        raise SystemExit('Packaged instrumentation had unsuccessful tests')
    # Aggregate host receipt timing only, after validating all identities and
    # statuses. Do not mix the separate external lockdown probe into the matrix.
    elapsed = timing.elapsed_ms
    if (expected != {AC21_IDENTITY} and timing.valid and type(elapsed) is int
            and 0 <= elapsed <= MAX_RECEIPT_MS):
        owners = {owner for owner, _ in expected}
        if owners == set(STATE_UI_CLASSES):
            phase = 'state_ui'
        elif owners == set(ADMIN_UI_CLASSES):
            phase = 'admin_ui'
        elif owners == set(INVITATION_CLASSES):
            phase = 'invitation'
        elif owners == {CHAT_STORAGE_CLASS}:
            phase = 'chat_storage'
        elif owners == set(LOCAL_ROUTE_CLASSES):
            phase = 'local_routes'
        elif owners == set(EDITOR_UI_CLASSES):
            phase = 'editor_ui'
        elif owners == set(ADMIN_LOGIN_CLASSES):
            phase = 'admin_login'
        elif owners == {TRIAL_HOST_CLASS}:
            phase = 'trial_host'
        elif owners == {LIFECYCLE_CLASS}:
            phase = 'lifecycle'
        else:
            phase = 'ordinary'
        print(f'SYN443 phase={phase} completed={len(suite)} elapsed_ms={elapsed} budget_s={seconds}',
              file=sys.stderr, flush=True)
    return suite


def _verify_build(root):
    manifest = json.loads((Path(os.environ['RUNNER_TEMP']) / 'build-manifest.json').read_bytes())
    commit = subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip()
    verify_apks(root, manifest, commit, int(os.environ['GITHUB_RUN_ID']), int(os.environ['GITHUB_RUN_ATTEMPT']))


def _instrumentation_command():
    adb = ['adb', '-e']
    if (os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('SYN443_CI_AVD') != 'syn443-ci'
            or not re.fullmatch(rb'emulator-[0-9]+', subprocess.check_output([*adb, 'get-serialno']).strip())
            or subprocess.check_output([*adb, 'emu', 'avd', 'name']).splitlines() != [b'syn443-ci', b'OK']):
        raise ValueError('The test runner requires the disposable CI emulator')
    return [*adb, 'shell', 'am', 'instrument', '-w', '-r', '-e', 'listener',
            'io.syn443.android.NetBirdTestProgress,io.syn443.android.DiagnosticBundleTestProgress',
            '-e', 'syn443CiFixtureWifi', 'api29-open',
            'io.syn443.android.test/io.syn443.android.EnrollmentDriver']


def run_lockdown_probe(root):
    """The external lifecycle case owns lockdown and its result, never the packaged aggregate."""
    _verify_build(root)
    command = _instrumentation_command()
    if AC21_IDENTITY not in source_inventory(root):
        raise ValueError('Missing retained TUN instrumentation source')
    selection = ['-e', 'syn443RequireLockdown', 'true', '-e', 'class', '#'.join(AC21_IDENTITY)]
    run_phase(root, command[:-1] + selection + command[-1:], 180, {AC21_IDENTITY})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('step', choices=('verify', 'run'))
    parser.add_argument('--timeout-seconds', type=int, choices=(1200, 1500), default=1200)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    _verify_build(root)
    if args.step == 'verify':
        return
    command = _instrumentation_command()
    path = root / 'app/build/outputs/androidTest-results/connected/TEST-packaged.xml'
    # A failed/partial retry must never leave an earlier aggregate as evidence.
    path.unlink(missing_ok=True)
    (root / 'public-evidence/emulator/instrumentation-phase-failure.xml').unlink(missing_ok=True)
    expected = source_inventory(root)
    (ordinary, state_ui, admin_ui, invitation, chat_storage, local_routes,
     editor_ui, admin_login, trial_host, lifecycle) = phase_inventory(expected)
    excluded = ','.join(separate_classes())
    main_suite = run_phase(root, command[:-1] + ['-e', 'notClass', excluded] + command[-1:],
                           args.timeout_seconds, ordinary)
    state_ui_suite = run_phase(root, command[:-1] + ['-e', 'class', ','.join(STATE_UI_CLASSES)] + command[-1:],
                               STATE_UI_SECONDS, state_ui)
    admin_ui_suite = run_phase(root, command[:-1] + ['-e', 'class', ','.join(ADMIN_UI_CLASSES)] + command[-1:],
                               ADMIN_UI_SECONDS, admin_ui)
    invitation_suite = run_phase(root, command[:-1] + ['-e', 'class', ','.join(INVITATION_CLASSES)] + command[-1:],
                                 INVITATION_SECONDS, invitation)
    chat_suite = run_phase(root, command[:-1] + ['-e', 'class', CHAT_STORAGE_CLASS] + command[-1:],
                           CHAT_STORAGE_SECONDS, chat_storage)
    local_command = command[:-1] + instrumentation_arguments() + ['-e', 'class', ','.join(LOCAL_ROUTE_CLASSES)]
    local_suite = run_phase(root, local_command + command[-1:],
                            LOCAL_ROUTE_SECONDS, local_routes)
    editor_ui_suite = run_phase(root, command[:-1] + ['-e', 'class', ','.join(EDITOR_UI_CLASSES)] + command[-1:],
                                EDITOR_UI_SECONDS, editor_ui)
    admin_login_suite = run_phase(root, command[:-1] + ['-e', 'class', ','.join(ADMIN_LOGIN_CLASSES)] + command[-1:],
                                  ADMIN_LOGIN_SECONDS, admin_login)
    trial_host_command = command[:-1] + ['-e', 'syn443CiTrialHost', 'disposable',
                                         '-e', 'class', TRIAL_HOST_CLASS] + command[-1:]
    trial_host_suite = run_phase(root, trial_host_command, TRIAL_HOST_SECONDS, trial_host)
    with tun_peer() as ssh_arguments:
        lifecycle_command = command[:-1] + ssh_arguments + ['-e', 'class', LIFECYCLE_CLASS] + command[-1:]
        lifecycle_suite = run_phase(root, lifecycle_command, LIFECYCLE_SECONDS, lifecycle)
    suite = merge_phases(main_suite, state_ui_suite, admin_ui_suite, invitation_suite, chat_suite,
                         local_suite, editor_ui_suite, admin_login_suite, trial_host_suite, lifecycle_suite, expected)
    path.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(suite).write(path, encoding='utf-8', xml_declaration=True)


if __name__ == '__main__':
    main()
