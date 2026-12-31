"""Actual TLS/PKCE/DPoP -> controller -> signed policy -> isolated Go/TUN on a disposable emulator."""
import base64
import copy
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from chat_recovery_fixture import ChatRecoveryScenario
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import ssl
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from enrollment_fixture import DIAGNOSTIC_COUNTER_KEYS, ISSUER_DISCOVERY, Fixture, decode, digest as envelope_digest
from emulator_policy_ui import classified_focus_snapshot, tap, tree
from run_vpn_process_faults import ROOT, PACKAGE, URI, ControlUnavailable, Proxy, Server, adb, call, pid, await_condition, vpn_stopped
from run_route_lifecycle import RouteProxy, exchange_through_proxy
from known_start_slo import SAMPLES, StartupCampaign
from support_status_fixture import OFFER_PATH, RESULT_PATH, SupportStatusScenario
from support_reconnect_fixture import (
    OFFER_PATH as RECONNECT_OFFER_PATH, RESULT_PATH as RECONNECT_RESULT_PATH, SupportReconnectScenario,
)
from recovery_slo import RecoveryTimeout
from run_vpn_process_faults import ControlUnavailable

def prepare_emulator_wifi():
    """Require the disposable AVD to have usable Wi-Fi before starting an app scenario."""
    if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("SYN443_CI_AVD") != "syn443-ci"
            or not re.fullmatch(rb"emulator-[0-9]+", adb("get-serialno").strip())
            or adb("emu","avd","name").splitlines() != [b"syn443-ci",b"OK"]
            or adb("shell","getprop","ro.hardware").strip() not in (b"ranchu",b"goldfish")):
        raise AssertionError("Wi-Fi preparation requires the disposable CI emulator")

    def observe():
        raw = adb("shell","am","instrument","-w","-e","observeFixtureWifi","true",
                  PACKAGE+".test/io.syn443.android.EnrollmentDriver",timeout=25)
        match = re.search(rb"INSTRUMENTATION_RESULT: wifiEligibility=(eligible|missing|unavailable|unvalidated|metered|unstable)\b", raw)
        assert match and b"INSTRUMENTATION_CODE: -1" in raw, "No app-UID Wi-Fi observation"
        return match[1].decode()

    status = observe()
    if status == "eligible":
        return
    print("Preparing disposable Wi-Fi; observed "+status,flush=True)
    adb("shell","svc","wifi","disable")
    time.sleep(2)
    adb("shell","svc","wifi","enable")
    sdk = int(adb("shell","getprop","ro.build.version.sdk").strip())
    # A scan request is asynchronous. A single empty scan just after reboot
    # cannot tell us whether the emulator's own access point is available.
    started = time.monotonic()
    next_scan = started
    attempts = 0
    observed_default = False
    selection = None
    observations = []
    while time.monotonic()-started < 70:
        now = time.monotonic()
        if sdk >= 30 and status == "missing" and now >= next_scan and attempts < 2:
            adb("shell","cmd","wifi","start-scan")
            scan = adb("shell","cmd","wifi","list-scan-results")
            saved = adb("shell","cmd","wifi","list-networks")
            observed_default |= any(b"AndroidWifi" in line.split() for line in (scan+ b"\n" + saved).splitlines())
            # The workflow starts the stock AVD with its default open AP.
            # If discovery lags, select only that fixed SSID on this owned AVD.
            # A successful shell call never counts as usable Wi-Fi.
            if observed_default or now-started >= 12:
                adb("shell","cmd","wifi","connect-network","AndroidWifi","open")
                attempts += 1
                next_scan = now+20
            else:
                next_scan = now+4
        status = observe()
        if status == "eligible":
            print("App UID confirmed validated unmetered Wi-Fi after reassociation",flush=True)
            return
        if not observations or observations[-1] != status:
            observations.append(status)
        # Android 10 has no cmd wifi connect-network. Allow auto-association
        # first and fit one saved-AP request inside the same 70-second budget.
        if (sdk == 29 and status == "missing" and selection is None
                and 12 <= time.monotonic()-started <= 70-25):
            raw = adb("shell","am","instrument","-w","-e","selectFixtureWifi","true",
                      "-e","syn443CiFixtureWifi","api29-open",
                      PACKAGE+".test/io.syn443.android.EnrollmentDriver",timeout=25)
            results = [line for line in raw.splitlines() if line.startswith(b"INSTRUMENTATION_RESULT: wifiSelection=")]
            codes = [line for line in raw.splitlines() if line.startswith(b"INSTRUMENTATION_CODE:")]
            outcome = re.fullmatch(rb"INSTRUMENTATION_RESULT: wifiSelection=(requested|rejected|no_match|radio_unavailable)",
                                   results[0]) if len(results) == 1 else None
            if not outcome or codes != [b"INSTRUMENTATION_CODE: -1"]:
                raise AssertionError("Invalid API29 Wi-Fi selection response")
            selection = outcome[1].decode("ascii")
            observed_default = selection in ("requested", "rejected")
            attempts = int(observed_default)
            # Even an accepted request has to pass observe() in a new app process.
        time.sleep(2)
    raise AssertionError("Disposable Wi-Fi unavailable: "+",".join(observations)+
                         f"; defaultSeen={observed_default}, connectionAttempts={attempts}"+
                         (f", selection={selection}" if sdk == 29 else ""))



def stopped_rollback_recovered(controller,generation):
    # A provider read is the explicit recreation request. An empty PID must
    # never short-circuit that read when no foreground UI is polling for us.
    state=call('status')
    assert not state['desiredOn'] and state['generation']==generation
    assert not pid(':engine'),'Stop allowed an unexpected replacement native owner'
    return (pid(':controller') not in ('',controller) and state.get('engineActive') is False and
        state['policy']['phase']=='rolled_back' and state['policy'].get('activeRevision')==1 and
        not call('auth-status')['busy'])

class _StartReply:
    def __init__(self, expected):
        self.expected = expected
        self.requested = threading.Event()
        self.writing = threading.Event()
        self.written = threading.Event()
        self.failed = threading.Event()

    def snapshot(self):
        if self.failed.is_set():
            return 'write_failed'
        if self.written.is_set():
            return 'sent'
        if self.writing.is_set():
            return 'writing'
        return 'get_received' if self.requested.is_set() else 'unseen'


class EnrolledRouteProxy(RouteProxy):
    def handle(self):
        # Bind before reading. A late GET or write cannot mark another trial.
        self._witness = getattr(self.server, 'start_witness', None)
        super().handle()

    def start_reply(self, stream, response):
        # RouteProxy matched the exact challenge request line. Header reads
        # can still fail before any attempt to write the corresponding reply.
        if self._witness is None or response != self._witness.expected:
            return super().start_reply(stream, response)
        self._witness.requested.set()
        Proxy.headers(stream)
        self._witness.writing.set()
        try:
            self.request.sendall(response)
        except OSError:
            self._witness.failed.set()
            raise
        self._witness.written.set()


def known_start_response(proxy, *, package=PACKAGE, stage='startup'):
    """Read a fresh proxy challenge from a test UID. Timestamp before cleanup."""
    assert package in (PACKAGE, PACKAGE + '.test')
    if type(stage) is not str or stage not in (
            'startup', 'signature', 'recipient', 'old_revision', 'unsupported', 'nested_recipient', 'committed'):
        raise ValueError("Unknown application trial")
    challenge = secrets.token_hex(16).encode("ascii")
    request = b"GET /syn443-start/" + challenge + b" HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: close\r\n\r\n"
    expected = b"HTTP/1.1 204 No Content\r\nX-Syn443-Start: " + challenge + b"\r\nConnection: close\r\n\r\n"
    witness = _StartReply(expected)
    proxy.start_witness = witness
    proxy.start_challenge = challenge
    try:
        args = ["adb", "-e", "shell", "-T", "run-as", package, "toybox", "nc", "-w", "5", "203.0.113.10", "80"]
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as client:
            try:
                client.stdin.write(request)
                client.stdin.flush()
                deadline = time.monotonic() + 7
                reply = bytearray()
                with selectors.DefaultSelector() as selector:
                    selector.register(client.stdout, selectors.EVENT_READ)
                    while len(reply) < len(expected):
                        if not selector.select(max(0, deadline-time.monotonic())):
                            raise RecoveryTimeout("Known-start application response timed out")
                        part = os.read(client.stdout.fileno(), len(expected)-len(reply))
                        if not part:
                            # Snapshot at EOF, before killing adb. A completed local write
                            # alone says nothing about delivery to the application UID.
                            written = witness.snapshot()
                            prefix = 'empty' if not reply else 'prefix' if expected.startswith(reply) else 'other'
                            code = client.poll()
                            child = 'running' if code is None else 'clean' if code == 0 else 'failed'
                            raise AssertionError("Known-start application response was incomplete "
                                                 f"(stage={stage}, proxy={written}, input={prefix}, adb={child})")
                        reply.extend(part)
                    received = time.monotonic_ns()
                if reply != expected:
                    raise AssertionError("Assigned proxy did not return the trial response")
                return received
            finally:
                client.kill()
    finally:
        proxy.start_challenge = None
        proxy.start_witness = None


def _expect_write_refusal(method, argument, code):
    try:
        args = () if argument is None else ('--arg', argument)
        reply = adb('shell', 'content', 'call', '--uri', URI, '--method', method, *args)
    except (OSError, subprocess.SubprocessError):
        raise AssertionError('Managed write transport failed') from None
    # content call serializes a Bundle in either key order. Never accept a
    # substring, the driver's generic AssertionError, or a second response.
    refusal = b'error=' + code
    if reply.rstrip(b'\r\n') not in (b'Result: Bundle[{ok=false, ' + refusal + b'}]',
                                     b'Result: Bundle[{' + refusal + b', ok=false}]'):
        raise AssertionError('Unexpected managed write receipt for ' + method)


def _assignment_stamp(revision, active):
    state = call('status')
    policy = state.get('policy')
    if (state.get('desiredOn') is not active or state.get('phase') != ('Online' if active else 'Off')
            or state.get('engineStateKnown') is not True or state.get('engineActive') is not active
            or state.get('configRevision') != revision or type(state.get('generation')) is not int
            or not isinstance(policy, dict) or policy.get('managed') is not True or policy.get('source') != 'account'
            or policy.get('phase') != 'committed' or type(policy.get('activeRevision')) is not int
            or policy['activeRevision'] != 1 or type(policy.get('activationGeneration')) is not int):
        raise AssertionError('Active signed assignment not confirmed' if active else 'Stopped signed assignment not confirmed')
    return state['generation'], policy['activationGeneration'], _local_config_digest()


def _check_staging():
    entries = adb('shell', 'run-as', PACKAGE, 'ls', '-1', 'no_backup').splitlines()
    if (b'operator-import.json' in entries
            or any(name.startswith((b'operator-import-', b'operator-local-config-')) for name in entries)):
        raise AssertionError('Local configuration staging cleanup not confirmed')
    return entries


def _local_config_digest():
    # A managed status alone can mask a write to the dormant local fallback.
    digest = adb('shell', 'run-as', PACKAGE, 'sha256sum', 'no_backup/vpn-config.enc').split()
    if len(digest) != 2 or not re.fullmatch(rb'[0-9a-f]{64}', digest[0]) or digest[1] != b'no_backup/vpn-config.enc':
        raise AssertionError('Local configuration not confirmed')
    if b'vpn-config.enc' not in _check_staging():
        raise AssertionError('Local configuration not confirmed')
    return digest[0]


@contextmanager
def _staged_legacy_import(raw):
    path = 'no_backup/operator-import.json'
    try:
        subprocess.run(['adb', '-e', 'shell', '-T', 'run-as', PACKAGE, 'dd', 'of=' + path],
                       input=raw, capture_output=True, check=True, timeout=15)
        call('status')  # An unrelated method must leave the staged file alone.
        digest = adb('shell', 'run-as', PACKAGE, 'sha256sum', path).split()
        if digest != [hashlib.sha256(raw).hexdigest().encode('ascii'), path.encode('ascii')]:
            raise AssertionError('Legacy import staging not confirmed')
        yield
    finally:
        adb('shell', 'run-as', PACKAGE, 'rm', '-f', path)


def verify_unmanaged_imports(config):
    # Run before enrollment so policy or VPN state cannot mask a decoder failure.
    def stopped():
        state = call('status')
        policy = state.get('policy')
        if (state.get('phase') != 'Off' or state.get('desiredOn') is not False
                or state.get('engineStateKnown') is not True or state.get('engineActive') is not False
                or type(state.get('generation')) is not int
                or not isinstance(policy, dict) or policy.get('managed') is not False):
            raise AssertionError('Stopped unmanaged configuration not confirmed')
        return state

    generation = stopped()['generation']
    _check_staging()

    def confirmed(raw, receipt=None):
        revision = hashlib.sha256(raw).hexdigest()
        state = stopped()
        if (state['generation'] != generation or state.get('configRevision') != revision
                or receipt is not None and receipt.get('configRevision') != revision):
            raise AssertionError('Unexpected local import revision or generation')
        return _local_config_digest()

    # A literal U+FFFD is legal. A lossy decoder would turn the malformed byte
    # into this same accepted JSON value, instead of refusing the import.
    valid = b'{"outbounds":[{"type":"direct","tag":"fixture-\xef\xbf\xbd"}]}'
    malformed = valid.replace(b'\xef\xbf\xbd', b'\xff')
    with _staged_legacy_import(valid):
        confirmed(valid, call('import-file'))

    # Restore the exact synthetic fallback expected by the signed assignment.
    base = json.dumps(config, separators=(',', ':')).encode()
    before = confirmed(base, call('import', base64.b64encode(base).decode('ascii')))
    with _staged_legacy_import(malformed):
        _expect_write_refusal('import-file', None, b'command_rejected')
        if confirmed(base) != before:
            raise AssertionError('Malformed file import changed the encrypted configuration')
    _expect_write_refusal('import', base64.b64encode(malformed).decode('ascii'), b'command_rejected')
    if confirmed(base) != before:
        raise AssertionError('Malformed inline import changed the encrypted configuration')


def verify_enrolled_write_lock(config, *, active=False):
    # setup imports these exact bytes before the first signed assignment.
    base = hashlib.sha256(json.dumps(config, separators=(',', ':')).encode()).hexdigest()
    before = _assignment_stamp(base, active)
    local = copy.deepcopy(config)
    local['outbounds'][0]['tag'] = local['route']['final'] = 'local-only'
    raw = json.dumps(local, separators=(',', ':')).encode()
    candidate = hashlib.sha256(raw).hexdigest()
    if candidate == base:
        raise AssertionError('Expected a different local configuration')

    def unchanged():
        if _assignment_stamp(base, active) != before:
            raise AssertionError('Managed refusal changed the assignment or local configuration')

    # The legacy file method rejects before reading while Online and after reading
    # while Off under a signed assignment. Both paths own the same private file.
    with _staged_legacy_import(raw):
        _expect_write_refusal('import-file', None, b'command_rejected')
        unchanged()  # Detect a provider leak before the driver's own cleanup.
    if active:
        return

    # Invalid config and invalid digest must not produce the policy-specific receipt.
    _expect_write_refusal('import', base64.b64encode(b'{}').decode(), b'command_rejected')
    _expect_write_refusal('import', base64.b64encode(raw).decode(), b'managed_policy_locked')
    unchanged()
    for digest, expected in ((base, b'command_rejected'), (candidate, b'managed_policy_locked')):
        nonce = secrets.token_hex(16)
        path = 'no_backup/operator-local-config-' + nonce + '.json'
        try:
            subprocess.run(['adb', '-e', 'shell', '-T', 'run-as', PACKAGE, 'dd', 'of=' + path],
                           input=raw, capture_output=True, check=True, timeout=15)
            _expect_write_refusal('config-apply-file', ':'.join((base, digest, nonce)), expected)
            unchanged()  # Check provider cleanup before any driver-side cleanup.
        finally:
            adb('shell', 'run-as', PACKAGE, 'rm', '-f', path)


def measure_known_starts(proxy, fixture, generation):
    campaign = StartupCampaign()
    for index in range(SAMPLES):
        if index:
            call("disconnect")
        await_condition(vpn_stopped)
        assert fixture.registrations == 1 and call("auth-status")["generation"] == generation
        before = proxy.progress
        campaign.start(index)
        started = time.monotonic_ns()
        try:
            call("connect")
            def ready():
                state = call("status")
                return (state.get("phase") == "Online" and state.get("policy", {}).get("activeRevision") == 1
                        and proxy.progress > before)
            await_condition(ready)
            received = known_start_response(proxy)
        except Exception:
            campaign.finish(index)
            raise
        campaign.finish(index, received-started)


def logout(fresh_install=False):
    if fresh_install:
        # Package installation can return before its provider can answer. Only poll a read.
        await_condition(lambda: bool(call('auth-status').get('phase')), 40)
    call('auth-cancel')

    def signed_out():
        if not vpn_stopped():
            return False
        snapshot = call('auth-status')
        return snapshot.get('phase') == 'SIGNED_OUT' and snapshot.get('busy') is False

    await_condition(signed_out, 40)


def upgrade_directory(system_installer=False, historical=False, root_rotation=False):
    if root_rotation:
        return Path(os.environ['RUNNER_TEMP']) / 'syn443-root-rotation-private'
    if historical:
        return Path(os.environ['RUNNER_TEMP']) / 'historical-upgrade'
    return Path(os.environ['RUNNER_TEMP']) / ('syn443-installer-private' if system_installer else 'upgrade-fixture')


def root_rotation_phase(phase):
    assert phase in ('seed', 'migrate', 'reopen')
    assert os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('SYN443_CI_AVD') == 'syn443-ci'
    assert adb('emu', 'avd', 'name').splitlines() == [b'syn443-ci', b'OK']
    adb('shell', 'am', 'force-stop', PACKAGE)
    result = adb('shell', 'am', 'instrument', '-w', '-e', 'rootRotationPhase', phase,
                 PACKAGE+'.test/io.syn443.android.EnrollmentDriver', timeout=40)
    assert b'INSTRUMENTATION_RESULT: rootRotation=verified' in result and b'INSTRUMENTATION_CODE: -1' in result, \
        'Installed root migration fixture failed'


def installed_version():
    versions = re.findall(rb'^\s*versionCode=(\d+)\b', adb('shell', 'dumpsys', 'package', PACKAGE), re.MULTILINE)
    if len(versions) != 1:
        raise ValueError('Installed package version is ambiguous')
    return int(versions[0])


def installed_uid():
    data = adb('shell', 'pm', 'list', 'packages', '-U', PACKAGE).splitlines()
    matches = [line for line in data if re.fullmatch(rb'package:io\.syn443\.android uid:\d+', line)]
    assert len(matches) == 1
    return matches[0]


def online_upgrade_fixture():
    from build_manifest import describe
    if (not __debug__ or os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('SYN443_CI_AVD') != 'syn443-ci'
            or adb('emu', 'avd', 'name').splitlines() != [b'syn443-ci', b'OK']
            or adb('shell', 'getprop', 'ro.hardware').strip() not in (b'ranchu', b'goldfish')
            or adb('shell', 'getprop', 'ro.build.version.sdk').strip() != b'35'):
        raise ValueError('Online upgrade requires the disposable API 35 CI emulator')
    directory = upgrade_directory()
    receipt = json.loads((directory / 'upgrade.json').read_bytes())
    if (type(receipt.get('previous')) is not int or type(receipt.get('following')) is not int
            or receipt['previous'] <= 0 or receipt['following'] != receipt['previous'] + 1
            or receipt.get('sameVersionRollback', False) is not False
            or describe(directory.parent / 'base-debug.apk')['sha256'] != receipt['baseSha256']
            or describe(directory / 'new-debug.apk') != receipt['candidate']
            or installed_version() != receipt['previous']):
        raise ValueError('Online upgrade does not match the verified APK pair')
    return receipt


def _upgrade_owners(*, ready=False):
    try:
        controller, engine = pid(':controller', timeout=8), pid(':engine', timeout=8)
    except ControlUnavailable:
        # Ordinary process polls retry ambiguous pidof results. Here any
        # observation with two matching owners invalidates the handover.
        raise AssertionError('Multiple VPN process owners during APK replacement') from None
    links = adb('shell', 'ip', 'link', timeout=8)
    assert re.search(rb'(?m)^[1-9]\d*: lo: ', links)
    tunnels = re.findall(rb'(?m)^([1-9]\d*): (tun\d+)(?:@[^:\s]+)?: <([^>\r\n]+)>', links)
    assert len(tunnels) <= 1, 'Concurrent VPN interfaces during APK replacement'
    if ready:
        assert controller and engine and tunnels and b'UP' in tunnels[0][2].split(b',')
    return controller, engine, tunnels[0][0] if tunnels else None


@contextmanager
def _watch_upgrade_owners(original):
    # install -r blocks the driving thread. Keep sampling both process roles
    # and the kernel interface throughout replacement and recovery.
    stop = threading.Event()

    def watch():
        while True:
            _upgrade_owners()
            if stop.wait(.2):
                return

    assert _upgrade_owners(ready=True) == original
    with ThreadPoolExecutor(max_workers=1) as pool:
        observation = pool.submit(watch)
        try:
            yield
        finally:
            stop.set()
            observation.result()


def _upgrade_recovery(before, original, proxy, progress):
    # A provider read or foreground-open can itself record a missing marker.
    # Require evidence from the replacement before either interaction.
    outcome = None

    def observed():
        nonlocal outcome
        try:
            state = json.loads(adb('shell', 'run-as', PACKAGE, 'cat', 'no_backup/vpn-intent.json', timeout=8))
        except (subprocess.CalledProcessError, json.JSONDecodeError):
            return False
        assert state['desiredOn'] is True and state['generation'] == before['generation']
        assert state['intentBoot'] == before['intentBoot'] and state['configRevision'] == before['configRevision']
        assert state['phase'] != 'NeedsPermission', 'VPN permission lost during upgrade'
        restricted = state['phase'] == 'NeedsAction' and state.get('reason') == 'os_start_restricted'
        if state.get('resumeRequired') is True or restricted:
            _, engine, tunnel = _upgrade_owners()
            assert not engine and not tunnel
            outcome = 'explicit'
            return True
        if state['phase'] != 'Online' or proxy.progress <= progress:
            return False
        if not any(event['sequence'] > before['eventSequence'] and event['phase'] == 'Online'
                   and event['intentGeneration'] == before['generation'] for event in state['events']):
            return False
        current = _upgrade_owners()
        if not all(current) or any(old == new for old, new in zip(original, current)):
            return False
        outcome = 'automatic'
        return True

    await_condition(observed, 120)
    if outcome == 'explicit':
        adb('shell', 'am', 'start', '-W', '-n', PACKAGE + '/.MainActivity')

        def resume_required():
            state = call('status')
            _, engine, tunnel = _upgrade_owners()
            assert not engine and not tunnel and state.get('engineActive') is not True
            assert state['desiredOn'] is True and state['generation'] == before['generation']
            assert state['configRevision'] == before['configRevision'] and state['phase'] != 'NeedsPermission'
            return (state.get('resumeRequired') is True and state['phase'] == 'NeedsAction'
                    and state.get('reason') == 'explicit_resume_required' and state.get('engineStateKnown') is True
                    and state['engineActive'] is False and state['policy'].get('activeRevision') == 1)

        await_condition(resume_required, 30)
        # Never replay a command with a missing acknowledgement.
        assert call('connect')['generation'] == before['generation'] + 1
    return outcome


def check_online_upgrade(fixture, proxy, auth_generation, receipt):
    def binding():
        pairs = [(thumb, session['deviceId']) for thumb, session in fixture.sessions.copy().items()]
        assert fixture.registrations == 1 and len(pairs) == 1 and all(pairs[0])
        return pairs[0]

    def online(revision, generation):
        state = call('status')
        assert state['desiredOn'] is True and state['generation'] == generation
        assert state.get('resumeRequired') is False and state['intentBoot'] == before['intentBoot']
        assert state['configRevision'] == before['configRevision']
        assert state['policy'].get('managed') is True and state['policy'].get('source') == 'account'
        auth = call('auth-status')
        assert auth['generation'] == auth_generation and binding() == original_binding
        return (committed_online(state, revision) and state.get('engineStateKnown') is True
                and auth['phase'] == 'POLICY_CACHED')

    original_binding = binding()
    thumb = original_binding[0]
    assert fixture.policy_requests > 0 and (thumb, 1) in fixture.envelopes and (thumb, 2) not in fixture.envelopes
    before = call('status')
    generation = before['generation']
    assert type(generation) is int and generation > 0 and online(1, generation)
    uid = installed_uid()
    assert installed_version() == receipt['previous']
    original = _upgrade_owners(ready=True)
    exchange_through_proxy(proxy)
    assert online(1, generation)
    before = call('status')
    assert before['generation'] == generation and committed_online(before, 1) and before['desiredOn'] is True
    with _watch_upgrade_owners(original):
        progress = proxy.progress
        response = adb('install', '-r', str(upgrade_directory() / 'new-debug.apk'), timeout=120)
        assert b'Success' in response.splitlines() and installed_version() == receipt['following'] and installed_uid() == uid
        outcome = _upgrade_recovery(before, original, proxy, progress)
        if outcome == 'explicit':
            generation += 1
        await_condition(lambda: online(1, generation), 90)
        restored = _upgrade_owners(ready=True)
        assert all(old != new for old, new in zip(original, restored))
        exchange_through_proxy(proxy)
        assert online(1, generation) and _upgrade_owners(ready=True) == restored
        # The fixture counts GETs only after DPoP, nonce and access checks.
        # Revision 2 is first offered after the upgraded APK has passed traffic.
        requests = fixture.policy_requests
        fixture.revision = 2
        call('policy-refresh')
        await_condition(lambda: fixture.policy_requests > requests and (thumb, 2) in fixture.envelopes
                        and online(2, generation), 90)
        exchange_through_proxy(proxy)
        assert online(2, generation) and installed_uid() == uid
        assert _upgrade_owners(ready=True)[0] == restored[0]
    print('Online upgrade recovery: ' + outcome, flush=True)


def check_enrolled_force_stop(fixture, proxy, auth_generation, expected_binding):
    """Only follows the successful Online upgrade on the disposable API 35 AVD."""
    if (not __debug__ or os.environ.get('GITHUB_ACTIONS') != 'true'
            or os.environ.get('SYN443_CI_AVD') != 'syn443-ci'
            or adb('emu', 'avd', 'name').splitlines() != [b'syn443-ci', b'OK']
            or adb('shell', 'getprop', 'ro.hardware').strip() not in (b'ranchu', b'goldfish')
            or adb('shell', 'getprop', 'ro.build.version.sdk').strip() != b'35'):
        raise ValueError('Enrolled stop requires the disposable API 35 CI emulator')

    def check_binding():
        assert fixture.registrations == 1
        assert [(thumb, session['deviceId']) for thumb, session in fixture.sessions.copy().items()] == [expected_binding]
        auth = call('auth-status')
        assert auth['generation'] == auth_generation and auth['phase'] == 'POLICY_CACHED'

    check_binding()
    thumb, _ = expected_binding
    before = call('status')
    assert before['desiredOn'] is True and committed_online(before, 2)
    assert (thumb, 2) in fixture.envelopes and (thumb, 3) not in fixture.envelopes
    previous = _upgrade_owners(ready=True)
    adb('shell', 'am', 'force-stop', PACKAGE)
    # Do not read a provider until the explicit foreground launch. That
    # lookup can start a process and invalidate the stopped observation.
    for _ in range(3):
        time.sleep(1)
        assert _upgrade_owners() == ('', '', None)
    adb('shell', 'am', 'start', '-W', '-n', PACKAGE + '/.MainActivity')

    def paused():
        state = call('status')
        _, engine, tunnel = _upgrade_owners()
        assert not engine and not tunnel and state.get('engineActive') is not True
        assert state['generation'] == before['generation'] and state['desiredOn'] is True
        assert state['intentBoot'] == before['intentBoot'] and state['configRevision'] == before['configRevision']
        return (state.get('resumeRequired') is True and state.get('reason') == 'explicit_resume_required'
                and state['phase'] == 'NeedsAction' and state.get('engineStateKnown') is True
                and state['engineActive'] is False and state['policy'].get('activeRevision') == 2)

    await_condition(paused, 35)
    check_binding()
    time.sleep(2)
    assert paused()
    progress = proxy.progress
    generation = before['generation'] + 1
    assert call('connect')['generation'] == generation

    def online(revision):
        state = call('status')
        assert state['generation'] == generation and state['desiredOn'] is True
        assert state['configRevision'] == before['configRevision']
        return (state.get('resumeRequired') is False and state.get('engineStateKnown') is True
                and state['policy'].get('managed') is True and state['policy'].get('source') == 'account'
                and committed_online(state, revision))

    await_condition(lambda: proxy.progress > progress and online(2), 120)
    new = _upgrade_owners(ready=True)
    assert all(old != current for old, current in zip(previous, new))
    check_binding()
    requests = fixture.policy_requests
    fixture.revision = 3
    call('policy-refresh')
    await_condition(lambda: fixture.policy_requests > requests and (thumb, 3) in fixture.envelopes and online(3), 90)
    exchange_through_proxy(proxy)
    check_binding()
    assert online(3) and _upgrade_owners(ready=True)[0] == new[0]
    print('Enrolled forced stop and explicit recovery: verified', flush=True)


def check_enrolled_upgrade(fixture, proxy, auth_generation, system_installer=False, historical=False, root_rotation=False,
                           compatibility_rollback=False):
    if (os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('SYN443_CI_AVD') != 'syn443-ci'
            or adb('emu', 'avd', 'name').splitlines() != [b'syn443-ci', b'OK']):
        raise ValueError('This APK upgrade requires the disposable CI emulator')
    directory = upgrade_directory(system_installer, historical, root_rotation)
    receipt = json.loads((directory / 'upgrade.json').read_bytes())
    assert (receipt.get('sameVersionRollback') is True) == compatibility_rollback

    def binding():
        return {(thumb, session['deviceId']) for thumb, session in fixture.sessions.copy().items()}

    original = binding()
    assert len(original) == 1 and fixture.registrations == 1
    assert installed_version() == receipt['previous']
    assert call('status')['policy']['activeRevision'] == 1
    if historical:
        exchange_through_proxy(proxy)
    call('disconnect')
    await_condition(vpn_stopped)
    before = call('status')
    assert before['desiredOn'] is False
    uid = installed_uid() if compatibility_rollback else None
    if system_installer:
        from installer_cancel_ui import cancel_installer
        cancel_installer(directory, next(iter(original))[1], installed_version, receipt['previous'])
        assert call('auth-status')['generation'] == auth_generation and binding() == original and fixture.registrations == 1
        assert vpn_stopped() and call('status')['generation'] == before['generation']
        assert call('status')['policy']['activeRevision'] == 1
    response = adb('install', '-r', str(directory / 'new-debug.apk'), timeout=120)
    assert b'Success' in response.splitlines() and installed_version() == receipt['following']
    if compatibility_rollback:
        assert receipt['following'] == receipt['previous'] and installed_uid() == uid
    else:
        assert receipt['following'] > receipt['previous']
    if root_rotation:
        root_rotation_phase('migrate')
        root_rotation_phase('reopen')
    adb('shell', 'am', 'start', '-W', '-n', PACKAGE + '/.MainActivity')
    def restored_off():
        state = call('status')
        assert state['desiredOn'] is False and state['generation'] == before['generation'] and vpn_stopped()
        return state['policy'].get('activeRevision') == 1 and not call('auth-status')['busy']
    await_condition(restored_off)
    assert call('auth-status')['generation'] == auth_generation
    # The fixture counts policy requests only after verifying the signed DPoP proof, nonce and access token.
    requests = fixture.policy_requests
    fixture.revision = 2
    await_condition(lambda: call('policy-refresh').get('admitted') is True, 30)
    await_condition(lambda: fixture.policy_requests > requests and call('status')['policy'].get('desiredRevision') == 2)
    assert call('status')['desiredOn'] is False and vpn_stopped()
    progress = proxy.progress
    call('connect')
    await_condition(lambda: call('status')['phase'] == 'Online' and
                    call('status')['policy'].get('activeRevision') == 2 and
                    call('status')['policy'].get('phase') == 'committed' and proxy.progress > progress)
    assert binding() == original and fixture.registrations == 1
    assert call('status')['policy']['activeRevision'] == 2 and call('auth-status')['generation'] == auth_generation
    if historical:
        exchange_through_proxy(proxy)
        if (receipt['previous'], receipt['following']) == (136, 142):
            head = fixture.capability_heads[next(iter(original))[0]]
            assert 'decision.bundle.v1' not in head.initial
            assert set(head.current) == set(head.initial) | {'decision.bundle.v1'}
            assert head.version == 1 and len(head.receipts) == 1
            print('Historical bound capability extension: passed', flush=True)

    if compatibility_rollback:
        head = fixture.capability_heads[next(iter(original))[0]]
        assert len(head.initial) == 16 and set(head.current) == set(head.initial) | {'route.xhttp.xmux.v1'}
        assert head.version == 1 and len(head.receipts) == 1
        receipt_path = 'no_backup/login/device-login-v1/adaptive-xmux.bin'
        assert adb('shell', 'run-as', PACKAGE, 'stat', '-c', '%s', receipt_path).strip() == b'30'
        call('disconnect')
        await_condition(vpn_stopped)
        adb('shell', 'am', 'force-stop', PACKAGE)
        adb('shell', 'am', 'start', '-W', '-n', PACKAGE + '/.MainActivity')
        await_condition(lambda: not call('auth-status')['busy'] and call('status')['policy'].get('activeRevision') == 2)
        assert fixture.registrations == 1 and call('auth-status')['generation'] == auth_generation
        adb('shell', 'am', 'force-stop', PACKAGE)
        response = adb('install', '-r', str(directory / 'previous.apk'), timeout=120)
        assert b'Success' in response.splitlines() and installed_version() == receipt['previous'] and installed_uid() == uid
        adb('shell', 'am', 'start', '-W', '-n', PACKAGE + '/.MainActivity')
        await_condition(lambda: not call('auth-status')['busy'] and call('status')['policy'].get('activeRevision') == 2)
        assert call('auth-status')['phase'] == 'POLICY_CACHED' and vpn_stopped()
        requests = fixture.policy_requests
        fixture.revision = 3
        await_condition(lambda: call('policy-refresh').get('admitted') is True, 30)
        await_condition(lambda: fixture.policy_requests > requests and call('status')['policy'].get('desiredRevision') == 3)
        call('connect')
        await_condition(lambda: call('status')['phase'] == 'Online' and call('status')['policy'].get('activeRevision') == 3)
        exchange_through_proxy(proxy)
        assert binding() == original and fixture.registrations == 1 and call('auth-status')['generation'] == auth_generation
        assert head.version == 1 and len(head.current) == 17 and len(head.receipts) == 1


def committed_online(status, revision):
    policy = status.get('policy')
    return (status.get('phase') == 'Online' and status.get('engineActive') is True and
            isinstance(policy, dict) and policy.get('activeRevision') == revision and
            policy.get('phase') == 'committed')


def tap_connect_once():
    """Only observe while the home screen settles. Never retry the actual tap."""
    if (os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('SYN443_CI_AVD') != 'syn443-ci' or
            adb('emu','avd','name').splitlines() != [b'syn443-ci', b'OK'] or
            adb('shell','getprop','ro.hardware').strip() not in (b'ranchu', b'goldfish')):
        raise AssertionError('Disposable CI emulator required for VPN button test')

    def connect_button(root):
        nodes = [node for node in root.iter('node') if node.get('package') == PACKAGE]
        labels = [node for node in nodes if node.get('text') == 'Подключиться']
        if len(labels) != 1 or not any(node.get('text') == 'VPN выключен' for node in nodes):
            return None
        # Compose may expose the text separately from its clickable parent.
        parents = {child: parent for parent in nodes for child in parent}
        button = labels[0]
        while button is not None and button.get('clickable') != 'true':
            button = parents.get(button)
        if button is None or button.get('enabled') != 'true':
            return None
        box = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', button.get('bounds', ''))
        if box and int(box[1]) < int(box[3]) and int(box[2]) < int(box[4]):
            return button
        return None

    previous = None
    for _ in range(6):
        button = connect_button(tree())
        bounds = button.get('bounds') if button is not None else None
        if bounds and bounds == previous:
            assert vpn_stopped(), 'VPN must still be off before the single Connect tap'
            tap(button)
            return
        previous = bounds
        time.sleep(.5)
    raise AssertionError('No stable enabled VPN Connect button on the app home screen')


class _ReserveIPv6Reply(_StartReply):
    """Match one probe on the signed reserve without accepting an IPv4 start."""
    def __init__(self, challenge):
        super().__init__(b'HTTP/1.1 204 No Content\r\nX-Syn443-Start-V6: ' + challenge +
                         b'\r\nConnection: close\r\n\r\n')
        self.request = b'GET /syn443-start-v6/' + challenge + b' HTTP/1.1\r\n'
        self.lock = threading.Lock()
        self.claimed = False


def _failover_mark_ns():
    # A missing diagnostic sample must not change the original AC10 result.
    try:
        return time.monotonic_ns()
    except (OSError, OverflowError, RuntimeError):
        return None


def _failover_milestones(outage, refused, first, fourth, measured, recovered):
    # These are host observations. HTTP includes the client wait and the
    # measured path includes polling. Do not infer native switch latency.
    marks = (outage, refused, first, fourth, measured, recovered)
    total = (recovered - outage) // 1_000_000
    if any(type(mark) is not int for mark in marks):
        return f'AC10 timings status=unavailable tun204Ms={total}'
    if any(b < a for a, b in zip(marks, marks[1:])):
        # The fourth write can become visible just after the path was read.
        return f'AC10 timings status=order_unknown tun204Ms={total}'
    http503, ssh1, ssh4, selected = ((mark - outage) // 1_000_000 for mark in marks[1:-1])
    return (f'AC10 timings status=ok http503Ms={http503} ssh1Ms={ssh1} '
            f'ssh4Ms={ssh4} measuredMs={selected} tun204Ms={total}')


class _FailoverReserveProxy(EnrolledRouteProxy):
    def handle(self):
        # An earlier connection finishing its reply during the outage is not
        # evidence for the signed failover. Never hold a lock during socket I/O.
        with self.server.progress_lock:
            self._during_outage = self.server.reserve_replies is not None
        super().handle()

    def handle_tunnel(self, line, stream):
        # The signed selector is the only rule with this IPv6 destination.
        # The primary and unrelated IPv4 challenges cannot satisfy the probe.
        if line != b'CONNECT [2001:db8::443]:80 HTTP/1.1\r\n':
            return super().handle_tunnel(line, stream)
        receipt = self._witness
        if not self._during_outage or not isinstance(receipt, _ReserveIPv6Reply):
            return
        with receipt.lock:
            if receipt.claimed:
                receipt.failed.set()
                return
            receipt.claimed = True
        self.request.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
        if stream.readline(4096) != receipt.request:
            receipt.failed.set()
            return
        self.start_reply(stream, receipt.expected)

    def ssh_banner(self):
        if self._send_ssh_banner() and self._during_outage:
            with self.server.progress_lock:
                previous = self.server.reserve_replies
                self.server.reserve_replies = min(4, previous + 1)
                # Record the same completed writes as the saturating counter.
                if previous == 0:
                    self.server.first_ssh_ns = _failover_mark_ns()
                elif previous == 3:
                    self.server.fourth_ssh_ns = _failover_mark_ns()


def _failover_measured(member):
    rows = call('routes-status')['routes']
    by_tag = {row['label']:row for row in rows}
    if member not in by_tag or 'internal' not in by_tag:
        return False
    group = by_tag['internal']
    return group.get('state') == 'working' and group.get('measuredPath') == [group['id'], by_tag[member]['id']]


def _signed_reserve_ipv6(fixture, reserve, generation, engine, activation, thumb, device):
    key = (thumb, 2)
    peer = _probe_peer_package()
    await_condition(lambda: key in fixture.activation_reports, 45)

    def current():
        state = call('status')
        assert committed_online(state, 2)
        policy = state['policy']
        assert policy['managed'] is True and policy['source'] == 'account'
        assert policy['activationGeneration'] == activation and pid(':engine') == engine
        assert _failover_measured('reserve') and call('auth-status')['generation'] == generation
        assert fixture.registrations == 1 and fixture.sessions[thumb]['deviceId'] == device
        report = fixture.activation_reports[key]
        assert report['outcome'] == 'committed' and report['activePolicyRevision'] == report['policyRevision'] == 2
        assert report['activationGeneration'] == activation and fixture.activation_attempts[key] > 0
        assert report['envelopeHash'] == envelope_digest(fixture.envelopes[key].encode())

    current()
    signed_probe_response(reserve, package=peer, stage='reserve_ipv6')
    current()
    print('Signed IPv6 reserve confirmed by a separate app UID and the activation report', flush=True)


def signed_program_failover(fixture, primary, generation, case):
    assert case.tag == 'testcase' and case.get('classname') == 'io.syn443.android.EnrolledVpn'
    assert case.get('name') == 'enrolledNegotiatedFailoverAutonomouslySwitchesWorkingTun'
    assert 'failoverRecoveryMs' not in case.attrib
    reserve = Server(('127.0.0.1', 0), _FailoverReserveProxy)
    reserve.ssh_ok, reserve.health_ok, reserve.delay, reserve.reserve_replies = True, True, 0, None
    port = reserve.server_address[1]
    threading.Thread(target=reserve.serve_forever, daemon=True).start()
    try:
        adb('reverse', 'tcp:'+str(port), 'tcp:'+str(port))
        route = copy.deepcopy(fixture.config)
        preferred = route['outbounds'][0]['tag']
        members = [preferred, 'reserve']
        route['outbounds'] += [dict(route['outbounds'][0], tag='reserve', server_port=port),
            {'type':'selector', 'tag':'internal', 'outbounds':members, 'interrupt_exist_connections':False}]
        route['route']['rules'] = [{'ip_cidr':['192.0.2.9/32','203.0.113.10/32','2001:db8::443/128'],
                                    'action':'route', 'outbound':'internal'}]
        route['route_checks'] = [{'outbound':tag,'required':tag=='internal',
            'checks':[{'method':'ssh_banner','target':'192.0.2.9:22'}]} for tag in ['internal',*members]]
        route['route_failover'] = {'selector':'internal','network_mode':'wifi','intent':'INTERNAL','members':members}
        fixture.extra_capabilities = ('route.health.v1','route.failover.v1')
        fixture.decision_program = {'revision':7,'confirmations':4,'minSwitchIntervalMs':120000}
        fixture.config = route
        fixture.revision = 2
        call('policy-refresh')
        def active():
            return committed_online(call('status'), 2)
        await_condition(lambda: active() and _failover_measured(preferred), 100)
        exchange_through_proxy(primary)
        original = pid(':engine')
        activation = call('status')['policy']['activationGeneration']
        assert original and fixture.registrations==1
        thumb, = fixture.sessions
        original_device = fixture.sessions[thumb]['deviceId']
        # Reject real traffic first while the primary is still selected. A failed
        # check alone does not prove the user actually experienced an outage.
        outage_ns = time.monotonic_ns()
        primary.refuse_payload = True
        exchange_through_proxy(primary, expected_status=503)
        refused_ns = _failover_mark_ns()
        with reserve.progress_lock:
            primary.ssh_ok = False
            reserve.first_ssh_ns = reserve.fourth_ssh_ns = None
            reserve.reserve_replies = 0
        measured_ns = None

        def reserve_measured():
            nonlocal measured_ns
            if not _failover_measured('reserve'):
                return False
            measured_ns = _failover_mark_ns()
            return True

        # No check or switch command is issued after the outage.
        await_condition(reserve_measured, 240)
        with reserve.progress_lock:
            assert reserve.reserve_replies == 4, 'Reserve lacked four completed SSH banner writes'
            first_ns, fourth_ns = reserve.first_ssh_ns, reserve.fourth_ssh_ns
        exchange_through_proxy(reserve)
        recovered_ns = time.monotonic_ns()
        recovery_ms = (recovered_ns - outage_ns) // 1_000_000
        # This destination is outside the signed selector rule. It must still
        # reach the original failing egress, including after the scoped recovery.
        exchange_through_proxy(primary, "203.0.113.11", expected_status=503)
        print("Signed Wi-Fi failover payloads: primary=204, primary=503, reserve=204, default=503", flush=True)
        assert active() and pid(':engine')==original and call('status')['policy']['activationGeneration']==activation
        assert call('auth-status')['generation']==generation and fixture.registrations==1 and fixture.sessions[thumb]['deviceId']==original_device
        assert recovery_ms > 0
        case.set('failoverRecoveryMs', str(recovery_ms))
        print(f'Signed Wi-Fi failover: single Connect tap, failoverRecoveryMs={recovery_ms}', flush=True)
        print(_failover_milestones(outage_ns, refused_ns, first_ns, fourth_ns, measured_ns, recovered_ns), flush=True)
        # Keep the independent IPv6 exchange outside the failover SLO.
        _signed_reserve_ipv6(fixture, reserve, generation, original, activation, thumb, original_device)
        rejected_program_updates(fixture, reserve, generation, original, activation, thumb, original_device)
    finally:
        primary.refuse_payload = False
        primary.ssh_ok = True
        try:
            adb('reverse','--remove','tcp:'+str(port))
        finally:
            reserve.shutdown()
            reserve.server_close()


_PROGRAM_REJECTIONS = ('decision_signature', 'decision_loop', 'decision_action', 'decision_module')


def rejected_program_updates(fixture, reserve, generation, engine, activation, thumb, device):
    """Exercise the active, proven selector. Only the inner program or its signature changes."""
    from policy_fixture import b64

    assert fixture.revision == 2 and fixture.policy_example is None
    valid = fixture.envelopes[(thumb, 2)]
    outer, payload, _ = valid.split('.')
    header = json.loads(decode(outer))
    policy = json.loads(decode(payload))
    inner_header, inner_body, signature = policy['decisionBundle'].split('.')
    assert json.loads(decode(inner_body))['program'] == fixture.decision_program
    corrupt = bytearray(decode(signature))
    corrupt[0] ^= 1
    damaged = '.'.join([inner_header, inner_body, b64(corrupt)])
    negatives = [fixture.publisher.signed_document(header, dict(policy, revision=3, decisionBundle=damaged))]
    # Sign each changed program and its actual hash with the fixture key. A
    # stale digest or invalid outer signature would not exercise the language.
    for extra in ({'loop': {'id': 'start', 'next': 'start'}}, {'action': 'disable_watchdog'},
                  {'module': {'url': 'https://engine.example.invalid/external.dex'}}):
        example = fixture.publisher.sign(fixture.config, revision=3, key_thumbprint=thumb,
            ttl=fixture.policy_ttl_seconds, extra_capabilities=fixture.extra_capabilities,
            decision_program=dict(fixture.decision_program, **extra))
        candidate = json.loads(decode(example.split('.')[1]))
        assert candidate['contentHash'] == policy['contentHash']
        negatives.append(example)
    assert len(set(negatives)) == len(_PROGRAM_REJECTIONS) == 4
    peer = _probe_peer_package()
    try:
        for stage, example in zip(_PROGRAM_REJECTIONS, negatives, strict=True):
            served = fixture.example_deliveries.get(example, 0)
            fixture.policy_example = example
            last_attempt = None

            def received():
                nonlocal last_attempt
                if fixture.example_deliveries.get(example, 0) > served and not call('auth-status')['busy']:
                    return True
                now = time.monotonic()
                if last_attempt is None or now - last_attempt >= 7:
                    call('policy-refresh')
                    last_attempt = now
                return False

            await_condition(received, 75)
            # One independent app socket per rejected decision. Bind the reply
            # to this reserve and this trial, without a shell pipe or a retry.
            signed_probe_response(reserve, package=peer, stage=stage)
            assert _failover_measured('reserve'), 'Selector changed after ' + stage
            state = call('status')
            assert committed_online(state, 2) and state['policy']['activationGeneration'] == activation
            assert pid(':engine') == engine and call('auth-status')['generation'] == generation
            assert fixture.registrations == 1 and fixture.sessions[thumb]['deviceId'] == device
            assert (thumb, 3) not in fixture.activation_reports
        print('Rejected nested decision updates with working reserve: 4/4', flush=True)
    finally:
        fixture.policy_example = None


def verify_outage_queue(fixture):
    # Read the encrypted queue only after the last traffic and binding checks.
    # Instrumentation may restart the app so this must never precede those checks.
    assert fixture.telemetry_outage and not fixture.telemetry_receipts
    assert 1 <= len(fixture.rejected_batch_sizes) <= 16
    assert fixture.rejected_batch_sizes[0] == 32 and all(1 <= size <= 32 for size in fixture.rejected_batch_sizes)
    call('disconnect')
    await_condition(vpn_stopped)
    result = adb('shell', 'am', 'instrument', '-w', '-e', 'verifyOutageQueue', 'true',
                 PACKAGE + '.test/io.syn443.android.EnrollmentDriver', timeout=45)
    lines = result.splitlines()
    if (lines.count(b'INSTRUMENTATION_RESULT: outageQueue=bounded_with_loss') != 1
            or lines.count(b'INSTRUMENTATION_CODE: -1') != 1
            or any(line.startswith(b'INSTRUMENTATION_FAILED') for line in lines)):
        raise AssertionError('Missing bounded outage queue evidence')


def _issuer_discovery(fixture, expected):
    # Independent host-side witness. Only the loopback issuer is contacted,
    # without redirects, environment proxies or changes to Android trust.
    port = fixture.server.server_port
    assert fixture.issuer == 'https://127.0.0.1:' + str(port) + '/realms/test'
    connection = http.client.HTTPSConnection('127.0.0.1', port, timeout=5,
                                              context=ssl.create_default_context(cafile=str(fixture.cert)))
    try:
        connection.request('GET', ISSUER_DISCOVERY)
        response = connection.getresponse()
        assert response.status == expected
        body = json.loads(response.read(16384))
        if expected == 503:
            assert body == {'code': 'temporarily_unavailable'}
        else:
            assert expected == 200 and body['issuer'] == fixture.issuer
    finally:
        connection.close()


def _issuer_tunnel(revision):
    # A reused tun name or surviving engine PID alone cannot prove continuity.
    state = call('status')
    assert committed_online(state, revision) and state['desiredOn'] is True
    assert all(type(state[key]) is int and state[key] > 0 for key in ('generation', 'networkEpoch'))
    # Android allows the default read-only listing even on builds where
    # the explicit 'show' operation is denied to the shell.
    links = adb('shell', 'ip', 'link', timeout=8)
    rows = re.findall(rb'(?m)^([1-9][0-9]*): (tun[0-9]+)(?:@[^:\s]+)?: <([^>\r\n]+)>', links)
    assert len(rows) == 1 and b'UP' in rows[0][2].split(b',')
    return state['generation'], state['networkEpoch'], rows[0][:2]


def _refresh_until_revision(revision, served, timeout):
    last_refresh = None

    def renewed():
        nonlocal last_refresh
        if served() and committed_online(call('status'), revision):
            return True
        now = time.monotonic()
        if last_refresh is None or now - last_refresh >= 7:
            call('policy-refresh')
            last_refresh = now
        return False

    await_condition(renewed, timeout)


def enrolled_issuer_outage(fixture, proxy):
    # Device sessions rotate at the API. Do not open a browser or restart
    # instrumentation while the real TUN and its native owner are running.
    assert fixture.telemetry_outage and not fixture.telemetry_receipts
    before = _issuer_tunnel(1)
    fixture.issuer_outage = True
    try:
        _issuer_discovery(fixture, 503)
        expected = fixture.arm_issuer_refresh()
        thumb, generation = expected
        exchange_through_proxy(proxy)

        def served():
            return (fixture.issuer_policy_receipt == expected and fixture.revision == 2
                    and fixture.sessions[thumb]['generation'] == generation and (thumb, 2) in fixture.envelopes)

        _refresh_until_revision(2, served, 60)
        exchange_through_proxy(proxy)
        assert _issuer_tunnel(2) == before and served()
        _issuer_discovery(fixture, 503)
    finally:
        fixture.issuer_outage = False
    _issuer_discovery(fixture, 200)


def enrolled_management_outage(fixture, proxy, generation):
    from process_failure_evidence import reverse_snapshot

    if (os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('SYN443_CI_AVD') != 'syn443-ci'
            or adb('emu', 'avd', 'name').splitlines() != [b'syn443-ci', b'OK']):
        raise ValueError('Disposable Wi-Fi emulator required')
    port = fixture.server.server_port
    assert port != proxy.server_address[1] and fixture.telemetry_enabled
    assert fixture.issuer.startswith(fixture.origin + '/') and fixture.origin == 'https://127.0.0.1:' + str(port)
    binding = set((key, row['deviceId']) for key, row in fixture.sessions.copy().items())
    assert len(binding) == 1 and fixture.registrations == 1
    endpoint = 'tcp:' + str(port)

    def confirm_mapping(present):
        assert reverse_snapshot(adb('reverse', '--list'), port) == {'known': True, 'ownedMappingPresent': present}

    def offline():
        confirm_mapping(False)
        result = subprocess.run(['adb', '-e', 'shell', '-T', 'run-as', PACKAGE, 'toybox', 'nc',
                                 '-w', '2', '127.0.0.1', str(port)], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=8)
        assert result.returncode != 0 and b'connection refused' in (result.stdout + result.stderr).lower()

    def bound():
        return (fixture.registrations == 1 and
                {(key, row['deviceId']) for key, row in fixture.sessions.copy().items()} == binding and
                call('auth-status')['generation'] == generation)

    confirm_mapping(True)
    exchange_through_proxy(proxy)
    original_controller, original_engine = pid(':controller'), pid(':engine')
    assert original_controller and original_engine and committed_online(call('status'), 1)
    enrolled_issuer_outage(fixture, proxy)
    assert bound() and pid(':controller') == original_controller and pid(':engine') == original_engine
    assert committed_online(call('status'), 2)
    adb('reverse', '--remove', endpoint)
    try:
        offline()
        call('policy-refresh')
        exchange_through_proxy(proxy)
        call('fault-controller')

        def replaced():
            if not committed_online(call('status'), 2):
                return False
            controller, engine = pid(':controller'), pid(':engine')
            return controller not in ('', original_controller) and engine not in ('', original_engine)

        await_condition(replaced, 100)
        assert bound()
        offline()
        exchange_through_proxy(proxy)
    finally:
        adb('reverse', endpoint, endpoint)

    confirm_mapping(True)
    requests = fixture.policy_requests
    fixture.revision = 3
    _refresh_until_revision(3, lambda: fixture.policy_requests > requests, 90)
    assert bound()
    exchange_through_proxy(proxy)


def operator_mode_candidates(base, reserve_port):
    names = ['hop-%02d' % i for i in range(21)]
    features = ['TCP', 'IPV4']
    graph = {'schemaVersion': 1, 'edges': [], 'hops': [], 'templates': [{'id': 'one', 'slots': [names]}],
             'groups': [{'id': 'office', 'intent': 'INTERNAL', 'features': features, 'templates': ['one']}]}
    catalogue = {}
    for index, name in enumerate(names):
        eligible = name == names[-1]
        graph['hops'].append({'id': name, 'entryModes': ['WIFI' if eligible else 'HOME_WIFI'],
                              'exitClass': 'INTERNAL', 'features': features})
        # The signed catalogue identifies profiles independently of their display tags.
        # Keep the Wi-Fi candidate on the real reverse port and unused home hops in TEST-NET-1.
        profile = dict(base, tag=name)
        if eligible:
            profile['server_port'] = reserve_port
        else:
            profile.update(server='192.0.2.%d' % (index + 1), server_port=8080)
        catalogue[name] = profile
    return graph, catalogue, names[-1]


def enrolled_operator_mode(fixture):
    from policy_fixture import b64
    if os.environ.get('GITHUB_ACTIONS') != 'true' or adb('emu', 'avd', 'name').splitlines() != [b'syn443-ci', b'OK']:
        raise ValueError('Disposable Wi-Fi emulator required')
    serial = adb('get-serialno').decode().strip()
    if not re.fullmatch(r'emulator-[0-9]+', serial):
        raise ValueError('Unexpected emulator identity')

    def cli(operation, *options):
        raw = subprocess.check_output([sys.executable, str(ROOT / 'tools/syn443ctl.py'), '--serial', serial,
                                       operation, *options], timeout=20)
        result = json.loads(raw)
        assert result['schemaVersion'] == 1 and result['operation'] == operation
        return result['result']

    reserve = Server(('127.0.0.1', 0), RouteProxy)
    reserve.ssh_ok, reserve.health_ok, reserve.delay, reserve.route_probes = True, True, 0, 0
    port = reserve.server_address[1]
    threading.Thread(target=reserve.serve_forever, daemon=True).start()
    try:
        adb('reverse', 'tcp:' + str(port), 'tcp:' + str(port))
        route = copy.deepcopy(fixture.config)
        base = route['outbounds'][0]
        graph, catalogue, wifi_hop = operator_mode_candidates(base, port)
        def encode(document):
            return b64(json.dumps(document, sort_keys=True, separators=(',', ':')).encode())
        route['adaptive_routes'] = {'schemaVersion': 1, 'graphB64': encode(graph),
                                    'catalogueB64': encode(catalogue), 'groups': {'office': 'managed-office'}}
        route['outbounds'].append({'type': 'syn443-adaptive', 'tag': 'managed-office', 'group': 'office'})
        route['route']['rules'] = [
            {'ip_cidr': ['203.0.113.10/32'], 'network': ['tcp'], 'action': 'route', 'outbound': 'managed-office'},
            {'network': ['udp'], 'action': 'reject', 'method': 'drop'},
        ]
        route['route_checks'] = [{'outbound': 'managed-office', 'required': True,
                                  'checks': [{'method': 'ssh_banner', 'target': '192.0.2.9:22'}]}]
        route['network_mode'] = {'preferredMode': 'AUTO', 'userModes': ['WIFI'], 'maxOverrideMinutes': 3}
        fixture.extra_capabilities = ('route.health.v1', 'route.adaptive-tcp.v1', 'route.decision.v1', 'network.mode-selection.v1')
        fixture.config = route
        fixture.revision = 2
        call('policy-refresh')

        applying_search = set()
        last_route_sample = 0.0

        def working():
            nonlocal last_route_sample
            status = call('status')
            if status.get('policy', {}).get('phase') == 'applying' and time.monotonic() - last_route_sample >= 1:
                last_route_sample = time.monotonic()
                rows = call('routes-status')['routes']
                row = next((item for item in rows if item.get('type') == 'syn443-adaptive'), {})
                search = row.get('search', {}).get('state')
                known = ('WAITING_CONTEXT', 'SEARCHING', 'BUDGET_WAIT', 'SEARCH_INCOMPLETE', 'VERIFIED')
                applying_search.add(search if search in known else 'unknown')
            if not committed_online(status, 2):
                return False
            return any(row.get('state') == 'working' and row.get('measuredPath') == [wifi_hop]
                       for row in call('routes-status')['routes'])

        def mode(source):
            result = cli('mode-get')
            return result if (result.get('state') == 'observed' and result.get('effective') == 'WIFI'
                              and result.get('source') == source and result.get('allowed') == ['WIFI']) else None

        try:
            await_condition(working, 120)
        except RecoveryTimeout:
            # Only bounded facts from the synthetic fixture can reach public CI.
            try:
                rows = call('routes-status').get('routes', [])
            except ControlUnavailable:
                rows = []
            adaptive = next((r for r in rows if r.get('type') == 'syn443-adaptive'), {})
            search = adaptive.get('search', {}).get('state')
            print('Signed Wi-Fi selection:', json.dumps({
                'candidateServed': any(revision == 2 for _, revision in list(fixture.envelopes)),
                'applyingSearch': sorted(applying_search),
                'routePresent': bool(adaptive),
                'working': adaptive.get('state') == 'working',
                'selectedExpectedHop': adaptive.get('measuredPath') == [wifi_hop],
                'search': search if search in ('WAITING_CONTEXT','SEARCHING','BUDGET_WAIT','SEARCH_INCOMPLETE','VERIFIED') else 'unknown',
                'reserveProbed': reserve.route_probes > 0,
            }), flush=True)
            raise
        exchange_through_proxy(reserve)
        automatic = mode('automatic')
        assert automatic and automatic['maxMinutes'] == 3
        submitted = cli('mode-set', '--stamp', automatic['stamp'], '--mode', 'WIFI', '--minutes', '2')
        assert submitted == {'admitted': True, 'generation': automatic['generation'], 'networkEpoch': automatic['networkEpoch']}
        await_condition(lambda: mode('manual') and working(), 100)
        exchange_through_proxy(reserve)
        manual = mode('manual')
        assert manual and manual['stamp'] != automatic['stamp'] and 0 < manual['remainingMs'] <= 120_000
        cleared = cli('mode-set', '--stamp', manual['stamp'], '--mode', 'AUTO', '--minutes', '0')
        assert cleared == submitted
        await_condition(lambda: mode('automatic') and working(), 100)
        exchange_through_proxy(reserve)
        # Keep the existing automatic/manual/automatic case intact. The next signed
        # revision requires an independently reached static route before activation.
        fixed = Server(('127.0.0.1', 0), RouteProxy)
        fixed.ssh_ok, fixed.health_ok, fixed.delay, fixed.route_probes = True, True, 0, 0
        fixed_port = fixed.server_address[1]
        threading.Thread(target=fixed.serve_forever, daemon=True).start()
        try:
            adb('reverse', 'tcp:' + str(fixed_port), 'tcp:' + str(fixed_port))
            mixed = copy.deepcopy(route)
            mixed['outbounds'].append(dict(base, tag='fixed-office', server_port=fixed_port))
            mixed['route']['rules'].insert(0, {'ip_cidr': ['203.0.113.11/32'], 'network': ['tcp'],
                                              'action': 'route', 'outbound': 'fixed-office'})
            mixed['route_checks'].append({'outbound': 'fixed-office', 'required': True,
                                          'checks': [{'method': 'ssh_banner', 'target': '192.0.2.9:22'}]})
            fixture.config = mixed
            fixture.revision = 3
            call('policy-refresh')

            def mixed_ready():
                if not committed_online(call('status'), 3):
                    return False
                report = call('routes-status')
                rows = {r['label']: r for r in report['routes'] if r.get('required')}
                if set(rows) != {'managed-office', 'fixed-office'} or not report['requiredReady']:
                    return False
                adaptive, concrete = rows['managed-office'], rows['fixed-office']
                return (all(r['state'] == 'working' and type(r.get('ageMs')) is int and 0 <= r['ageMs'] <= 120_000
                            for r in rows.values()) and adaptive['measuredPath'] == [wifi_hop]
                        and concrete['measuredPath'] == [concrete['id']] and fixed.route_probes > 0)

            await_condition(mixed_ready, 120)
            exchange_through_proxy(reserve)
            exchange_through_proxy(fixed, '203.0.113.11')
            assert fixture.registrations == 1
            print('Signed mixed policy: fresh independent adaptive and static checks; both application payloads received', flush=True)
        finally:
            try:
                adb('reverse', '--remove', 'tcp:' + str(fixed_port))
            finally:
                fixed.shutdown()
                fixed.server_close()
    finally:
        try:
            adb('reverse', '--remove', 'tcp:' + str(port))
        finally:
            reserve.shutdown()
            reserve.server_close()


def signed_probe_response(proxy, *, package, stage):
    """One test-APK socket through the current VPN, plus the proxy's matching send."""
    if (os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('SYN443_CI_AVD') != 'syn443-ci'
            or package != PACKAGE + '.test' or type(stage) is not str or stage not in (
                'baseline', 'signature', 'recipient', 'old_revision', 'unsupported', 'nested_recipient', 'committed',
                'reserve_ipv6', *_PROGRAM_REJECTIONS)):
        raise ValueError('Invalid signed-policy probe context')
    token = secrets.token_hex(16)
    challenge = token.encode('ascii')
    v6 = stage == 'reserve_ipv6'
    witness = (_ReserveIPv6Reply(challenge) if v6 else
               _StartReply(b'HTTP/1.1 204 No Content\r\nX-Syn443-Start: ' + challenge + b'\r\nConnection: close\r\n\r\n'))
    method = 'signed-probe-v6' if v6 else 'signed-probe'
    suffix = b'_v6_ok}]' if v6 else b'_ok}]'
    proxy.start_witness = witness
    proxy.start_challenge = None if v6 else challenge
    try:
        # The provider enforces an 8 s socket deadline. Allow bounded IPC startup
        # and teardown, but never replay the call after an uncertain delivery.
        try:
            raw = adb('shell', 'content', 'call', '--uri', 'content://' + package + '.traffic',
                      '--method', method, '--arg', token, timeout=15)
            if type(raw) is not bytes:
                raw = b''
            else:
                raw = raw[:-2] if raw.endswith(b'\r\n') else raw.removesuffix(b'\n')
        except subprocess.TimeoutExpired:
            reason = 'adb_timeout'
        except (OSError, subprocess.CalledProcessError):
            reason = 'adb_failed'
        else:
            if raw == b'Result: Bundle[{result=' + challenge + suffix:
                # The device can consume a local write just before sendall returns.
                if witness.written.wait(1) and witness.requested.is_set() and not witness.failed.is_set():
                    return
                reason = 'missing_proxy_send'
            else:
                failure = re.fullmatch(
                    rb'Result: Bundle\[\{result=invalid_(uid|before|connect|write|read|reply|eof|after|'
                    rb'timeout(?:_(?:before|connect|write|read|eof|after))?)\}\]', raw)
                reason = failure[1].decode('ascii') if failure else 'invalid_receipt'
        raise AssertionError(f'Signed policy probe failed (stage={stage}, proxy={witness.snapshot()}, reason={reason})')
    finally:
        proxy.start_challenge = None
        proxy.start_witness = None


def _probe_peer_package():
    # The separate test APK has INTERNET and shares neither the VPN owner's
    # UID nor its sockets. A periodic proxy health request cannot answer the
    # fresh challenge read by that client.
    peer = PACKAGE + '.test'
    owner_uid, peer_uid = (int(adb('shell', 'run-as', package, 'id', '-u').strip())
                           for package in (PACKAGE, peer))
    assert owner_uid >= 10000 and peer_uid >= 10000 and peer_uid != owner_uid
    return peer


def check_rejected_policies(fixture, proxy, generation):
    """Deliver each negative AC06 example over the normal, authenticated policy endpoint."""
    from policy_fixture import b64

    peer = _probe_peer_package()

    def committed(revision):
        return committed_online(call('status'), revision)

    def refresh_until(observed):
        # Foreground reconciliation admits forced requests at a bounded rate.
        last_request = None
        def ready():
            nonlocal last_request
            if observed():
                return True
            now = time.monotonic()
            if last_request is None or now - last_request >= 7:
                call('policy-refresh')
                last_request = now
            return False
        await_condition(ready, 75)

    thumb, = fixture.sessions
    device = fixture.sessions[thumb]['deviceId']
    first = fixture.envelopes[(thumb, 1)]
    await_condition(lambda: (thumb, 1) in fixture.activation_reports, 45)
    first_attempts = fixture.activation_attempts[(thumb, 1)]
    fixture.revision = 2
    refresh_until(lambda: committed(2))
    engine = pid(':engine')
    activation = call('status')['policy']['activationGeneration']
    assert engine
    signed_probe_response(proxy, package=peer, stage='baseline')
    assert committed(2) and pid(':engine') == engine
    assert call('status')['policy']['activationGeneration'] == activation

    # Unlike revision 2's lease-only renewal, revision 3 must actually apply
    # and acknowledge a changed configuration. Keep the same proxy endpoint.
    changed = copy.deepcopy(fixture.config)
    changed['outbounds'][0]['tag'] = changed['route']['final'] = 'next-proxy'
    next_policy = fixture.publisher.sign(changed, revision=3, key_thumbprint=thumb)
    header_text, payload_text, signature = next_policy.split('.')
    header = json.loads(decode(header_text))
    payload = json.loads(decode(payload_text))
    damaged = bytearray(decode(signature))
    damaged[0] ^= 1
    invalid_signature = '.'.join([header_text, payload_text, b64(damaged)])
    other_device = dict(payload, targetDevice='different-synthetic-recipient')
    unsupported = dict(payload, requiredCapabilities=payload['requiredCapabilities'] + ['future.fixture.v1'])
    examples = [('signature', invalid_signature), ('recipient', fixture.publisher.signed_document(header, other_device)),
                ('old_revision', first), ('unsupported', fixture.publisher.signed_document(header, unsupported))]

    # A valid outer signature cannot retarget the separately signed decision program.
    comparison = dict(changed, route_failover={})
    with_program = fixture.publisher.sign(comparison, revision=3, key_thumbprint=thumb,
        extra_capabilities=('route.health.v1', 'route.failover.v1'),
        decision_program={'revision': 7, 'confirmations': 4, 'minSwitchIntervalMs': 120000})
    nested_policy = json.loads(decode(with_program.split('.')[1]))
    inner_header, inner_body, _ = nested_policy['decisionBundle'].split('.')
    foreign = dict(json.loads(decode(inner_body)), targetDevice='different-synthetic-recipient')
    nested_policy['decisionBundle'] = fixture.publisher.signed_document(json.loads(decode(inner_header)), foreign)
    examples.append(('nested_recipient', fixture.publisher.signed_document(header, nested_policy)))

    # The current policy remains valid for the whole exercise. Each example is
    # served to this session, and a new successful proxy exchange must follow it.
    for index, (stage, example) in enumerate(examples):
        # Take the baseline before exposing each example to an automatic refresh.
        deliveries = fixture.example_deliveries.get(example, 0)
        fixture.policy_example = example
        if index == 0:
            fixture.config = changed
            fixture.revision = 3
        refresh_until(lambda: fixture.example_deliveries.get(example, 0) > deliveries and not call('auth-status')['busy'])
        assert committed(2)
        received_before = proxy.progress
        await_condition(lambda: proxy.progress > received_before, 100)
        signed_probe_response(proxy, package=peer, stage=stage)
        assert committed(2) and pid(':engine') == engine
        assert call('status')['policy']['activationGeneration'] == activation
        assert fixture.registrations == 1 and set(fixture.sessions) == {thumb}
        assert fixture.sessions[thumb]['deviceId'] == device and call('auth-status')['generation'] == generation
        assert (thumb, 3) not in fixture.activation_reports
        assert (thumb, 3) not in fixture.activation_attempts
        assert fixture.activation_attempts[(thumb, 1)] == first_attempts

    fixture.policy_example = None
    refresh_until(lambda: committed(3))
    await_condition(lambda: (thumb, 3) in fixture.activation_reports, 45)
    report = fixture.activation_reports[(thumb, 3)]
    assert report['outcome'] == 'committed' and report['activePolicyRevision'] == 3
    assert report['activationGeneration'] == call('status')['policy']['activationGeneration'] > activation
    assert fixture.activation_attempts[(thumb, 3)] > 0
    signed_probe_response(proxy, package=peer, stage='committed')
    assert committed(3)
    assert fixture.registrations == 1 and fixture.sessions[thumb]['deviceId'] == device
    assert call('auth-status')['generation'] == generation


_MAIN_COMPONENT = (PACKAGE.encode(), b'io.syn443.android.MainActivity')
_AVD_LAUNCHERS = {
    (b'com.android.launcher3', b'com.android.launcher3.Launcher'),
    (b'com.android.launcher3', b'com.android.launcher3.uioverrides.QuickstepLauncher'),
    (b'com.google.android.apps.nexuslauncher', b'com.google.android.apps.nexuslauncher.NexusLauncherActivity'),
}


def _component(package, activity):
    return package, package + activity if activity.startswith(b'.') else activity


def _require_diagnostic_avd():
    if (os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('SYN443_CI_AVD') != 'syn443-ci' or
            adb('emu', 'avd', 'name').splitlines() != [b'syn443-ci', b'OK'] or
            adb('shell', 'getprop', 'ro.hardware').strip() not in (b'ranchu', b'goldfish')):
        raise AssertionError('Disposable CI emulator required for diagnostics')


def _diagnostic_focus():
    """Only retain the window identity for known u0 components. Never log window titles."""
    try:
        raw = adb('shell', 'dumpsys', 'window', 'displays', timeout=3)
    except (OSError, subprocess.SubprocessError):
        return 'focus_unavailable', None
    snapshot = classified_focus_snapshot(raw)
    if snapshot['focusCount'] != 1 or snapshot['category'] != 'unrecognized':
        return snapshot['category'], None
    if re.search(rb'\bm(?:KeyguardShowing|AodShowing|KeyguardGoingAway)=true\b', raw):
        return 'keyguard', None
    focus = re.search(rb'(?m)^\s*mCurrentFocus=([^\r\n]+)', raw)[1].strip()
    if re.fullmatch(rb'Window\{[a-f0-9]+ u0 (?:NotificationShade|StatusBar)\}', focus):
        return 'system_ui', None
    match = re.fullmatch(rb'Window\{([a-f0-9]+) u0 ([A-Za-z0-9_.]+)/([A-Za-z0-9_.$]+)\}', focus)
    if not match:
        return 'unknown_window', None
    component = _component(match[2], match[3])
    if component == _MAIN_COMPONENT:
        return 'app_main', (match[1], component)
    if component in _AVD_LAUNCHERS:
        return 'launcher', (match[1], component)
    if match[2] in (b'com.android.permissioncontroller', b'com.google.android.permissioncontroller',
                    b'com.android.packageinstaller'):
        return 'permission_ui', None
    if match[2] == b'com.android.systemui':
        return 'system_ui', None
    return ('app_other' if match[2] == PACKAGE.encode() else 'other_app'), None


def _confirmed_launcher(root, window):
    """The instrumentation task may finish on Home. Never cover a prompt or dismiss a lock."""
    _, component = window
    if component not in _AVD_LAUNCHERS or {n.get('package') for n in root.iter('node')} != {component[0].decode()}:
        return False
    try:
        raw = adb('shell', 'dumpsys', 'activity', 'activities', timeout=3)
    except (OSError, subprocess.SubprocessError):
        return False
    if len(raw) > 1_048_576 or re.findall(rb'\bmKeyguardShowing=(\S+)', raw) != [b'false']:
        return False
    if re.search(rb'\bm(?:AodShowing|KeyguardGoingAway)=true\b', raw):
        return False
    resumed = set(re.findall(rb'(?m)^[ \t]*(?:topResumedActivity=|mResumedActivity:)[ \t]*([^\r\n]+)', raw))
    if len(resumed) != 1:
        return False
    active = re.fullmatch(rb'ActivityRecord\{-?[a-f0-9]+ u0 ([A-Za-z0-9_.]+)/([A-Za-z0-9_.$]+) t\d+\}',
                          resumed.pop().strip())
    return bool(active and _component(active[1], active[2]) == component and _diagnostic_focus() == ('launcher', window))


def _start_diagnostic_home(*, restore=None):
    _require_diagnostic_avd()
    if restore is not None and not _confirmed_launcher(*restore):
        return
    result = adb('shell', 'am', 'start', '-W', '-n', PACKAGE + '/.MainActivity')
    if re.findall(rb'(?m)^Status:[ \t]*([^\r\n]*)', result) != [b'ok']:
        raise AssertionError('Diagnostic home launch not acknowledged')


def diagnostic_entry(root, width, height):
    """Return the app control or a finite observation and a safe scroll direction."""
    roots = root.findall('node')
    if not roots:
        return None, 'empty_root', None
    nodes = list(root.iter('node'))
    packages = {node.get('package') for node in nodes}
    if packages != {PACKAGE}:
        return None, 'foreign_root' if len(packages) == 1 else 'mixed_root', None
    labels = [node for node in nodes if 'Диагностический архив' in (node.get('text'), node.get('content-desc'))]
    if not labels:
        # Home places the archive before the account actions and VPN details.
        # A layout change can move the entry back above the current viewport.
        visible = {node.get('text') for node in nodes if node.get('visible-to-user') != 'false'}
        if visible & {'Вход в SYN443', 'Конфигурация VPN', 'Выйти и отвязать устройство',
                      'Привязать по приглашению или QR',
                      'Чат с администратором', 'Обновление приложения',
                      'Маршруты и диагностика', 'Скрыть диагностику',
                      'Модель маршрутизации для разработчиков', 'Скрыть модель маршрутизации'}:
            return None, 'past_entry', 'up'
        if visible & {'Secure Your Network', 'VPN включён', 'VPN выключен', 'Сообщить о проблеме'}:
            return None, 'before_entry', 'down'
        return None, 'unrecognized_screen', None

    parents = {child: parent for parent in root.iter('node') for child in parent}
    buttons = set()
    for label in labels:
        current, button = label, None
        while current is not None:
            if (current.get('package') != PACKAGE or current.get('enabled') == 'false'
                    or current.get('visible-to-user') == 'false'):
                return None, 'inactive', None
            if button is None and current.get('clickable') == 'true':
                button = current
            current = parents.get(current)
        if button is None or button.get('enabled') != 'true':
            return None, 'not_actionable', None
        buttons.add(button)
    if len(buttons) != 1:
        return None, 'ambiguous', None
    button, = buttons
    bounds = re.fullmatch(r'\[(-?[0-9]{1,6}),(-?[0-9]{1,6})\]\[(-?[0-9]{1,6}),(-?[0-9]{1,6})\]', button.get('bounds', ''))
    if not bounds:
        return None, 'invalid_bounds', None
    left, top, right, bottom = map(int, bounds.groups())
    minimum = max(8, min(width, height) // 32)
    if not (0 <= left < right <= width and right-left >= minimum and top < bottom and bottom-top <= height//3):
        return None, 'invalid_bounds', None
    if top < minimum or bottom-top < minimum and top < height//5:
        return None, 'clipped_top', 'up'
    if bottom > height-minimum or bottom-top < minimum and bottom > height*4//5:
        return None, 'clipped_bottom', 'down'
    if bottom-top < minimum:
        return None, 'too_small', None
    return button, 'visible', None


def tap_diagnostics_once(width, height):
    """Six observations as before. Never replay a tap, including a lost acknowledgement."""
    assert os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('SYN443_CI_AVD') == 'syn443-ci'
    assert width > 0 and height > 0
    _require_diagnostic_avd()
    previous = direction = None
    may_restore = True
    reversed_once = False
    observations = []
    for index in range(6):
        root = tree()
        button, state, move = diagnostic_entry(root, width, height)
        focus, window = _diagnostic_focus()
        if focus != 'app_main':
            previous = None
            observations.append(state + '/' + focus)
            if may_restore and focus == 'launcher' and index < 4:
                _start_diagnostic_home(restore=(root, window))
            may_restore = False
            continue
        observations.append(state)
        target = (window, button.get('bounds')) if button is not None else None
        if target is not None and target == previous:
            tap(button)
            return
        previous = target
        if move is None or index == 5:
            continue
        if direction and direction != move:
            if reversed_once:
                break
            reversed_once = True
        direction = move
        # Short gestures near an edge avoid flinging past the entry a second time.
        fine = reversed_once or state != 'before_entry'
        start, end = (height*3//5, height*2//5) if fine else (height*3//4, height//3)
        if move == 'up':
            start, end = end, start
        may_restore = False
        adb('shell','input','swipe',str(width//2),str(start),str(width//2),str(end),'320')
    raise AssertionError('Diagnostic entry not stable: ' + ','.join(observations))


def enrolled_diagnostic_window(fixture, proxy, generation):
    assert os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('SYN443_CI_AVD') == 'syn443-ci'
    assert fixture.diagnostic_enabled and fixture.diagnostic_plain_pulls > 0
    assert fixture.diagnostic_offers == fixture.diagnostic_uploads == fixture.telemetry_requests == 0
    vpn_before = call('status')
    session, = fixture.sessions.values()
    binding_before = session['deviceId'], session['generation']
    engine_before = pid(':engine')
    assert vpn_before['phase'] == 'Online' and vpn_before['desiredOn'] and engine_before

    dimensions = re.findall(r'(\d+)x(\d+)', adb('shell','wm','size').decode())
    assert dimensions, 'disposable emulator display dimensions unavailable'
    width, height = map(int, dimensions[-1])

    def nodes():
        return [node for node in tree().iter('node') if node.get('package') == PACKAGE and node.get('text')]

    def scroll(down):
        start, end = height*3//4, height//3
        if not down:
            start, end = end, start
        adb('shell','input','swipe',str(width//2),str(start),str(width//2),str(end),'320')

    def locate(label, *, down=True):
        for index in range(6):
            matches = [node for node in nodes() if node.get('text') == label]
            if matches:
                assert len(matches) == 1
                return matches[0]
            if index < 5:
                scroll(down)
        raise AssertionError('enrolled diagnostics control not visible: '+label)

    tap_diagnostics_once(width, height)
    tap(locate('Проверить запрос'))
    locate('Подтвердить согласие')
    assert fixture.diagnostic_offers == 1 and fixture.diagnostic_uploads == 0
    tap(locate('Подтвердить согласие'))
    locate('Подготовить отправку')
    assert fixture.diagnostic_uploads == 0 and fixture.diagnostic_receipt is None
    tap(locate('Подготовить отправку'))
    locate('Отправить счётчики')
    assert fixture.diagnostic_uploads == 0 and fixture.diagnostic_receipt is None

    labels = dict(zip(DIAGNOSTIC_COUNTER_KEYS, (
        'Состояние VPN', 'Восстановление', 'Смена и доступность сети', 'DNS',
        'Проверки транспорта', 'События движка', 'Ошибки движка',
    ), strict=True))
    preview = {}
    for index in range(5):
        for node in nodes():
            for key, label in labels.items():
                match = re.fullmatch(re.escape(label)+r': (\d{1,4})',node.get('text'))
                if match:
                    value = int(match[1])
                    assert preview.setdefault(key,value) == value, 'frozen preview changed'
        if set(preview) == set(labels):
            break
        if index < 4:
            scroll(False)
    assert set(preview) == set(labels) and sum(preview.values()) <= 4096
    assert fixture.diagnostic_uploads == 0
    tap(locate('Отправить счётчики'))
    locate('Доставка счётчиков подтверждена.',down=False)
    assert fixture.diagnostic_uploads == 1 and fixture.diagnostic_counters == preview
    assert fixture.diagnostic_receipt is not None and fixture.telemetry_requests == 0
    adb('shell','input','keyevent','KEYCODE_BACK')
    exchange_through_proxy(proxy)
    vpn_after = call('status')
    assert vpn_after['phase'] == 'Online' and vpn_after['desiredOn']
    assert vpn_after['generation'] == vpn_before['generation'] and pid(':engine') == engine_before
    assert vpn_after['policy']['activeRevision'] == vpn_before['policy']['activeRevision']
    assert call('auth-status')['generation'] == generation and fixture.registrations == 1
    session, = fixture.sessions.values()
    assert (session['deviceId'],session['generation']) == binding_before and fixture.diagnostic_uploads == 1


_CHAT_COMPONENT = (PACKAGE.encode(), b'io.syn443.android.chat.SupportActivity')


def _chat_surface():
    """No UI content is retained. An unrelated window is never a tap target."""
    raw = adb('shell', 'dumpsys', 'window', 'displays', timeout=5)
    focus = re.findall(rb'(?m)^\s*mCurrentFocus=([^\r\n]+)', raw)
    if len(focus) != 1 or re.search(rb'\bm(?:KeyguardShowing|AodShowing|KeyguardGoingAway)=true\b', raw):
        return None
    match = re.fullmatch(rb'Window\{[a-f0-9]+ u0 ([A-Za-z0-9_.]+)/([A-Za-z0-9_.$]+)\}', focus[0].strip())
    if not match:
        return None
    component = _component(match[1], match[2])
    if component in _AVD_LAUNCHERS:
        return 'home'
    return {_MAIN_COMPONENT: 'main', _CHAT_COMPONENT: 'chat'}.get(component)


def _show_chat():
    _require_diagnostic_avd()
    await_condition(lambda: _chat_surface() in ('main', 'chat'), 20)
    if _chat_surface() == 'chat':
        return
    width, height = map(int, re.findall(rb'(\d+)x(\d+)', adb('shell', 'wm', 'size'))[-1])
    for _ in range(9):
        root = tree()
        assert _chat_surface() == 'main' and {n.get('package') for n in root.iter('node')} == {PACKAGE}
        entries = [n for n in root.iter('node') if n.get('text') == 'Чат с администратором']
        if entries:
            node, = entries
            left, top, right, bottom = map(int, re.fullmatch(
                r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', node.get('bounds', '')).groups())
            if left < right <= width and 0 < top < bottom < height * 94 // 100:
                assert node.get('enabled') == 'true'
                tap(node)
                await_condition(lambda: _chat_surface() == 'chat', 20)
                return
        adb('shell', 'input', 'swipe', str(width//2), str(height*7//10),
            str(width//2), str(height*4//10), '420')
    raise AssertionError('Chat entry unavailable')


def _chat_received():
    if _chat_surface() != 'chat':
        return False
    labels = [n.get('text', '') for n in tree().iter('node') if n.get('package') == PACKAGE]
    return (labels.count('synthetic') == 1 and sum('Сохранить: fixture.bin' in s for s in labels) == 1
            and not set(labels).intersection(('Ожидает отправки', 'Проверить отправку',
                                              'Удалить попытку', 'Удалить локальную попытку')))


def _chat_wifi_observation(state, lost_epoch, progressed):
    """Return only fixed categories. A proxy write alone cannot attest client receipt."""
    if not committed_online(state, 1):
        return 'not_committed_online'
    epoch = state.get('networkEpoch')
    if type(epoch) is not int or epoch <= lost_epoch:
        return 'old_epoch'
    link = state.get('physicalLink')
    if not isinstance(link, dict) or link.get('transport') != 'WIFI':
        return 'no_wifi'
    if link.get('androidValidated') is not True:
        return 'unvalidated_wifi'
    if link.get('ipv4Address') is not True or link.get('ipv4Default') is not True:
        return 'incomplete_ipv4'
    if not progressed:
        return 'no_proxy_progress'
    health = state.get('internetChecks')
    if not isinstance(health, dict) or health.get('current') is not True:
        return 'no_current_check'
    age = health.get('ageMs')
    if type(age) is not int or not 0 <= age <= 30_000:  # PolicyCheckSnapshot.read
        return 'stale_check'
    batch = health.get('lastBatch')
    if (not isinstance(batch, dict) or batch.get('networkEpoch') != epoch or
            batch.get('intentGeneration') != state['generation'] or
            batch.get('activationGeneration') != state['policy']['activationGeneration']):
        return 'wrong_check_owner'
    checks = batch.get('checks')
    if not isinstance(checks, list) or not checks or not all(
            isinstance(check, dict) and check.get('outcome') == 'PASS' for check in checks):
        return 'check_not_passed'
    return 'ready'


def enrolled_chat_recovery(fixture, proxy, generation):
    """Keep the real TUN while an interrupted outbox transfer crosses background and Wi-Fi loss."""
    _require_diagnostic_avd()
    assert adb('shell', 'cmd', 'connectivity', 'airplane-mode').strip() == b'enabled'
    scenario = fixture.chat_recovery
    session, = fixture.sessions.values()
    device = session['deviceId']
    before = call('status')
    assert committed_online(before, 1) and before['physicalLink']['transport'] == 'WIFI'
    controller, engine = pid(':controller'), pid(':engine')
    assert controller and engine and before['desiredOn'] and not scenario.dropped.is_set()
    exchange_through_proxy(proxy)

    def same_vpn():
        state = call('status')
        assert state['desiredOn'] and state['generation'] == before['generation']
        assert state['configRevision'] == before['configRevision']
        assert state.get('heavyWallMs', []) == before.get('heavyWallMs', [])
        assert state['policy']['activationGeneration'] == before['policy']['activationGeneration']
        # A missing control reply can be polled. Multiple process owners are a
        # continuity failure even when the next pidof would find a single PID.
        try:
            assert pid(':engine') == engine and pid(':controller') == controller
        except ControlUnavailable:
            raise AssertionError('Chat Wi-Fi recovery failed: ambiguous_process_owner') from None
        return state

    _show_chat()
    assert scenario.dropped.wait(50), 'Chat did not start the queued upload'
    assert _chat_surface() == 'chat'
    adb('shell', 'input', 'keyevent', 'KEYCODE_HOME')
    await_condition(lambda: _chat_surface() == 'home', 20)
    # Count every chat request, including errors. The reverse ADB path stays
    # reachable for more than a normal foreground polling interval.
    baseline = scenario.requests
    assert baseline >= 4
    time.sleep(11)
    assert _chat_surface() == 'home' and scenario.requests == baseline
    adb('shell', 'svc', 'wifi', 'disable')
    try:
        await_condition(lambda: same_vpn()['phase'] == 'NoNetwork', 45)
        lost = same_vpn()
        assert lost['phase'] == 'NoNetwork' and lost['reason'] == 'network_unavailable'
        assert lost.get('physicalLink') is None and lost['networkEpoch'] > before['networkEpoch']
        assert not scenario.history.is_set()
        progress = proxy.progress
    finally:
        adb('shell', 'svc', 'wifi', 'enable')

    # Two consecutive status reads may attest the same current batch. Never
    # wait for another periodic probe or replay the application request.
    ready_epoch = None
    observation = 'unobserved'

    def recovered():
        nonlocal ready_epoch, observation
        previous = ready_epoch
        ready_epoch = None
        observation = 'control_unavailable'
        state = same_vpn()
        observation = _chat_wifi_observation(state, lost['networkEpoch'], proxy.progress > progress)
        if observation != 'ready':
            return False
        ready_epoch = state['networkEpoch']
        if ready_epoch != previous:
            observation = 'waiting_for_confirmation'
            return False
        return True

    def require_recovered(expected_epoch):
        try:
            state = same_vpn()
        except ControlUnavailable:
            raise AssertionError('Chat Wi-Fi recovery failed: control_unavailable') from None
        assert state.get('networkEpoch') == expected_epoch, 'Chat Wi-Fi recovery failed: epoch_changed'
        outcome = _chat_wifi_observation(state, lost['networkEpoch'], proxy.progress > progress)
        assert outcome == 'ready', 'Chat Wi-Fi recovery failed: ' + outcome

    try:
        await_condition(recovered, 90)
    except RecoveryTimeout:
        raise RecoveryTimeout('Chat Wi-Fi recovery timed out: ' + observation) from None
    exchange_through_proxy(proxy)
    require_recovered(ready_epoch)
    # adb reverse is independent of the radio. The fixture must remain offline
    # until after the VPN delivers fresh traffic over the new Wi-Fi network.
    assert _chat_surface() == 'home' and not scenario.history.is_set() and scenario.requests == baseline
    scenario.restore()
    adb('shell', 'am', 'start', '-W', '-a', 'android.intent.action.MAIN', '-c',
        'android.intent.category.LAUNCHER', '-f', '0x10200000', '-n', PACKAGE + '/.MainActivity')
    _show_chat()
    assert scenario.history.wait(120), 'Chat queue failed to recover automatically'
    await_condition(_chat_received, 30)
    scenario.verify()
    require_recovered(ready_epoch)
    assert fixture.registrations == 1 and call('auth-status')['generation'] == generation
    session, = fixture.sessions.values()
    assert session['deviceId'] == device
    exchange_through_proxy(proxy)
    assert _chat_surface() == 'chat'
    adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
    await_condition(lambda: _chat_surface() == 'main', 20)


def enrolled_support_status(fixture, proxy, generation):
    """Actual enrolled Off app screen -> Binder/controller -> signed TLS/DPoP round trip."""
    assert os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('SYN443_CI_AVD') == 'syn443-ci'
    scenario = fixture.support_status
    assert scenario is not None and scenario.offer_requests == scenario.result_requests == 0
    vpn_before = call('status')
    assert vpn_stopped() and vpn_before['phase'] == 'Off' and not vpn_before['desiredOn']
    assert not pid(':engine') and not fixture.activation_reports and fixture.telemetry_requests == 0
    session, = fixture.sessions.values()
    binding_before = session['deviceId'], session['generation']
    progress, probes = proxy.progress, proxy.route_probes
    _start_diagnostic_home()
    def requests(offers, results):
        assert fixture.support_status_requests == {OFFER_PATH: offers, RESULT_PATH: results}
    dimensions = re.findall(r'(\d+)x(\d+)', adb('shell','wm','size').decode())
    assert dimensions, 'disposable emulator display dimensions unavailable'
    width, height = map(int, dimensions[-1])

    def nodes():
        return [node for node in tree().iter('node') if node.get('package') == PACKAGE and node.get('text')]

    def scroll(down):
        start, end = height*3//4, height//3
        if not down:
            start, end = end, start
        adb('shell','input','swipe',str(width//2),str(start),str(width//2),str(end),'320')

    def locate(label, *, down=True):
        for index in range(6):
            matches = [node for node in nodes() if node.get('text') == label]
            if matches:
                assert len(matches) == 1
                return matches[0]
            if index < 5:
                scroll(down)
        raise AssertionError('enrolled status control not visible: '+label)

    tap_diagnostics_once(width, height)
    # Navigation and passive display must not look up or submit a command.
    button = locate('Проверить запрос статуса')
    requests(0, 0)
    assert scenario.offer_requests == scenario.result_requests == 0
    tap(button)
    button = locate('Просмотреть данные')
    assert scenario.offer_requests == 1 and scenario.result_requests == 0 and scenario.receipt is None
    requests(1, 0)
    tap(button)
    locate('Отправить статус')
    labels = {'VPN: выключен', 'Версия политики: неизвестно', 'Движок: остановлен', 'Тип сети: Wi-Fi'}
    preview = set()
    build = None
    for index in range(5):
        for node in nodes():
            text = node.get('text')
            if text in labels:
                preview.add(text)
            match = re.fullmatch(r'Версия сборки: ([0-9]{1,10})', text)
            if match:
                value = int(match[1])
                assert 1 <= value <= 2_100_000_000 and (build is None or build == value)
                build = value
        if preview == labels and build is not None:
            break
        if index < 4:
            scroll(False)
    assert preview == labels and build is not None
    assert scenario.result_requests == 0 and scenario.receipt is None
    requests(1, 0)
    tap(locate('Отправить статус'))
    locate('Доставка статуса подтверждена.', down=False)
    assert scenario.offer_requests == scenario.result_requests == 1 and scenario.receipt is not None
    requests(1, 1)
    assert scenario.snapshot == dict(build=build, phase='off', policyRevision=0,
                                     engineKnown=True, engineActive=False, network='wifi')
    # The server binds the original command/permit and the exact result hash.
    # Completion is shown only after the normal client has verified that receipt.
    locate('Проверить запрос статуса')
    assert scenario.offer_requests == scenario.result_requests == 1
    requests(1, 1)
    adb('shell','input','keyevent','KEYCODE_BACK')
    vpn_after = call('status')
    assert vpn_stopped() and vpn_after['phase'] == 'Off' and not vpn_after['desiredOn'] and not pid(':engine')
    assert vpn_after['generation'] == vpn_before['generation']
    assert not fixture.activation_reports and fixture.telemetry_requests == 0
    assert proxy.progress == progress and proxy.route_probes == probes
    assert call('auth-status')['generation'] == generation and fixture.registrations == 1
    session, = fixture.sessions.values()
    assert (session['deviceId'], session['generation']) == binding_before


def enrolled_support_reconnect(fixture, proxy, generation):
    """Normal Off Diagnostics: passive dismissal, explicit relookup and one signed acknowledgement."""
    assert os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('SYN443_CI_AVD') == 'syn443-ci'
    scenario = fixture.support_reconnect
    assert scenario is not None and scenario.offer_requests == scenario.result_requests == 0
    vpn_before = call('status')
    assert vpn_stopped() and vpn_before['phase'] == 'Off' and not vpn_before['desiredOn']
    assert not pid(':engine') and not fixture.activation_reports and fixture.telemetry_requests == 0
    session, = fixture.sessions.values()
    session_before = dict(session)
    progress, probes = proxy.progress, proxy.route_probes
    _start_diagnostic_home()
    dimensions = re.findall(r'(\d+)x(\d+)', adb('shell','wm','size').decode())
    assert dimensions, 'disposable emulator display dimensions unavailable'
    width, height = map(int, dimensions[-1])

    def requests(offers, results):
        assert fixture.support_reconnect_requests == {RECONNECT_OFFER_PATH: offers, RECONNECT_RESULT_PATH: results}
        assert scenario.offer_requests == offers and scenario.result_requests == results
        assert not any(fixture.support_status_requests.values())
        assert vpn_stopped() and call('status')['generation'] == vpn_before['generation']
        assert not fixture.activation_reports and fixture.telemetry_requests == 0
        assert proxy.progress == progress and proxy.route_probes == probes

    def nodes():
        return [node for node in tree().iter('node') if node.get('package') == PACKAGE and node.get('text')]

    def locate(label):
        for index in range(6):
            matches = [node for node in nodes() if node.get('text') == label]
            if matches:
                assert len(matches) == 1
                return matches[0]
            if index < 5:
                adb('shell','input','swipe',str(width//2),str(height*3//4),str(width//2),str(height//3),'320')
        raise AssertionError('enrolled reconnect control not visible: '+label)

    tap_diagnostics_once(width, height)
    button = locate('Проверить предложения')
    requests(0, 0)
    tap(button)
    locate('Предложение поддержки')
    locate('Понятно')
    locate('Отклонить')
    requests(1, 0)
    assert scenario.receipt is None and scenario.original_result is None
    original_offer = dict(scenario.command), scenario.permit
    assert any('Используйте обычную кнопку VPN в приложении.' in node.get('text') for node in nodes())

    # A passive Back retires only the local foreground owner, without sending
    # an explicit dismissed disposition or changing the server's original offer.
    adb('shell','input','keyevent','KEYCODE_BACK')
    assert not any(node.get('text') == 'Предложение поддержки' for node in nodes())
    button = locate('Проверить предложения')
    requests(1, 0)
    assert scenario.receipt is None and vpn_stopped()
    tap(button)
    locate('Предложение поддержки')
    button = locate('Понятно')
    requests(2, 0)
    assert (scenario.command, scenario.permit) == original_offer and scenario.receipt is None
    tap(button)
    locate('Ответ доставлен.')
    assert not any(node.get('text') == 'Предложение поддержки' for node in nodes())
    locate('Проверить предложения')
    requests(2, 1)
    assert scenario.receipt is not None and scenario.receipt['state'] == 'acknowledged'
    adb('shell','input','keyevent','KEYCODE_BACK')
    vpn_after = call('status')
    assert vpn_stopped() and vpn_after['phase'] == 'Off' and not vpn_after['desiredOn'] and not pid(':engine')
    assert vpn_after['generation'] == vpn_before['generation']
    assert vpn_after.get('policy',{}).get('activeRevision',0) == vpn_before.get('policy',{}).get('activeRevision',0)
    assert not fixture.activation_reports and fixture.telemetry_requests == 0
    assert proxy.progress == progress and proxy.route_probes == probes
    assert call('auth-status')['generation'] == generation and fixture.registrations == 1
    session, = fixture.sessions.values()
    assert session == session_before
    requests(2, 1)


def failure_summary():
    state=call('status');auth=call('auth-status');policy=state.get('policy',{})
    phases={'unmanaged','unavailable','blocked','prepared','applying','committed','degraded','rolled_back','rejected','released'}
    safe_policy={'phase':policy.get('phase') if policy.get('phase') in phases else 'unknown'}
    reasons = ('native_configuration_rejected', 'native_activation_failed', 'activation_deadline',
               'candidate_expired_or_revoked', 'required_route_failed', 'activation_failed',
               'release_checks_failed')
    if policy.get('reason') in reasons:
        safe_policy['reason'] = policy['reason']
    for name in ('activeRevision','lastKnownGoodRevision','candidateRevision','activationGeneration','maxRevision'):
        value=policy.get(name)
        if type(value) is int and 0<=value<=9007199254740991:safe_policy[name]=value
    def observed_bool(key):
        value=state.get(key)
        return value if type(value) is bool else None
    return {'desiredOn':observed_bool('desiredOn'),'engineActive':observed_bool('engineActive'),
        'engineStateKnown':observed_bool('engineStateKnown'),'offPhase':state.get('phase')=='Off',
        'intentGeneration':state.get('generation') if type(state.get('generation')) is int else None,
        'policy':safe_policy,'authBusy':auth.get('busy') is True,
        'telemetryAvailable':auth.get('telemetryAvailable') is True,'telemetryConsent':auth.get('telemetryEnabled') is True,
        'controllerPresent':bool(pid(':controller')),'nativePresent':bool(pid(':engine'))}

def main():
    args=sys.argv[1:]
    online_receipt=online_upgrade_fixture() if args == ['--online-upgrade'] else None
    assert adb('shell','getprop','ro.hardware').decode().strip() in ('ranchu','goldfish'),'Emulator only'
    assert PACKAGE+'.test/io.syn443.android.EnrollmentDriver' in adb('shell','pm','list','instrumentation').decode(),'Test APK enrollment driver is not installed'
    if args == ['--prepare-wifi']:
        prepare_emulator_wifi()
        return
    suite=ET.Element('testsuite',name='SYN443 enrolled native VPN')
    if args not in ([], ['--system-installer'], ['--historical'], ['--root-rotation'], ['--compatibility-rollback'], ['--online-upgrade']):
        raise ValueError('Unexpected enrollment scenario')
    installer_only=args==['--system-installer']
    compatibility_rollback=args==['--compatibility-rollback']
    historical=args==['--historical'] or compatibility_rollback
    root_rotation=args==['--root-rotation']
    out=(Path(os.environ['RUNNER_TEMP'])/'syn443-installer-private'/'result.xml' if installer_only
         else ROOT/'app/build/outputs/androidTest-results/external/TEST-enrolled-vpn.xml')
    if historical:
        out=upgrade_directory(historical=True)/'result.xml'
    if root_rotation:
        out=upgrade_directory(root_rotation=True)/'result.xml'
    if online_receipt is not None:
        out=upgrade_directory()/'online-upgrade.xml'
    proxy=Server(('127.0.0.1',0),EnrolledRouteProxy);threading.Thread(target=proxy.serve_forever,daemon=True).start()
    proxy.ssh_ok=True;proxy.delay=0;proxy.health_ok=True;proxy.route_probes=0
    port=proxy.server_address[1];adb('reverse','tcp:'+str(port),'tcp:'+str(port))
    config={'outbounds':[{'type':'http','tag':'enrolled-proxy','server':'127.0.0.1','server_port':port}], 'route':{'final':'enrolled-proxy'}}
    fixture=None
    def close_fixture():
        nonlocal fixture
        if fixture:
            adb('reverse','--remove','tcp:'+str(fixture.server.server_port));fixture.close();fixture=None
    def setup(pending=False, telemetry=None, installer=False, wifi_required=False, diagnostic=False, support_status=False,
              support_reconnect=False, single_tap=False, check_imports=False, chat_recovery=False):
        nonlocal fixture
        device=None
        if installer:
            if os.environ.get('GITHUB_ACTIONS')!='true' or adb('emu','avd','name').splitlines()!=[b'syn443-ci', b'OK']:
                raise ValueError('Disposable installer emulator required')
            from enrollment_fixture import decode
            directory=upgrade_directory(True)
            envelope=(directory/'syn443-update.txt').read_text(encoding='ascii')
            device=json.loads(decode(envelope.split('.')[1]))['scope']['deviceId']
            assert b'Success' in adb('install','-r',str(directory/'installer-base.apk'),timeout=120).splitlines()
        logout(fresh_install=historical or installer or root_rotation or online_receipt is not None)
        close_fixture();call('policy-test-reset');call('test-reset')
        if telemetry or wifi_required:
            prepare_emulator_wifi()
        if check_imports:
            verify_unmanaged_imports(config)
        else:
            call('import',base64.b64encode(json.dumps(config,separators=(',',':')).encode()).decode())
        call('test-health','synthetic-http');proxy.allowed=True
        # Keep the assignment valid for the first periodic job while the access token rotates.
        # The failover fixture reuses one immutable signed revision across
        # activation, measured recovery, the IPv6 receipt and four subsequent
        # rejection trials. Their individual deadlines can exceed ten minutes.
        policy_ttl = 3600 if telemetry == 'stopped' else (1200 if single_tap else 600)
        fixture = Fixture(config, assigned_device=device, policy_ttl_seconds=policy_ttl)
        fixture_port=fixture.server.server_port
        fixture.telemetry_enabled=telemetry is not None
        fixture.telemetry_outage = telemetry == 'pressure'
        fixture.exercise_issuer_renewal = telemetry == 'pressure'
        fixture.diagnostic_enabled=diagnostic
        if chat_recovery:
            _require_diagnostic_avd()
            fixture.chat_recovery = ChatRecoveryScenario()
        if support_status:
            fixture.support_status=SupportStatusScenario(fixture.publisher)
        if support_reconnect:
            fixture.support_reconnect=SupportReconnectScenario(fixture.publisher)
        fixture.pending_policy_requests=1 if pending else 0
        adb('reverse','tcp:'+str(fixture_port),'tcp:'+str(fixture_port))
        data=json.dumps(fixture.bootstrap(),separators=(',',':')).encode()
        subprocess.run(['adb','-e','shell','-T','run-as',PACKAGE,'dd','of=no_backup/operator-identity.json'],input=data,capture_output=True,check=True,timeout=15)
        call('auth-bootstrap-file');await_condition(lambda:call('auth-status').get('configured') and not call('auth-status').get('busy'),20)
        before=proxy.progress
        driver=subprocess.run(['adb','-e','shell','am','instrument','-w','-e','fixturePort',str(fixture_port),'-e','fixtureCa',fixture.ca,
            *(['-e','fixtureChat','recovery'] if chat_recovery else []),
            *(['-e','fixtureTelemetry',telemetry if telemetry in ('stopped', 'pressure') else 'true'] if telemetry else []),
            PACKAGE+'.test/io.syn443.android.EnrollmentDriver'],capture_output=True,timeout=(150 if telemetry=='stopped' else 75) + (60 if telemetry else 0))
        result=driver.stdout.decode()
        if driver.returncode or 'synthetic_enrollment_verified' not in result or 'INSTRUMENTATION_CODE: -1' not in result:
            stage=re.search(r'INSTRUMENTATION_RESULT: stage=([a-z_]{1,40})',result)
            state=call('auth-status');safe={k:v for k,v in state.items() if k in ('phase','reason') and isinstance(v,str) and re.fullmatch('[A-Z_]{0,64}',v)}
            raise AssertionError('Synthetic enrollment failed at '+(stage[1] if stage else 'driver_launch')+' '+json.dumps(safe))
        assert fixture.registrations==1 and not call('status')['desiredOn']
        if support_status or support_reconnect:
            await_condition(vpn_stopped)
            return result
        if telemetry=='stopped':
            assert proxy.progress>before
            await_condition(vpn_stopped)
            return result
        if diagnostic:
            _start_diagnostic_home()
        else:
            adb('shell','am','start','-W','-n',PACKAGE+'/.MainActivity')
        before=proxy.progress
        if single_tap:
            tap_connect_once()
        else:
            call('connect')
        await_condition(lambda:call('status').get('phase')=='Online' and call('status').get('policy',{}).get('phase')=='committed' and proxy.progress>before)
        return result
    names=['enrolledPendingAssignmentRetriesWhileVisible','enrolledSignedAssignmentStartsRealTun','enrolledControllerDeathRecoversAuthorizedCache',
           'enrolledCandidateRegressionRollsBack','enrolledRevocationStopsNativeWithoutLocalFallback',
           'enrolledLogoutRetiresFrozenNativeBeforeAcknowledging',
           'enrolledAssignedRoutesCommitWithOptionalFailure',
           'enrolledRequiredRouteFailureCannotCommitThroughHealthyInternet',
           'enrolledStopFencesPendingCandidateRouteSuccess','enrolledStoppedTelemetryUsesScheduledWorkWithoutRevivingVpn',
           'enrolledRejectedUpdatesRetainAuthorizedTunnel', 'enrolledNegotiatedFailoverAutonomouslySwitchesWorkingTun',
           'enrolledOperatorModeKeepsTrafficOnTheObservedWiFiPath', 'enrolledManagementOutageRetainsTunnelThroughControllerDeath',
           'enrolledVersionUpgradeRetainsBindingPolicyAndRealTun','enrolledDiagnosticWindowSendsFrozenCountersOnce',
           'enrolledSupportStatusRequiresPreviewThenSendsOneCorrelatedReceipt',
           'enrolledReconnectSuggestionDismissesPassivelyThenAcknowledgesOnceWhileOff',
           'enrolledChatRestoresMissingPartAcrossWifiLossWithoutRestartingVpn']
    if installer_only:
        names=['enrolledSystemInstallerCancelKeepsBoundPolicy']
    elif compatibility_rollback:
        names=['enrolledSameVersionRollbackKeepsOriginalBindingAndClassicPayload']
    elif historical:
        names=['enrolledHistoricalUpgradeKeepsOriginalBindingAndPayload']
    elif root_rotation:
        names=['enrolledApkRootRotationRetainsBindingAndRejectsRetiredInvitation']
    elif online_receipt is not None:
        names=['enrolledOnlineUpgradePreservesIntentBindingAndSingleOwner']
    def observed_report(revision,outcome,selected):
        return any(r['policyRevision']==revision and r['outcome']==outcome and r['activePolicyRevision']==selected
                   for r in list(fixture.activation_reports.values()))
    try:
        for name in names:
            case=ET.SubElement(suite,'testcase',classname='io.syn443.android.EnrolledVpn',name=name)
            try:
                telemetry_modes={'enrolledManagementOutageRetainsTunnelThroughControllerDeath':'pressure',
                                 'enrolledCandidateRegressionRollsBack':'foreground',
                                 'enrolledStoppedTelemetryUsesScheduledWorkWithoutRevivingVpn':'stopped'}
                driver_result=setup(name=='enrolledPendingAssignmentRetriesWhileVisible',
                                    telemetry=telemetry_modes.get(name), installer=installer_only,
                                    check_imports=name=='enrolledSignedAssignmentStartsRealTun',
                                    single_tap=name=='enrolledNegotiatedFailoverAutonomouslySwitchesWorkingTun',
                                    chat_recovery=name=='enrolledChatRestoresMissingPartAcrossWifiLossWithoutRestartingVpn',
                                    wifi_required=name in ('enrolledOperatorModeKeepsTrafficOnTheObservedWiFiPath',
                                        'enrolledChatRestoresMissingPartAcrossWifiLossWithoutRestartingVpn',
                                        'enrolledSignedAssignmentStartsRealTun','enrolledDiagnosticWindowSendsFrozenCountersOnce',
                                        'enrolledSupportStatusRequiresPreviewThenSendsOneCorrelatedReceipt',
                                        'enrolledReconnectSuggestionDismissesPassivelyThenAcknowledgesOnceWhileOff'),
                                    diagnostic=name=='enrolledDiagnosticWindowSendsFrozenCountersOnce',
                                    support_status=name=='enrolledSupportStatusRequiresPreviewThenSendsOneCorrelatedReceipt',
                                    support_reconnect=name=='enrolledReconnectSuggestionDismissesPassivelyThenAcknowledgesOnceWhileOff')
                before=proxy.progress;generation=call('auth-status')['generation']
                if name=='enrolledPendingAssignmentRetriesWhileVisible':
                    assert fixture.policy_requests>=2 and fixture.registrations==1
                    assert call('status')['policy']['activeRevision']==1
                elif name=='enrolledSignedAssignmentStartsRealTun':
                    assert call('status')['policy']['activeRevision']==1 and fixture.policy_requests>=1
                    await_condition(lambda:observed_report(1,'committed',1),45)
                    exchange_through_proxy(proxy)
                    verify_enrolled_write_lock(config, active=True)
                    call('disconnect');await_condition(vpn_stopped)
                    verify_enrolled_write_lock(config)
                    measure_known_starts(proxy,fixture,generation)
                elif name=='enrolledManagementOutageRetainsTunnelThroughControllerDeath':
                    # No telemetry acknowledgements, including while the API/IdP listener
                    # is up. Require a real full batch before cutting the shared path.
                    assert fixture.telemetry_outage
                    await_condition(lambda: bool(fixture.rejected_batch_sizes), 90)
                    assert fixture.rejected_batch_sizes[0] == 32 and not fixture.telemetry_receipts
                    enrolled_management_outage(fixture, proxy, generation)
                    verify_outage_queue(fixture)
                elif name=='enrolledDiagnosticWindowSendsFrozenCountersOnce':
                    enrolled_diagnostic_window(fixture, proxy, generation)
                elif name=='enrolledChatRestoresMissingPartAcrossWifiLossWithoutRestartingVpn':
                    enrolled_chat_recovery(fixture, proxy, generation)
                elif name=='enrolledSupportStatusRequiresPreviewThenSendsOneCorrelatedReceipt':
                    enrolled_support_status(fixture, proxy, generation)
                elif name=='enrolledReconnectSuggestionDismissesPassivelyThenAcknowledgesOnceWhileOff':
                    enrolled_support_reconnect(fixture, proxy, generation)
                elif name=='enrolledControllerDeathRecoversAuthorizedCache':
                    old_controller=pid(':controller');old_engine=pid(':engine');assert old_controller and old_engine
                    fixture.policy_status=503;call('fault-controller')
                    await_condition(lambda:bool(pid(':controller')) and pid(':controller')!=old_controller and bool(pid(':engine')) and pid(':engine')!=old_engine)
                    before=proxy.progress
                    await_condition(lambda:call('auth-status').get('generation')==generation and call('status').get('phase')=='Online' and proxy.progress>before)
                    assert fixture.registrations==1
                elif name=='enrolledNegotiatedFailoverAutonomouslySwitchesWorkingTun':
                    signed_program_failover(fixture, proxy, generation, case)
                elif name=='enrolledOperatorModeKeepsTrafficOnTheObservedWiFiPath':
                    enrolled_operator_mode(fixture)
                elif name=='enrolledRejectedUpdatesRetainAuthorizedTunnel':
                    check_rejected_policies(fixture, proxy, generation)
                elif name=='enrolledCandidateRegressionRollsBack':
                    try:
                        await_condition(lambda:bool(fixture.telemetry_receipts),330)
                    except Exception:
                        # Synthetic-only flags and counters; no network, identity or event data.
                        print('First telemetry receipt observation:', {
                            'eligibleWifiAtConsent':'telemetry_wifi_eligible=true' in driver_result,
                            'httpRequests':fixture.telemetry_requests,'acknowledged':len(fixture.telemetry_receipts)},flush=True)
                        raise
                    first_received=fixture.telemetry_receipts[0][0]
                    assert all(('policy','rolled_back') not in events for _,events in fixture.telemetry_receipts)
                    broken=copy.deepcopy(config);broken['outbounds'][0]['server_port']=1;fixture.config=broken;fixture.revision=2
                    call('policy-refresh')
                    await_condition(lambda:call('status').get('policy',{}).get('phase')=='rolled_back' and call('status').get('phase')=='Online' and proxy.progress>before)
                    assert call('status')['policy']['activeRevision']==1
                    await_condition(lambda:observed_report(2,'rolled_back',1),45)
                    await_condition(lambda:any(('policy','rolled_back') in events for _,events in fixture.telemetry_receipts),180)
                    received=next(at for at,events in fixture.telemetry_receipts if ('policy','rolled_back') in events)
                    assert 0<received-first_received<300, 'critical rollback missed the regular upload interval'
                    assert fixture.registrations==1 and call('auth-status')['generation']==generation
                    assert call('status')['phase']=='Online' and proxy.progress>before
                elif name in ('enrolledAssignedRoutesCommitWithOptionalFailure','enrolledRequiredRouteFailureCannotCommitThroughHealthyInternet','enrolledStopFencesPendingCandidateRouteSuccess'):
                    changed=copy.deepcopy(config)
                    changed['outbounds'].append({'type':'http','tag':'unavailable-route','server':'127.0.0.1','server_port':1})
                    changed['route_checks']=[{'outbound':'enrolled-proxy','required':True,'checks':[{'method':'ssh_banner','target':'192.0.2.9:22'}]},
                        {'outbound':'unavailable-route','required':False,'checks':[{'method':'tcp','target':'192.0.2.9:22'}]}]
                    original=pid(':engine');probes=proxy.route_probes
                    if name=='enrolledRequiredRouteFailureCannotCommitThroughHealthyInternet':
                        changed['route_checks'][1]['required']=True;fixture.allow_degraded=True
                    if name=='enrolledStopFencesPendingCandidateRouteSuccess':proxy.delay=4
                    fixture.config=changed;fixture.revision=2;call('policy-refresh')
                    if name=='enrolledAssignedRoutesCommitWithOptionalFailure':
                        await_condition(lambda:call('status').get('policy',{}).get('activeRevision')==2 and call('status')['policy']['phase']=='committed' and call('status')['phase']=='Online',90)
                        rows=call('routes-status')['routes']
                        assert rows[0]['state']=='working' and rows[1]['state']=='failed' and proxy.route_probes>probes
                        assert pid(':engine')!=original and proxy.progress>before
                    elif name=='enrolledRequiredRouteFailureCannotCommitThroughHealthyInternet':
                        await_condition(lambda:call('status')['policy']['phase']=='rolled_back' and call('status')['phase']=='Online',90)
                        assert call('status')['policy']['activeRevision']==1 and call('status')['policy']['reason']=='required_route_failed'
                        assert proxy.progress>before
                    else:
                        await_condition(lambda:call('status')['policy']['phase']=='applying' and proxy.route_probes>probes,60)
                        call('disconnect');await_condition(vpn_stopped);generation_after=call('status')['generation'];time.sleep(5)
                        state=call('status')
                        assert not state['desiredOn'] and state['generation']==generation_after and vpn_stopped()
                        # A trial permit authorizes only the candidate; the previous active
                        # envelope is intentionally not reported as a usable current permit.
                        assert state['policy']['phase'] in ('applying','rolled_back')
                        assert state['policy'].get('activeRevision') in (None,1)
                        # Prove the durable pointer survived, rather than mistaking an
                        # unavailable runtime-view field for a committed revision.
                        fixture.policy_status=503;controller=pid(':controller');call('fault-controller')
                        await_condition(lambda:stopped_rollback_recovered(controller,generation_after),45)
                        assert call('status')['generation']==generation_after and not call('status')['desiredOn'] and vpn_stopped()
                    proxy.delay=0
                elif name=='enrolledStoppedTelemetryUsesScheduledWorkWithoutRevivingVpn':
                    job=re.search(r'(?m)^INSTRUMENTATION_RESULT: job=([0-9]{1,10})\s*$',driver_result)
                    namespace=re.search(r'(?m)^INSTRUMENTATION_RESULT: namespace=([A-Za-z0-9_.-]{0,80})\r?$',driver_result)
                    until_eligible=re.search(r'(?m)^INSTRUMENTATION_RESULT: untilEligibleMs=([0-9]{1,6})\s*$',driver_result)
                    assert job and namespace and until_eligible and 0<int(until_eligible[1])<=900_000
                    remaining_ms=int(until_eligible[1])
                    due=time.monotonic()+remaining_ms/1000
                    deadline_ms=int(time.time()*1000)+remaining_ms
                    signed_policy,=fixture.envelopes.values()
                    policy=json.loads(decode(signed_policy.split('.')[1]))
                    session,=fixture.sessions.values()
                    assert session['accessUntilMs'] < deadline_ms
                    assert policy['offlineUntilMs'] > deadline_ms+120_000, 'assignment expires before worker acceptance'
                    await_condition(vpn_stopped)
                    stopped=call('status')['generation']
                    assert not fixture.telemetry_receipts
                    adb('shell','input','keyevent','KEYCODE_HOME')
                    old=pid(':controller');assert old
                    call('fault-controller')
                    await_condition(lambda:pid(':controller')!=old,30)
                    cmd=['shell','cmd','jobscheduler','run','-f','-u','0']
                    if namespace[1]:cmd+=['-n',namespace[1]]
                    # JobScheduler can launch a service early, but WorkManager independently
                    # checks the first eligible wall-clock time for periodic work. Preserve the
                    # entire production interval, including session token refresh while stopped.
                    def received_off():
                        return any(('vpn','off') in events for _,events in fixture.telemetry_receipts)
                    print('Waiting for the first eligible periodic telemetry upload',flush=True)
                    while not received_off() and time.monotonic()<due:
                        time.sleep(min(5,max(0,due-time.monotonic())))
                    if not received_off():
                        adb(*cmd,PACKAGE,job[1])
                    try:
                        await_condition(received_off,120)
                    except Exception:
                        # Expose only receiver counts, never credentials, device IDs or events.
                        print('Stopped telemetry observation:', {
                            'registrations': fixture.registrations, 'policyRequests': fixture.policy_requests,
                            'sessionRefreshed': any(s['generation']>0 for s in fixture.sessions.values()),
                            'batches': len(fixture.telemetry_receipts)}, flush=True)
                        raise
                    assert len(fixture.sessions)==1 and next(iter(fixture.sessions.values()))['generation']>0
                    assert vpn_stopped() and call('status')['generation']==stopped
                    assert fixture.registrations==1 and call('auth-status')['generation']==generation
                elif name=='enrolledOnlineUpgradePreservesIntentBindingAndSingleOwner':
                    (expected_binding,) = [(thumb, s['deviceId']) for thumb, s in fixture.sessions.copy().items()]
                    check_online_upgrade(fixture, proxy, generation, online_receipt)
                    check_enrolled_force_stop(fixture, proxy, generation, expected_binding)
                elif name in ('enrolledVersionUpgradeRetainsBindingPolicyAndRealTun','enrolledSystemInstallerCancelKeepsBoundPolicy','enrolledHistoricalUpgradeKeepsOriginalBindingAndPayload',
                              'enrolledApkRootRotationRetainsBindingAndRejectsRetiredInvitation','enrolledSameVersionRollbackKeepsOriginalBindingAndClassicPayload'):
                    check_enrolled_upgrade(fixture, proxy, generation, system_installer=installer_only, historical=historical,
                                           root_rotation=root_rotation, compatibility_rollback=compatibility_rollback)
                elif name=='enrolledRevocationStopsNativeWithoutLocalFallback':
                    fixture.policy_status=403;call('policy-refresh')
                    await_condition(lambda:call('auth-status').get('phase')=='NEEDS_REAUTH' and
                                    not pid(':engine') and call('status').get('engineActive') is False)
                    assert call('status')['desiredOn'] and call('status')['policy']['managed']
                    observed=proxy.progress;time.sleep(2);assert proxy.progress==observed
                else:
                    call('fault-hang');logout()
                    assert not fixture.sessions and vpn_stopped()
                    entries=adb('shell','run-as',PACKAGE,'ls','no_backup/login/device-login-v1').decode().split()
                    assert entries==['intent.json']
                print(name+': passed',flush=True)
            except Exception:
                try:print('Enrolled failure state: '+json.dumps(failure_summary()),flush=True)
                except Exception:print('Enrolled failure state unavailable',flush=True)
                ET.SubElement(case,'failure',message='enrolled native VPN acceptance failed')
                raise
            finally:
                proxy.delay=0
                logout()
    finally:
        try:logout()
        finally:
            close_fixture();adb('reverse','--remove','tcp:'+str(port));proxy.shutdown();proxy.server_close()
            suite.set('tests',str(len(suite)));suite.set('failures',str(sum(c.find('failure') is not None for c in suite)))
            suite.set('errors','0');suite.set('skipped','0');out.parent.mkdir(parents=True,exist_ok=True);ET.ElementTree(suite).write(out,encoding='utf-8',xml_declaration=True)

if __name__=='__main__':main()
