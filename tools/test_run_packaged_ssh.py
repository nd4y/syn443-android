"""Only closed, paired Android and loopback receipts admit the packaged SSH result."""
import base64
from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import run_packaged_ssh as fixture


def pin(byte):
    # Synthetic SSH wire shape. This is not a private key or an authentication input.
    return base64.b64encode(fixture.KEY_PREFIX + byte * 32)


FIRST = pin(b"1")
OTHER = pin(b"2")
READY = b"READY 12345 " + FIRST + b" " + OTHER + b"\n"
RECEIPT = b"INSTRUMENTATION_RESULT: packagedSsh=passed-51823\nINSTRUMENTATION_CODE: -1"
DONE = b"PASS 51823\n"
OFF = dict(desiredOn=False, generation=0, engineStateKnown=True, engineActive=False)


class PackagedSshTest(unittest.TestCase):
    def test_each_required_api_uses_new_install_and_pinned_fixture(self):
        fixture.source_pins()
        ci = (fixture.ROOT / ".github" / "workflows" / "ci.yml").read_text()
        matrix = ci.split("\n  emulator:", 1)[1]
        self.assertIn("api: [29, 35, '37.0']", matrix)
        self.assertIn("SYN443_SSH_MATRIX_API: ${{ matrix.api }}", matrix)
        prep = "run: python3 tools/run_packaged_ssh.py prepare"
        self.assertEqual(ci.count(prep), 1)
        actions = matrix.split("uses: actions/setup-go@", 1)[1].split(prep, 1)[0]
        self.assertNotIn("if:", actions)
        self.assertIn("Build the loopback SSH peer for the packaged client", actions)
        self.assertIn("if: matrix.api == 35\n        run: python3 tools/run_ac27_conflict_fixture.py prepare", matrix)
        shell = (fixture.ROOT / "tools" / "run_emulator_tests.sh").read_text()
        invocation = "python3 tools/run_packaged_ssh.py run || result=1"
        self.assertEqual(shell.count(invocation), 1)
        self.assertIn('install_fresh_vpn_fixture\n' + invocation +
                      '\ninstall_fresh_vpn_fixture\nif [ "$emulator_sdk" = 35 ]; then\n', shell)
        self.assertLess(shell.index(invocation), shell.index("python3 tools/run_ac27_conflict_fixture.py run"))

    def test_standalone_peer_checks_must_pass_before_pinning_a_binary(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(fixture.subprocess, "run") as run:
            base = Path(directory)
            run.side_effect = [None, subprocess.CalledProcessError(1, ["go", "test"])]
            with self.assertRaises(subprocess.CalledProcessError):
                fixture.build(base)
            self.assertEqual([call.args[0] for call in run.call_args_list], [
                ["go", "vet", "-mod=readonly", "./..."],
                ["go", "test", "-mod=readonly", "-count=1", "./..."],
            ])
            for call in run.call_args_list:
                self.assertEqual(fixture.MODULE, call.kwargs["cwd"])
                self.assertTrue(call.kwargs["check"])
                self.assertEqual("off", call.kwargs["env"]["GOWORK"])
            self.assertEqual([], list(base.iterdir()))

    def test_exact_emulator_command_carries_only_port_and_public_keys(self):
        self.assertEqual(fixture.launch_args(READY), ("shell", "am", "instrument", "-w",
                         "-e", "packagedSshPort", "12345", "-e", "packagedSshHost", FIRST.decode(),
                         "-e", "packagedSshOther", OTHER.decode(), fixture.DRIVER))
        for bad in (READY.replace(FIRST, OTHER), READY.replace(OTHER, pin(b"\x00")),
                    READY.replace(FIRST, b"A"*68), READY.replace(FIRST, b"A"*67 + b";"),
                    READY.replace(OTHER, OTHER + b" "), READY.replace(b"12345", b"65536"),
                    READY.replace(b"12345", b"0999"), READY.replace(b"12345", b"1023"),
                    READY.replace(b"12345", b"80"), READY + READY, READY.strip(), READY + DONE):
            with self.subTest(length=len(bad)), self.assertRaises(fixture.FixtureError):
                fixture.launch_args(bad)

    def test_completion_must_match_the_unique_channel(self):
        stream = b"INSTRUMENTATION_RESULT: stream=\n"
        for good in (RECEIPT, RECEIPT.replace(b"\n", b"\r\n"),
                     stream + RECEIPT, RECEIPT.replace(b"\n", b"\n" + stream)):
            fixture.verify_receipts(good, DONE)
        for bad in (b"", RECEIPT + RECEIPT, RECEIPT + b"\n" + stream, RECEIPT + b"\nerror",
                    stream + stream + RECEIPT, RECEIPT.replace(b"51823", b"51824"),
                    RECEIPT.replace(b"passed", b"failed"), RECEIPT[:-2] + b"0",
                    RECEIPT.replace(b"-1", b"1"), RECEIPT + b"\n" * 4097):
            with self.assertRaises(fixture.FixtureError):
                fixture.verify_receipts(bad, DONE)
        for host in (b"", DONE.rstrip(), DONE + DONE, DONE + b"extra", READY, b"PASS 51824\n"):
            with self.assertRaises(fixture.FixtureError):
                fixture.verify_receipts(RECEIPT, host)
        for port in (b"06553", b"1023", b"65536"):
            with self.assertRaises(fixture.FixtureError):
                fixture.verify_receipts(RECEIPT.replace(b"51823", port), DONE.replace(b"51823", port))

    def test_device_failure_can_only_expose_a_known_stage(self):
        for stage, message in ((b"setup", "device rejected at setup"),
                               (b"invalid-outcome", "device rejected at invalid-outcome"),
                               (b"valid-outbound", "device rejected at valid-outbound"),
                               (b"valid-inbound", "device rejected at valid-inbound"),
                               (b"valid-unknown", "missing device success"),
                               (b"setup-extra", "missing device success"),
                               (b"invalid-" + OTHER, "missing device success")):
            reply = RECEIPT.replace(b"passed-51823", b"failed-" + stage).replace(b"-1", b"0")
            with self.assertRaises(fixture.FixtureError) as error:
                fixture.device_channel(reply)
            self.assertEqual(str(error.exception), message)

    def test_device_relay_failures_are_bounded_and_never_admit_success(self):
        for side in (b"valid", b"invalid"):
            stages = [side + b"-close"]
            stages.extend(b"-".join((side, direction, step))
                          for direction in (b"inbound", b"outbound")
                          for step in (b"prefix", b"read", b"read-timeout", b"read-reset", b"read-socket",
                                       b"read-io", b"read-empty", b"read-progress", b"read-limit",
                                       b"write", b"shutdown"))
            for stage in stages:
                reply = RECEIPT.replace(b"passed-51823", b"failed-" + stage)
                for code in (b"0", b"-1"):
                    with self.subTest(stage=stage, code=code), self.assertRaises(fixture.FixtureError) as error:
                        fixture.verify_receipts(reply.replace(b"-1", code), DONE)
                    expected = ("device rejected at " + stage.decode("ascii") if code == b"0"
                                else "missing device channel")
                    self.assertEqual(str(error.exception), expected)
        for stage in (b"valid-inbound-other", b"valid-close-read", b"invalid-inbound-read-" + OTHER,
                      b"invalid-inbound-read-reset-" + OTHER, b"valid-inbound-read-timeout\nextra",
                      b"invalid-inbound-read-EOF", b"valid-outbound-read-progress ", b"invalid-inbound-write-reset",
                      b"valid-outbound-write\nextra", b"valid-inbound-shutdown "):
            reply = RECEIPT.replace(b"passed-51823", b"failed-" + stage).replace(b"-1", b"0")
            with self.assertRaises(fixture.FixtureError) as error:
                fixture.device_channel(reply)
            self.assertEqual(str(error.exception), "missing device success")

    def test_header_and_permission_failures_are_closed(self):
        stages = [b"permission"]
        stages.extend(side + b"-header-" + step for side in (b"valid", b"invalid")
                      for step in (b"vless", b"options", b"connect", b"marker", b"response"))
        for stage in stages:
            failed = RECEIPT.replace(b"passed-51823", b"failed-" + stage)
            for code in (b"0", b"-1"):
                with self.subTest(stage=stage, code=code), self.assertRaises(fixture.FixtureError) as error:
                    fixture.verify_receipts(failed.replace(b"-1", code), DONE)
                self.assertEqual(str(error.exception), "device rejected at " + stage.decode("ascii")
                                 if code == b"0" else "missing device channel")
        for stage in (b"permission-" + OTHER, b"valid-header-read", b"invalid-header-connect-" + FIRST,
                      b"valid-header-vless\nextra", b"invalid-header-marker ", b"valid-permission"):
            reply = RECEIPT.replace(b"passed-51823", b"failed-" + stage).replace(b"-1", b"0")
            with self.assertRaises(fixture.FixtureError) as error:
                fixture.device_channel(reply)
            self.assertEqual(str(error.exception), "missing device success")

    def test_standalone_local_network_is_scoped_to_api37_target(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            for matrix in ("29", "35", "37.0"):
                observed = []

                def adb(*args):
                    observed.append(args)
                    return {("get-serialno",): b"emulator-5554",
                            ("shell", "getprop", "ro.build.version.sdk"): b"37",
                            ("shell", "run-as", "io.syn443.android", "id", "-u"): b"10123"}[args]

                env = dict(GITHUB_ACTIONS="true", RUNNER_OS="Linux", SYN443_CI_AVD="syn443-ci",
                           RUNNER_TEMP=directory, SYN443_SSH_MATRIX_API=matrix)
                with self.subTest(matrix=matrix), patch.dict(os.environ, env, clear=True), \
                        patch.object(fixture, "check_target") as check, patch.object(fixture, "adb", adb), \
                        patch.object(fixture.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"", b"")) as grant, \
                        patch.object(fixture, "fresh", side_effect=fixture.FixtureError("reached fresh")) as fresh, \
                        patch.object(fixture, "peer") as peer:
                    with self.assertRaisesRegex(fixture.FixtureError, "^reached fresh$"):
                        fixture.run(base)
                    fresh.assert_called_once_with()
                    peer.assert_not_called()
                    if matrix == "37.0":
                        self.assertEqual(check.call_count, 2)
                        self.assertEqual(observed.count(("get-serialno",)), 3)
                        self.assertEqual(observed.count(("shell", "run-as", "io.syn443.android", "id", "-u")), 2)
                        grant.assert_called_once_with(
                            ["adb", "-s", "emulator-5554", "shell", "pm", "grant", "--user", "0",
                             "io.syn443.android", "android.permission.ACCESS_LOCAL_NETWORK"],
                            capture_output=True, timeout=15)
                    else:
                        self.assertFalse(observed)
                        check.assert_not_called()
                        grant.assert_not_called()

    def test_standalone_local_network_rejects_mismatches_before_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            after_grant = ("exit", "stdout", "stderr", "timeout", "new_serial", "new_uid")
            for defect in ("actions", "os", "avd", "directory", "package", "target", "sdk", "late_sdk",
                           "physical", "ambiguous", "changed", "bad_uid", *after_grant):
                env = dict(GITHUB_ACTIONS="true", RUNNER_OS="Linux", SYN443_CI_AVD="syn443-ci",
                           RUNNER_TEMP=directory, SYN443_SSH_MATRIX_API="37.0")
                for name, variable in (("actions", "GITHUB_ACTIONS"), ("os", "RUNNER_OS"), ("avd", "SYN443_CI_AVD")):
                    if defect == name:
                        env[variable] = "unexpected"
                serials = iter(({"physical": b"usb", "ambiguous": b"emulator-5554\nemulator-5556"}.get(defect, b"emulator-5554"),
                                b"emulator-5556" if defect == "changed" else b"emulator-5554",
                                b"emulator-5556" if defect == "new_serial" else b"emulator-5554"))
                uids = iter((b"2000" if defect == "bad_uid" else b"10123", b"10124" if defect == "new_uid" else b"10123"))
                sdks = iter((b"35" if defect == "sdk" else b"37", b"29" if defect == "late_sdk" else b"37"))

                def adb(*args):
                    return next({("get-serialno",): serials, ("shell", "getprop", "ro.build.version.sdk"): sdks,
                                 ("shell", "run-as", "io.syn443.android", "id", "-u"): uids}[args])

                result = subprocess.CompletedProcess([], int(defect == "exit"), OTHER if defect == "stdout" else b"",
                                                     FIRST if defect == "stderr" else b"")
                package = "io.syn443.android.test" if defect == "package" else "io.syn443.android"
                with self.subTest(defect=defect), patch.dict(os.environ, env, clear=True), \
                        patch.object(fixture, "PACKAGE", package), patch.object(fixture, "check_target") as check, \
                        patch.object(fixture, "adb", adb), patch.object(fixture.subprocess, "run", return_value=result) as grant, \
                        patch.object(fixture, "fresh") as fresh, patch.object(fixture, "peer") as peer:
                    if defect == "target":
                        check.side_effect = fixture.FixtureError("emulator rejected")
                    if defect == "timeout":
                        grant.side_effect = subprocess.TimeoutExpired([OTHER], 15)
                    with self.assertRaises(fixture.FixtureError) as error:
                        fixture.run(base.parent if defect == "directory" else base)
                    self.assertNotIn(FIRST.decode(), str(error.exception))
                    self.assertNotIn(OTHER.decode(), str(error.exception))
                    self.assertEqual(grant.call_count, int(defect in after_grant))
                    fresh.assert_not_called()
                    peer.assert_not_called()

    def test_exact_emulator_sdk_is_bound_to_the_ssh_job(self):
        with patch.object(fixture, "check_target") as check, patch.object(fixture, "adb") as adb, \
                patch.object(fixture, "call", return_value=OFF) as call, patch.object(fixture, "pid", return_value=""):
            for name in ("29", "35", "37.0", "37", "035", "35.0", "", None):
                for device in (b"29", b"35", b"37", b"37.0", b"36", b"", b"35\\n37"):
                    with self.subTest(api=name, sdk=device), patch.dict(os.environ, {}, clear=True):
                        if name is not None:
                            os.environ["SYN443_SSH_MATRIX_API"] = name
                        adb.return_value = device
                        call.reset_mock()
                        check.reset_mock()
                        if (name, device) in (("29", b"29"), ("35", b"35"), ("37.0", b"37")):
                            fixture.fresh()
                            call.assert_called_once_with("status", timeout=12)
                        else:
                            with self.assertRaises(fixture.FixtureError):
                                fixture.fresh()
                            call.assert_not_called()
                        check.assert_called_once_with()

    @patch.dict(os.environ, SYN443_SSH_MATRIX_API="35")
    def test_controller_must_be_fresh_and_idle_before_and_after(self):
        with patch.object(fixture, "check_target") as check, patch.object(fixture, "pid", return_value="") as pid, \
                patch.object(fixture, "adb", return_value=b"35") as adb, patch.object(fixture, "call") as call:
            for current in (OFF, dict(OFF, phase="Off")):
                call.return_value = current
                fixture.fresh()
            self.assertEqual(check.call_count, 2)
            for key, value in (("engineStateKnown", False), ("engineActive", None),
                               ("engineActive", True), ("desiredOn", True), ("generation", False),
                               ("generation", 1), ("phase", "Starting"), ("phase", None)):
                call.return_value = dict(OFF, **{key: value})
                with self.assertRaises(fixture.FixtureError):
                    fixture.fresh()
            call.return_value = OFF
            pid.return_value = "1000"
            with self.assertRaises(fixture.FixtureError):
                fixture.fresh()
            pid.return_value = ""
            adb.return_value = b"37"
            with self.assertRaises(fixture.FixtureError):
                fixture.fresh()

    def test_rejects_modified_fixture_before_launch(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(fixture.subprocess, "Popen") as start:
            base = Path(directory)
            binary = base / fixture.PROGRAM
            binary.write_bytes(b"fixture")
            binary.chmod(0o700)
            binary.with_suffix(".sha256").write_text(fixture.binary_digest(binary), encoding="ascii")
            binary.write_bytes(b"replaced")
            with self.assertRaises(fixture.FixtureError), fixture.peer(base):
                self.fail("unverified fixture started")
            start.assert_not_called()

    def test_peer_output_is_bounded_even_on_partial_startup(self):
        def observe(data, startup, deadline=3):
            read, write = os.pipe()
            with os.fdopen(read, "rb", buffering=0) as source:
                with os.fdopen(write, "wb", buffering=0) as sender:
                    sender.write(data)
                return fixture.read_reply(source, time.monotonic() + deadline, startup)
        self.assertEqual(READY, observe(READY, True))
        self.assertEqual(DONE, observe(DONE, False))
        for body, startup in ((b"READY", True), (b"x"*193, True), (b"x"*17, False)):
            with self.assertRaises(fixture.FixtureError):
                observe(body, startup)
        with self.assertRaises(fixture.FixtureError):
            observe(READY, True, -1)

    @patch.dict(os.environ, SYN443_SSH_MATRIX_API="29")
    def assert_rejection(self, code, output, error, category):
        @contextmanager
        def pipe():
            read, write = os.pipe()
            with os.fdopen(read, "rb", buffering=0) as source, os.fdopen(write, "wb", buffering=0) as sender:
                yield source, sender

        rejected = RECEIPT.replace(b"passed-51823", b"failed-invalid-inbound-read-socket").replace(b"-1", b"0")
        server = Mock()
        server.poll.return_value = code
        console, diagnostic = io.StringIO(), io.StringIO()
        with pipe() as (server.stdout, reply), pipe() as (server.stderr, failures):
            reply.write(READY)

            def reject(*args, **kwargs):
                with reply, failures:
                    reply.write(output)
                    failures.write(error)
                return rejected

            with patch.object(fixture, "runner", return_value=None), patch.object(fixture, "fresh") as fresh, \
                    patch.object(fixture, "peer", return_value=nullcontext(server)), \
                    patch.object(fixture, "adb", side_effect=reject) as adb, \
                    redirect_stdout(console), redirect_stderr(diagnostic):
                self.assertEqual(1, fixture.main(["run"]))
            adb.assert_called_once()
            fresh.assert_called_once_with()
            server.wait.assert_not_called()
        self.assertEqual("", console.getvalue())
        self.assertEqual("Packaged SSH failed: device rejected at invalid-inbound-read-socket "
                         f"(peer={category})\n", diagnostic.getvalue())

    def test_device_rejection_remains_fatal_with_each_terminal_peer_result(self):
        self.assert_rejection(0, DONE, b"", "pass_unpaired")
        for category in ("wrong_pin", "wrong_pin_eof", "handshake"):
            self.assert_rejection(1, b"", category.encode() + b"\n", category)

    def test_rejected_peer_output_cannot_expose_ports_keys_or_arbitrary_lines(self):
        for code, output, error in (
            (0, DONE, OTHER), (0, DONE + DONE, b""), (0, READY, b""), (0, b"PASS 65536\n", b""),
            (1, b"", FIRST), (1, b"", b"wrong_pin\nX"), (1, b"", b"wrong_pin_eof"),
            (1, b"", b"wrong_pin\n" + OTHER), (1, b"", b"\xff\n"), (1, b"", b"x" * 17),
            (1, DONE, b"wrong_pin\n"), (0, b"", b"wrong_pin\n"), (1, DONE, b""),
            (-9, b"", b"wrong_pin_eof\n"), (1, b"", b""),
        ):
            self.assert_rejection(code, output, error, "unknown")

    def test_rejected_peer_diagnostics_share_one_bounded_deadline_and_hide_exceptions(self):
        server = Mock()
        server.poll.return_value = None
        with patch.object(time, "monotonic", return_value=100), patch.object(fixture, "read_reply") as read:
            self.assertEqual("pending", fixture.rejected_peer_result(server, 170, drain=False))
            self.assertEqual("unknown", fixture.rejected_peer_result(server, 100, drain=True))
            server.wait.assert_not_called()
            server.wait.side_effect = subprocess.TimeoutExpired(OTHER, 1)
            self.assertEqual("pending", fixture.rejected_peer_result(server, 170, drain=True))
            server.wait.assert_called_once_with(timeout=0.5)
            read.assert_not_called()
            server.wait.side_effect = None
            server.wait.return_value = 1
            read.side_effect = [b"", OSError(OTHER)]
            self.assertEqual("unknown", fixture.rejected_peer_result(server, 100.125, drain=True))
            server.wait.assert_called_with(timeout=0.125)
            self.assertEqual([call.args for call in read.call_args_list],
                             [(server.stdout, 100.125, False), (server.stderr, 100.125, False)])

    @patch.dict(os.environ, SYN443_SSH_MATRIX_API="37.0")
    def test_tunnel_peer_requires_owned_reverse_and_complete_result_on_all_paths(self):
        class Peer:
            stdout = None
            def wait(self, *, timeout):
                return int(defect == 'child')

        @contextmanager
        def peer(base, *, tun=False):
            self.assertTrue(tun)
            self.assertEqual('temp', base)
            yield Peer()

        other = b'usb tcp:7788 tcp:7788'
        route = b'\nusb tcp:12345 tcp:12345'
        expected = ['-e', 'tunSshPort', '12345', '-e', 'tunSshHost', FIRST.decode(),
                    '-e', 'tunSshOther', OTHER.decode()]
        for defect in ('ok', 'child', 'legacy', 'extra', 'lost', 'preexisting', 'busy', 'failure', 'leak'):
            output = io.StringIO()
            calls = []
            table = other + route if defect == 'preexisting' else other

            def adb(*args):
                nonlocal table
                calls.append(args)
                if args == ('reverse', '--list'):
                    return table
                if args == ('reverse', '--no-rebind', 'tcp:12345', 'tcp:12345'):
                    if defect == 'busy':
                        raise fixture.FixtureError('conflict')
                    table += route
                elif args == ('reverse', '--remove', 'tcp:12345'):
                    self.assertEqual(other + route, table)
                    if defect != 'leak':
                        table = other
                else:
                    self.fail("unexpected emulator operation")

            receipt = {'legacy': DONE, 'extra': b'PASS TUN\n!\n'}.get(defect, b'PASS TUN\n')
            with self.subTest(defect=defect), redirect_stdout(output), \
                    patch.object(fixture, "runner", return_value='temp'), \
                    patch.object(fixture, "fixture_api") as api, patch.object(fixture, "peer", peer), \
                    patch.object(fixture, "read_reply", side_effect=[READY, receipt]), \
                    patch.object(fixture, "adb", side_effect=adb):
                def execute():
                    nonlocal table
                    with fixture.tun_peer() as arguments:
                        self.assertEqual(expected, arguments)
                        self.assertEqual(other + route, table)
                        if defect == 'lost':
                            table = other + b'\nusb tcp:12345 tcp:22222'
                        if defect == 'failure':
                            raise fixture.FixtureError('aborted phase')
                if defect == 'ok':
                    execute()
                    self.assertEqual([fixture.TUN_MARKER], output.getvalue().splitlines())
                else:
                    with self.assertRaises(fixture.FixtureError):
                        execute()
                    self.assertEqual('', output.getvalue())
                api.assert_called_once_with()
                refused = defect in ('preexisting', 'lost', 'busy')
                self.assertEqual(int(not refused), calls.count(('reverse', '--remove', 'tcp:12345')))
                if not refused and defect != 'leak':
                    self.assertEqual(other, table)

    def test_reverse_mapping_review_rejects_ambiguous_evidence(self):
        for raw in (b'usb tcp:1', b'\xff', b'usb tcp:1 tcp:1\nusb tcp:1 tcp:2',
                    b'usb tcp:1 tcp:1\x00', b' ' * 16385):
            with self.subTest(size=len(raw)), patch.object(fixture, 'adb', return_value=raw), \
                    self.assertRaises(fixture.FixtureError):
                fixture.reverse_routes()

    @patch.dict(os.environ, SYN443_SSH_MATRIX_API="35")
    def test_result_requires_both_observers_and_clean_shutdown(self):
        @contextmanager
        def peer(_):
            yield server

        class Peer:
            stdout = object()
            stderr = object()
            code = 0

            def wait(self, *, timeout):
                return self.code

        server = Peer()
        with patch.object(fixture, "fresh") as fresh, patch.object(fixture, "peer", peer), \
                patch.object(fixture, "read_reply") as read, patch.object(fixture, "adb", return_value=RECEIPT) as adb:
            for failure in ("none", "host", "device", "channel", "after", "noisy"):
                console = io.StringIO()
                server.code = int(failure == "host")
                read.reset_mock()
                read.side_effect = [READY, DONE if failure != "channel" else b"PASS 51824\n",
                                    b"warning\n" if failure == "noisy" else b""]
                adb.return_value = RECEIPT if failure != "device" else b""
                fresh.side_effect = [None, fixture.FixtureError("denied") if failure == "after" else None]
                with redirect_stdout(console):
                    if failure == "none":
                        fixture.run(None)
                        self.assertEqual([fixture.MARKER], console.getvalue().splitlines())
                        self.assertEqual(2, fresh.call_count)
                    else:
                        with self.assertRaises(fixture.FixtureError):
                            fixture.run(None)
                        self.assertFalse(console.getvalue())
                if failure not in ("host", "device"):
                    self.assertEqual([server.stdout, server.stdout, server.stderr],
                                     [call.args[0] for call in read.call_args_list])
                    self.assertEqual(read.call_args_list[1].args[1], read.call_args_list[2].args[1])
                self.assertEqual(1, adb.call_count)
                adb.reset_mock()
