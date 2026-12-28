import io
import os
import unittest
from types import SimpleNamespace
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import MagicMock, patch

import run_local_route_import as guard
import run_local_route_traffic as fixture

PORT = 24567
NONCE = "c" * 32
REQUEST = b"SYN443 request " + NONCE.encode() + b"\n"
RESPONSE = b"SYN443 response " + NONCE.encode() + b"\n"
RECEIPT = b"Result: Bundle[{result=" + NONCE.encode() + b"_ok}]\n"
READY = fixture.STATUS + b"traffic_ready\r\nINSTRUMENTATION_STATUS_CODE: 2\r\n"
ARMED = fixture.STATUS + b"traffic_armed\nINSTRUMENTATION_STATUS_CODE: 2\n"
OK = fixture.RESULT + b"traffic_ok\nINSTRUMENTATION_CODE: -1"


class LocalRouteTrafficTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, GITHUB_ACTIONS="true", SYN443_CI_AVD="syn443-ci"))
        self.console = self.enterContext(redirect_stdout(io.StringIO()))
        self.errors = self.enterContext(redirect_stderr(io.StringIO()))
        self.commands = []
        self.hardware, self.sdk, self.uid = b"ranchu", b"37", b"10002"
        self.enterContext(patch.object(guard, "adb", side_effect=self.adb))
        self.enterContext(patch.object(fixture, "adb", side_effect=self.adb))
        self.control = self.enterContext(patch.object(fixture, "call", side_effect=self.control_reply))
        self.shutdown = self.enterContext(patch.object(fixture, "await_condition"))
        self.socket = self.enterContext(patch.object(fixture.socket, "socket"))
        self.server = self.socket.return_value.__enter__.return_value
        self.server.getsockname.return_value = ("127.0.0.1", PORT)
        self.connection = MagicMock()
        self.server.accept.return_value = (self.connection, ("127.0.0.1", 12543))
        # A real socket returns itself and the fixture keeps using the accepted object.
        self.connection.__enter__.return_value = self.connection
        self.stream = self.connection
        self.stream.recv.side_effect = [REQUEST[:5], REQUEST[5:]]
        self.enterContext(patch.object(fixture.secrets, "token_hex", return_value=NONCE))
        self.runner, self.client = MagicMock(), MagicMock()
        self.popen = self.enterContext(patch.object(fixture.subprocess, "Popen", side_effect=self.process))
        self.enterContext(patch.object(fixture, "output", side_effect=self.output))
        self.frames = READY + ARMED + OK
        self.listener = [(SimpleNamespace(fileobj=self.server), 1)]
        self.provider = [(SimpleNamespace(fileobj=self.client.stdout), 1)]
        selector = self.enterContext(patch.object(fixture.selectors, "DefaultSelector"))
        self.selector = selector.return_value.__enter__.return_value
        self.selector.select.side_effect = [self.listener, []]
        self.echo = RECEIPT
        self.epochs = iter([4, 4])

    def adb(self, *args, **kwargs):
        self.commands.append(args)
        if args == ("emu", "avd", "name"):
            return b"syn443-ci\nOK"
        if args == ("shell", "getprop", "ro.hardware"):
            return self.hardware
        if args == ("shell", "getprop", "ro.build.version.sdk"):
            return self.sdk
        for package in (fixture.PACKAGE, fixture.PEER):
            if args == ("shell", "run-as", package, "id", "-u"):
                return b"10001" if package == fixture.PACKAGE else self.uid
            if args == ("shell", "pm", "grant", package, "android.permission.ACCESS_LOCAL_NETWORK"):
                return b""
        if args == ("shell", "run-as", fixture.PACKAGE, "touch", "cache/local-route-traffic-received"):
            self.stream.sendall.assert_called_once_with(RESPONSE)
            self.selector.unregister.assert_called_once_with(self.client.stdout)
            return b""
        self.fail("unexpected emulator operation")

    def control_reply(self, method, *args, **kwargs):
        self.commands.append((method, *args))
        value = {"configRevision": "b" * 64, "generation": 12, "desiredOn": True}
        if method == "test-health":
            value.update(desiredOn=False, testHealth=True, generation=11)
        elif method == "status":
            value.update(engineActive=True, engineStateKnown=True, networkEpoch=next(self.epochs))
        return value

    def process(self, argv, **kwargs):
        self.assertEqual(["adb", "-e", "shell"], argv[:3])
        self.assertEqual(fixture.subprocess.DEVNULL, kwargs["stderr"])
        args = tuple(argv[3:])
        self.commands.append(args)
        if args[0] == "am":
            self.assertEqual(("am", "instrument", "-w", "-e", "localRoutePhase", "traffic",
                              "-e", "fixturePort", str(PORT), fixture.DRIVER), args)
            child = self.runner
        else:
            self.assertEqual(("content", "call", "--uri", "content://io.syn443.android.test.traffic",
                              "--method", "local-probe", "--arg", str(PORT) + "-" + NONCE), args)
            child = self.client
        child.__enter__.return_value = child
        child.poll.return_value = 0
        return child

    def output(self, child, deadline, budget):
        if child is self.runner:
            # Exercise partial status lines and an unterminated final code.
            for i in range(0, len(self.frames), 11):
                yield self.frames[i:i+11]
        else:
            self.assertIs(child, self.client)
            self.assertEqual(512, budget)
            self.client.stdin.write.assert_not_called()
            yield self.echo[:2]
            yield self.echo[2:]

    def test_requires_matching_rule_and_real_peer_response_before_acknowledgement(self):
        fixture.run()
        self.assertEqual([fixture.PACKAGE, fixture.PEER], [c[3] for c in self.commands if "grant" in c])
        self.server.bind.assert_called_once_with(("127.0.0.1", 0))
        self.client.stdin.write.assert_not_called()
        self.stream.sendall.assert_called_once_with(RESPONSE)
        self.selector.unregister.assert_called_once_with(self.client.stdout)
        self.assertEqual(["am", "test-health", "connect", "status", "content", "status", "shell", "disconnect"],
                         [c[0] for c in self.commands if c[0] not in ("shell", "emu") or "touch" in c])
        self.shutdown.assert_called_once_with(fixture.vpn_stopped, timeout=30)
        self.assertNotIn(NONCE, self.console.getvalue())

    def test_rejects_non_disposable_targets_and_shared_or_invalid_uids_before_any_writes(self):
        with patch.dict(os.environ, GITHUB_ACTIONS="false"):
            self.assertRaises(fixture.FixtureError, fixture.run)
        self.assertEqual([], self.commands)
        self.hardware = b"other"
        self.assertRaises(fixture.FixtureError, fixture.run)
        self.hardware = b"goldfish"
        for self.uid in (b"10001", b"2000", b"0", b"", b"10002\n10003"):
            self.assertRaises(fixture.FixtureError, fixture.run)
        self.assertFalse(any("grant" in c for c in self.commands))
        self.socket.assert_not_called()
        self.popen.assert_not_called()
        self.control.assert_not_called()

    def test_old_sdk_skips_grants_and_ambiguous_connect_is_not_replayed(self):
        self.sdk = b"29"
        self.control.side_effect = [{"desiredOn": False, "testHealth": True}, TimeoutError("private"), {}]
        self.assertEqual(1, fixture.main())
        self.assertNotIn("private", self.errors.getvalue())
        self.assertIn("VPN start timed out", self.errors.getvalue())
        self.assertFalse(any("grant" in c for c in self.commands))
        self.assertEqual(["test-health", "connect", "disconnect"], [c.args[0] for c in self.control.call_args_list])
        self.shutdown.assert_called_once_with(fixture.vpn_stopped, timeout=30)
        self.client.stdin.write.assert_not_called()

    def test_neither_server_write_nor_route_receipt_can_substitute_for_delivery(self):
        self.echo = RECEIPT[:-2]
        self.assertRaisesRegex(fixture.FixtureError, "response mismatch", fixture.run)
        self.assertFalse(any("touch" in c for c in self.commands))
        self.shutdown.assert_called_once()

    def test_early_failure_is_classified_before_accept_without_printing_the_nonce(self):
        for reason in (b"uid", b"permission", b"connect", b"timeout_connect", b"before", b"timeout_before"):
            self.selector.select.side_effect = [self.provider]
            self.echo = b"Result: Bundle[{result=invalid_local_" + reason + b"}]\r\n"
            with self.assertRaisesRegex(fixture.FixtureError, "^test UID rejected " + reason.decode() + "$"):
                fixture.exchange(self.server)
        self.server.accept.assert_not_called()
        self.assertNotIn(NONCE, self.errors.getvalue())

    def test_unknown_stale_mixed_and_premature_acknowledgements_are_not_delivery(self):
        for raw in (RECEIPT, RECEIPT + RECEIPT, RECEIPT.replace(b"c" * 32, b"e" * 32),
                    b"Result: Bundle[{result=invalid_local_private}]", b"", RESPONSE):
            self.selector.select.side_effect = [self.provider]
            self.echo = raw
            with self.assertRaises(fixture.FixtureError) as failure:
                fixture.exchange(self.server)
            self.assertNotIn("private", str(failure.exception))
            self.assertNotIn(NONCE, str(failure.exception))
        self.server.accept.assert_not_called()

    def test_missed_listener_and_extra_connections_do_not_authorize_a_receipt(self):
        self.selector.select.side_effect = [[]]
        with self.assertRaisesRegex(fixture.FixtureError, "test UID or listener timed out"):
            fixture.exchange(self.server)
        self.selector.select.side_effect = [self.listener, self.listener]
        with self.assertRaisesRegex(fixture.FixtureError, "extra test UID connection"):
            fixture.run()
        self.assertFalse(any("touch" in c for c in self.commands))
        self.shutdown.assert_called_once()

    def test_connection_failure_and_cleanup_are_sanitized(self):
        self.stream.recv.side_effect = TimeoutError("private")
        self.assertEqual(1, fixture.main())
        self.assertIn("TCP challenge timed out", self.errors.getvalue())
        self.assertNotIn("private", self.errors.getvalue())
        self.shutdown.assert_called_once()
        self.assertFalse(any("touch" in c for c in self.commands))

    def test_wrong_challenge_cannot_authorize_an_answer(self):
        self.stream.recv.side_effect = [b"private"]
        self.assertEqual(1, fixture.main())
        self.assertNotIn("private", self.errors.getvalue())
        self.stream.sendall.assert_not_called()
        self.assertFalse(any("touch" in c for c in self.commands))
        self.shutdown.assert_called_once()

    def test_epoch_change_discards_successful_exchange(self):
        self.epochs = iter([4, 5])
        self.assertRaisesRegex(fixture.FixtureError, "transport changed", fixture.run)
        self.assertFalse(any("touch" in c for c in self.commands))
        self.shutdown.assert_called_once()

    def test_tcp_success_without_the_expected_route_is_rejected(self):
        self.frames = READY + ARMED + fixture.RESULT + b"traffic_match_failed\nINSTRUMENTATION_CODE: 0"
        self.assertEqual(1, fixture.main())
        self.assertIn("traffic_match_failed", self.errors.getvalue())
        self.assertEqual(1, sum("touch" in c for c in self.commands))
        self.shutdown.assert_called_once()
        self.assertEqual("", self.console.getvalue())

    def test_local_permission_failure_cannot_start_the_vpn(self):
        self.frames = fixture.RESULT + b"local_permission_failed\nINSTRUMENTATION_CODE: 0"
        self.assertEqual(1, fixture.main())
        self.assertIn("local_permission_failed", self.errors.getvalue())
        self.control.assert_not_called()
        self.shutdown.assert_not_called()

    def test_bad_progress_cannot_be_overridden_by_success_or_trigger_delivery(self):
        for code in (b"-1", b"-2", b"-3", b"-4", b"", b"private", b"2 extra"):
            self.frames = READY + b"INSTRUMENTATION_STATUS_CODE: " + code + b"\n" + ARMED + OK
            observed = []
            with self.assertRaisesRegex(fixture.FixtureError, "^invalid instrumentation status code$"):
                fixture.instrument(PORT, observed.append)
            self.assertEqual([0], observed)
        # Only the two named stages are mandatory. Auxiliary success/progress
        # markers must never replace them or cause another connect or exchange.
        for markers in (b"", b"INSTRUMENTATION_STATUS_CODE: 0\n",
                        b"INSTRUMENTATION_STATUS_CODE: 1\nINSTRUMENTATION_STATUS_CODE: 2\n" * 2):
            self.frames = (fixture.STATUS + b"traffic_ready\n" + markers +
                           fixture.STATUS + b"traffic_armed\n" + markers + OK)
            observed = []
            fixture.instrument(PORT, observed.append)
            self.assertEqual([0, 1], observed)

    def test_rejects_missing_repeated_or_mixed_receipts_without_echoing_input(self):
        good = READY + ARMED + OK
        for self.frames in (b"", OK, ARMED + READY + OK, READY + READY + ARMED + OK,
                            READY + ARMED + ARMED + OK, READY + ARMED, good + b"\n" + OK,
                            good.replace(b": -1", b": 0"), good + b"\nINSTRUMENTATION_CODE: 0",
                            READY + ARMED + fixture.RESULT + b"private_failed",
                            b"INSTRUMENTATION_RESULT: shortMsg=private\n" + good,
                            b"INSTRUMENTATION_ABORTED\n" + good, b"INSTRUMENTATION_FAILED\n" + good):
            with self.assertRaises(fixture.FixtureError) as failure:
                fixture.instrument(PORT, lambda _: None)
            self.assertNotIn("private", str(failure.exception))


if __name__ == "__main__":
    unittest.main()
