import io
import os
from pathlib import Path
import re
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
DATAGRAM_RECEIPT = b"Result: Bundle[{result=" + NONCE.encode() + b"_v6_blocked_ok}]\n"
READY = fixture.STATUS + b"traffic_ready\r\nINSTRUMENTATION_STATUS_CODE: 2\r\n"
ADDRESSES = fixture.STATUS + b"traffic_addresses\nINSTRUMENTATION_STATUS_CODE: 2\n"
SWITCHED = fixture.STATUS + b"traffic_switched\nINSTRUMENTATION_STATUS_CODE: 2\n"
ARMED = fixture.STATUS + b"traffic_armed\nINSTRUMENTATION_STATUS_CODE: 2\n"
RESULT_OK = fixture.RESULT + b"traffic_ok\nINSTRUMENTATION_CODE: -1"
TCP_REPLY = fixture.STATUS + b"traffic_tcp_reply_counted\nINSTRUMENTATION_STATUS_CODE: 2\n"
UDP_REPLY = fixture.STATUS + b"traffic_udp_reply_counted\nINSTRUMENTATION_STATUS_CODE: 2\n"
OK = TCP_REPLY + RESULT_OK
WIFI_LINK = {"transport": "WIFI", "ipv4Address": True, "ipv4Default": True,
             "ipv6Address": False, "ipv6Default": False, "androidValidated": True, "metered": False}


class LocalRouteTrafficTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, GITHUB_ACTIONS="true", SYN443_CI_AVD="syn443-ci"))
        self.console = self.enterContext(redirect_stdout(io.StringIO()))
        self.errors = self.enterContext(redirect_stderr(io.StringIO()))
        self.datagram = False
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
        self.links = None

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
            if self.datagram:
                self.assertEqual(3, self.server.sendto.call_count)
            else:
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
            if self.links is not None:
                value["physicalLink"] = next(self.links)
        return value

    def process(self, argv, **kwargs):
        self.assertEqual(["adb", "-e", "shell"], argv[:3])
        self.assertEqual(fixture.subprocess.DEVNULL, kwargs["stderr"])
        args = tuple(argv[3:])
        self.commands.append(args)
        if args[0] == "am":
            phase = "datagram" if self.datagram else "traffic"
            extra = ("-e", "fixtureFallbackPort", str(PORT + 1)) if self.datagram else ()
            self.assertEqual(("am", "instrument", "-w", "-e", "localRoutePhase", phase,
                              "-e", "fixturePort", str(PORT), *extra, fixture.DRIVER), args)
            child = self.runner
        else:
            self.assertEqual(("content", "call", "--uri", "content://io.syn443.android.test.traffic",
                              "--method", "local-datagram" if self.datagram else "local-probe",
                              "--arg", str(PORT) + "-" + NONCE), args)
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

    def datagram_case(self):
        self.datagram = True
        self.frames = READY + SWITCHED + ADDRESSES + ARMED + UDP_REPLY + RESULT_OK
        self.echo = DATAGRAM_RECEIPT
        self.fallback = MagicMock()
        self.fallback.getsockname.return_value = ("127.0.0.1", PORT + 1)
        primary, sink = MagicMock(), MagicMock()
        primary.__enter__.return_value = self.server
        sink.__enter__.return_value = self.fallback
        self.socket.side_effect = [primary, sink]
        self.background = [(SimpleNamespace(fileobj=self.fallback), 1)]
        self.selector.select.side_effect = [self.listener, self.background, self.listener, self.listener, []]
        self.fallback.recvfrom.return_value = (b"unrelated", ("127.0.0.1", 12543))
        self.peer = ("127.0.0.1", 21569)
        self.server.recvfrom.side_effect = [(bytes([i]), self.peer) for i in range(3)]
        self.server.sendto.side_effect = lambda answer, peer: len(answer)

        # The wire parser has a separate suite. Prove these precise packets,
        # invocation order and the acknowledgement path independently here.
        def respond(packet, nonce, step):
            if nonce != NONCE.encode() or packet != bytes([step]):
                raise ValueError("unapproved input")
            return b"answer-" + packet

        self.reply = self.enterContext(patch.object(fixture.local_datagram_wire, "reply", side_effect=respond))

    def test_udp_and_both_dns_decisions_require_full_exchange_before_ack(self):
        self.datagram_case()
        self.assertEqual(0, fixture.main(["--datagram"]))
        self.assertEqual(2, self.socket.call_count)
        self.assertEqual(1, self.console.getvalue().count("blocked IPv6 route"))
        self.assertEqual(1, self.console.getvalue().count("Local active selector switch and stale selection refusal passed"))
        self.assertEqual(1, self.console.getvalue().count("distinguished current and pending addresses"))
        self.assertTrue(all(c.args == (fixture.socket.AF_INET, fixture.socket.SOCK_DGRAM)
                            for c in self.socket.call_args_list))
        for listener in (self.server, self.fallback):
            listener.bind.assert_called_once_with(("127.0.0.1", 0))
            listener.listen.assert_not_called()
        self.fallback.sendto.assert_not_called()
        self.assertEqual([(b"answer-" + bytes([i]), self.peer) for i in range(3)],
                         [c.args for c in self.server.sendto.call_args_list])
        self.assertEqual([0, 1, 2], [c.args[2] for c in self.reply.call_args_list])
        self.assertEqual(1, sum("touch" in c for c in self.commands))
        self.shutdown.assert_called_once_with(fixture.vpn_stopped, timeout=30)
        self.assertNotIn(NONCE, self.console.getvalue())

    def test_nonce_in_fallback_fails_even_after_provider_receipt(self):
        self.datagram_case()
        self.selector.select.side_effect = [self.listener] * 3 + [self.background]
        self.fallback.recvfrom.return_value = (b"query " + NONCE.upper().encode(), self.peer)
        self.assertEqual(1, fixture.main(["--datagram"]))
        self.assertIn("test DNS reached fallback", self.errors.getvalue())
        self.fallback.sendto.assert_not_called()
        self.assertFalse(any("touch" in c for c in self.commands))
        self.shutdown.assert_called_once()

    def test_udp_rejects_receipt_before_complete_exchange(self):
        self.datagram_case()
        self.selector.select.side_effect = [self.listener, self.provider]
        self.assertEqual(1, fixture.main(["--datagram"]))
        self.assertIn("replied early", self.errors.getvalue())
        self.assertFalse(any("touch" in c for c in self.commands))
        self.shutdown.assert_called_once()

    def test_udp_does_not_ack_truncated_response(self):
        self.datagram_case()
        self.server.sendto.side_effect = [0]
        self.assertEqual(1, fixture.main(["--datagram"]))
        self.assertIn("response truncated", self.errors.getvalue())
        self.assertFalse(any("touch" in c for c in self.commands))
        self.shutdown.assert_called_once()

    def test_udp_rejects_non_loopback_datagram_before_parsing(self):
        self.datagram_case()
        self.server.recvfrom.side_effect = [(b"synthetic", ("192.0.2.1", 21569))]
        self.assertEqual(1, fixture.main(["--datagram"]))
        self.reply.assert_not_called()
        self.server.sendto.assert_not_called()
        self.assertFalse(any("touch" in c for c in self.commands))
        self.shutdown.assert_called_once()

    def test_udp_rejects_wrong_wire_order_without_logging_packet(self):
        self.datagram_case()
        self.server.recvfrom.side_effect = [(b"\x00", self.peer), (b"\x02", self.peer)]
        self.assertEqual(1, fixture.main(["--datagram"]))
        self.assertIn("DNS over UDP rejected", self.errors.getvalue())
        self.assertNotIn("unapproved input", self.errors.getvalue())
        self.assertFalse(any("touch" in c for c in self.commands))
        self.shutdown.assert_called_once()

    def test_old_datagram_success_cannot_prove_ipv6_block(self):
        self.datagram_case()
        self.echo = RECEIPT
        self.assertEqual(1, fixture.main(["--datagram"]))
        self.assertIn("datagram receipt mismatch", self.errors.getvalue())
        self.assertFalse(any("touch" in c for c in self.commands))
        self.assertNotIn("blocked IPv6 route", self.console.getvalue())
        self.shutdown.assert_called_once()

    def test_datagram_receipt_rejects_stale_mixed_and_unknown_codes(self):
        for self.echo in (b"", DATAGRAM_RECEIPT + DATAGRAM_RECEIPT, DATAGRAM_RECEIPT.replace(b"c" * 32, b"e" * 32),
                          b"Result: Bundle[{result=invalid_datagram_unapproved}]"):
            with self.assertRaisesRegex(fixture.FixtureError, "^datagram receipt mismatch$"):
                fixture.datagram_receipt(self.client, NONCE.encode(), 1)
        for stage in (b"argument", b"timeout_udp_read", b"dns_udp_reply", b"dns_tcp_connect", b"after",
                      b"ipv6_before", b"ipv6_after", b"timeout_ipv6_before", b"timeout_ipv6_after"):
            self.echo = b"Result: Bundle[{result=invalid_datagram_" + stage + b"}]\n"
            with self.assertRaisesRegex(fixture.FixtureError, "^datagram UID rejected " + stage.decode() + "$"):
                fixture.datagram_receipt(self.client, NONCE.encode(), 1)

    def test_unrecognized_datagram_switch_never_accesses_device(self):
        self.assertEqual(1, fixture.main(["--datagram", "extra"]))
        self.assertFalse(self.commands)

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
        self.links = iter([WIFI_LINK, {"transport": "CELLULAR", "ipv4Address": True, "ipv4Default": True,
                                      "ipv6Address": False, "ipv6Default": False}])
        self.assertRaisesRegex(fixture.FixtureError, "^transport changed during trial$", fixture.run)
        self.assertFalse(any("touch" in c for c in self.commands))
        self.shutdown.assert_called_once()

    def test_epoch_diagnostic_distinguishes_only_reported_changes(self):
        before = fixture.link_observation(WIFI_LINK)
        for changes, category in (
            ({"ipv4Address": False}, "family/default"), ({"ipv4Default": False}, "family/default"),
            ({"ipv6Address": True, "ipv6Default": True}, "family/default"),
            ({"androidValidated": False}, "androidValidated"), ({"metered": True}, "metered"),
            ({"androidValidated": False, "metered": True}, "indeterminate"),
            ({"ipv6Default": True, "metered": True}, "indeterminate"),
            ({"other": NONCE}, "indeterminate"), ({}, "indeterminate"),
        ):
            with self.subTest(category=category):
                after = fixture.link_observation({**WIFI_LINK, **changes})
                self.assertEqual("network epoch changed during trial (physicalLink: " + category + ")",
                                 fixture.epoch_change(before, after))

    def test_incomplete_or_untrusted_link_has_no_diagnostic_values(self):
        before = fixture.link_observation(WIFI_LINK)
        self.assertEqual(before, fixture.link_observation({**WIFI_LINK, NONCE: {"extra": NONCE}}))
        incomplete = [{k: v for k, v in WIFI_LINK.items() if k != missing} for missing in WIFI_LINK]
        for link in [None, [], NONCE, {}, *incomplete, dict(WIFI_LINK, transport=NONCE),
                     dict(WIFI_LINK, transport=[NONCE]), dict(WIFI_LINK, androidValidated=1),
                     dict(WIFI_LINK, metered=0), dict(WIFI_LINK, ipv4Default="true"),
                     dict(WIFI_LINK, ipv6Address={"value": NONCE})]:
            after = fixture.link_observation(link)
            self.assertIsNone(after)
            for pair in ((before, after), (after, before)):
                self.assertEqual("network epoch changed during trial (physicalLink: unknown)",
                                 fixture.epoch_change(*pair))

    def test_datagram_epoch_change_on_same_transport_does_not_retry_or_ack(self):
        self.datagram_case()
        self.epochs = iter([4, 5])
        self.links = iter([WIFI_LINK, dict(WIFI_LINK, androidValidated=False, extra=NONCE)])
        self.assertEqual(1, fixture.main(["--datagram"]))
        self.assertEqual("Local route traffic failed: network epoch changed during trial "
                         "(physicalLink: androidValidated)\n", self.errors.getvalue())
        self.assertEqual("", self.console.getvalue())
        self.assertEqual(["test-health", "connect", "status", "status", "disconnect"],
                         [c.args[0] for c in self.control.call_args_list])
        self.assertEqual(2, self.popen.call_count)
        self.assertEqual([0, 1, 2], [c.args[2] for c in self.reply.call_args_list])
        self.assertEqual(3, self.server.sendto.call_count)
        self.assertFalse(any("touch" in c for c in self.commands))
        self.shutdown.assert_called_once_with(fixture.vpn_stopped, timeout=30)

    def test_legacy_epoch_change_is_unknown_and_still_rejected(self):
        self.epochs = iter([5, 4])
        self.assertEqual(1, fixture.main())
        self.assertEqual("Local route traffic failed: network epoch changed during trial "
                         "(physicalLink: unknown)\n", self.errors.getvalue())
        self.stream.sendall.assert_called_once_with(RESPONSE)
        self.assertFalse(any("touch" in c for c in self.commands))
        self.shutdown.assert_called_once()

    def test_live_rejects_invalid_epochs_and_changed_owners(self):
        start = {"generation": 12, "configRevision": "b" * 64}
        live = dict(start, desiredOn=True, engineStateKnown=True, engineActive=True, physicalLink=WIFI_LINK)
        for epoch in (None, -1, True, 4.0, "4"):
            self.control.side_effect = [dict(live, networkEpoch=epoch)]
            self.assertRaisesRegex(fixture.FixtureError, "^missing network epoch$", fixture.live, start)
        for changes in ({"generation": 13}, {"configRevision": "c" * 64}, {"engineActive": False},
                        {"engineStateKnown": False}, {"desiredOn": False}):
            self.control.side_effect = [{**live, **changes, "networkEpoch": 5}]
            self.assertRaisesRegex(fixture.FixtureError, "^route owner changed during trial$", fixture.live, start)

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

    def test_engine_replacement_failures_are_exact_and_stop_before_connect(self):
        names = {b"traffic_engine_" + stage + b"_failed" for stage in (
            b"initial", b"import", b"preview", b"reimport", b"stale", b"recheck", b"review", b"matrix", b"install",
        )}
        self.assertEqual(names, fixture.ENGINE_FAILURES)
        self.assertTrue(names.isdisjoint(fixture.FAILURES))
        source = (Path(__file__).resolve().parents[1] /
                  "app/src/androidTest/kotlin/io/syn443/android/LocalRouteImportFixture.kt").read_bytes()
        self.assertCountEqual(names, re.findall(rb'failure = "(traffic_engine_[a-z_]+)"', source))
        for reason in sorted(names):
            with self.subTest(reason=reason):
                self.frames = fixture.RESULT + reason + b"\r\nINSTRUMENTATION_CODE: 0"
                observed = []
                with self.assertRaises(fixture.FixtureError) as failure:
                    fixture.instrument(PORT, observed.append)
                self.assertEqual("instrumentation rejected " + reason.decode("ascii"), str(failure.exception))
                self.assertEqual([], observed)
        self.control.assert_not_called()
        self.shutdown.assert_not_called()

    def test_engine_replacement_rejects_foreign_or_misplaced_receipts_without_echoing_input(self):
        reason = b"traffic_engine_stale_failed"
        for prefix, field, value, datagram in (
                (b"", fixture.RESULT, reason + b" private", False),
                (b"", fixture.RESULT, b"private_" + reason, False),
                (b"", fixture.RESULT, b"traffic_engine_private_failed", False),
                (b"", fixture.RESULT, reason.upper(), False),
                (b"", fixture.STATUS, reason, False),
                (b"", fixture.RESULT, reason, True),
                (READY, fixture.RESULT, reason, False)):
            with self.subTest(prefix=prefix, field=field, value=value, datagram=datagram):
                self.datagram = datagram
                self.frames = prefix + field + value + b"\n" + READY + ARMED + OK
                observed = []
                with self.assertRaisesRegex(fixture.FixtureError, "^unexpected instrumentation receipt$"):
                    fixture.instrument(PORT, observed.append, PORT + 1 if datagram else None)
                self.assertEqual([0] if prefix else [], observed)

    def test_required_reply_is_specific_to_the_current_exchange(self):
        for fallback, expected, other in ((None, TCP_REPLY, UDP_REPLY), (PORT + 1, UDP_REPLY, TCP_REPLY)):
            self.datagram = fallback is not None
            for missing in (b"", other, expected + expected, expected + other, expected.replace(b"_counted", b"")):
                with self.subTest(fallback=fallback, missing=missing):
                    self.frames = READY + (SWITCHED + ADDRESSES if self.datagram else b"") + ARMED + missing + RESULT_OK
                    observed = []
                    with self.assertRaisesRegex(fixture.FixtureError, "unexpected instrumentation receipt"):
                        fixture.instrument(PORT, observed.append, fallback)
                    self.assertEqual([0, 1], observed)

    def test_udp_requires_one_live_switch_before_exchange_and_tcp_forbids_it(self):
        for datagram, progress in ((True, b""), (True, SWITCHED * 2), (True, UDP_REPLY), (False, SWITCHED),
                                   (True, SWITCHED), (True, ADDRESSES), (True, ADDRESSES + SWITCHED),
                                   (True, SWITCHED + ADDRESSES * 2), (False, ADDRESSES)):
            with self.subTest(datagram=datagram, progress=progress):
                self.datagram = datagram
                reply = UDP_REPLY if datagram else TCP_REPLY
                self.frames = READY + progress + ARMED + reply + RESULT_OK
                observed = []
                with self.assertRaisesRegex(fixture.FixtureError, "unexpected instrumentation receipt"):
                    fixture.instrument(PORT, observed.append, PORT + 1 if datagram else None)
                self.assertEqual([0], observed)

    def test_bad_progress_cannot_be_overridden_by_success_or_trigger_delivery(self):
        for code in (b"-1", b"-2", b"-3", b"-4", b"", b"private", b"2 extra"):
            self.frames = READY + b"INSTRUMENTATION_STATUS_CODE: " + code + b"\n" + ARMED + OK
            observed = []
            with self.assertRaisesRegex(fixture.FixtureError, "^invalid instrumentation status code$"):
                fixture.instrument(PORT, observed.append)
            self.assertEqual([0], observed)
        # All three named stages are mandatory. Auxiliary success/progress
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
