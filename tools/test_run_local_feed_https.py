import base64
from contextlib import redirect_stderr, redirect_stdout
import gzip
import hashlib
import io
import json
import ssl
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
import uuid

import run_local_feed_https as feed

PORT = 24317
CA = b"\xfb\xff\xfe\x01"
TOKEN = base64.urlsafe_b64encode(hashlib.sha256(CA).digest()).rstrip(b"=")
HWID = b"X-HWID: aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
AUTH = b"Authorization: Bearer " + TOKEN
PANEL = (b"GET /v1/local/addresses HTTP/1.1\r\nHost: panel.example.invalid:24317\r\n"
         b"Connection: close\r\nAccept-Encoding: gzip\r\nAccept: application/json\r\n"
         b"User-Agent: SYN443-Address/1\r\nSYN443-Accept-Usage: v1\r\n" + AUTH + b"\r\n\r\n")
DIRECT = (b"GET /source HTTP/1.1\r\nHost: access.example.invalid:24317\r\nConnection: close\r\n"
          b"Accept-Encoding: gzip\r\nAccept: */*\r\nUser-Agent: SYN443-Subscription/1\r\n" + HWID + b"\r\n\r\n")
OK = b"INSTRUMENTATION_RESULT: localFeed=ok\r\nINSTRUMENTATION_CODE: -1\r\n"


class LocalFeedHttpsTest(unittest.TestCase):
    def setUp(self):
        self.console = self.enterContext(redirect_stdout(io.StringIO()))
        self.errors = self.enterContext(redirect_stderr(io.StringIO()))
        self.prepare = self.enterContext(patch.object(feed, "prepare"))
        self.guard = self.enterContext(patch.object(feed, "check_target"))
        self.enterContext(patch.object(feed.time, "time", return_value=100))
        self.adb = self.enterContext(patch.object(feed, "adb", return_value=b"100"))
        self.off = self.enterContext(patch.object(feed, "vpn_stopped", return_value=True))
        self.context = MagicMock()
        self.certs = self.enterContext(patch.object(feed, "certificates", return_value=(self.context, CA)))
        self.socket = self.enterContext(patch.object(feed.socket, "socket"))
        self.server = self.socket.return_value.__enter__.return_value
        self.server.getsockname.return_value = ("127.0.0.1", PORT)
        self.tls = self.context.wrap_socket.return_value.__enter__.return_value
        self.tls.selected_alpn_protocol.return_value = "http/1.1"
        self.tls.recv.side_effect = [PANEL[:53], PANEL[53:], DIRECT, PANEL, PANEL]
        self.process = self.enterContext(patch.object(feed, "process"))
        self.child = self.process.return_value.__enter__.return_value
        self.chunks = [OK[:11], OK[11:]]
        self.output = self.enterContext(patch.object(feed, "output", side_effect=self.blocks))
        factory = self.enterContext(patch.object(feed.selectors, "DefaultSelector"))
        self.selector = factory.return_value.__enter__.return_value
        self.incoming = [(SimpleNamespace(fileobj=self.server), 1)]
        self.done = [(SimpleNamespace(fileobj=self.child.stdout), 1)]
        self.selector.select.side_effect = [self.incoming] * 4 + [self.done] * 3 + [[]]

    def blocks(self, child, deadline, budget):
        yield from self.chunks

    def test_four_https_steps_and_public_ca_only(self):
        feed.run()
        self.prepare.assert_called_once_with()
        self.assertEqual(self.guard.call_count, 2)
        self.assertEqual(self.off.call_count, 2)
        self.socket.assert_called_once_with(feed.socket.AF_INET, feed.socket.SOCK_STREAM)
        self.server.bind.assert_called_once_with(("127.0.0.1", 0))
        self.process.assert_called_once_with("am", "instrument", "-w", "-e", "localFeedPort", str(PORT),
                                             "-e", "localFeedCa", base64.b64encode(CA).decode("ascii"),
                                             feed.DRIVER)
        self.assertEqual(self.output.call_args.args, (self.child, self.certs.call_args.args[0], 4096))
        self.assertEqual(self.context.wrap_socket.call_count, 4)
        for attempt in self.context.wrap_socket.call_args_list:
            self.assertEqual(attempt.kwargs, {"server_side": True})
        self.assertEqual(self.tls.sendall.call_count, 4)
        hop = uuid.UUID(fields=(0, 0, 2, 0, 0, 2))
        material = f"vless://{hop}@_:443?security=tls&sni=proxy.example.invalid#hop2"
        key = hashlib.sha256(material.encode()).hexdigest()
        for step, sent in enumerate(self.tls.sendall.call_args_list):
            headers, body = sent.args[0].split(b"\r\n\r\n", 1)
            lines = headers.decode("ascii").split("\r\n")
            self.assertEqual(lines[0], "HTTP/1.1 200 OK")
            self.assertIn(f"Content-Length: {len(body)}", lines)
            self.assertIn("Connection: close", lines)
            if step == 1:
                self.assertIn("Content-Type: text/plain", lines)
                self.assertIn("Content-Encoding: gzip", lines)
                self.assertIn("Subscription-Userinfo: upload=5; download=7; total=20", lines)
                self.assertEqual(gzip.decompress(body), (material.replace("@_", "@8.8.8.8") + "\n").encode())
            else:
                self.assertIn("Content-Type: application/json", lines)
                self.assertNotIn(b"Subscription-Userinfo", headers)
                address = "9.9.9.9" if step == 3 else "1.1.1.1"
                self.assertEqual(json.loads(body), {"version": 1, "exits": [{"key": key, "server": address}]})
            if step < 2:
                self.assertNotIn(b"SYN443-Feed-", headers)
            else:
                self.assertIn("SYN443-Feed-Access: v1;quota=ok;expires=0", lines)
                self.assertIn("SYN443-Feed-Age-Ms: " + ("60000" if step == 2 else "0"), lines)
                usage = "3;total=20;ageMs=60000" if step == 2 else "19;total=20;ageMs=0"
                self.assertIn("SYN443-Feed-Usage: v1;used=" + usage, lines)

    def test_wrong_origin_order_path_and_cross_origin_credentials_rejected(self):
        for step, data in (
            (0, DIRECT), (1, PANEL), (2, DIRECT), (3, DIRECT),
            (0, PANEL.replace(b"panel.", b"access.")), (1, DIRECT.replace(b"24317", b"24318")),
            (0, PANEL.replace(b"GET", b"POST")), (1, DIRECT.replace(b"/source", b"/source?query")),
            (0, PANEL.replace(TOKEN, TOKEN + b"=")), (1, DIRECT.replace(HWID, AUTH)),
            (0, PANEL.replace(AUTH, AUTH + b"\r\n" + HWID)), (1, DIRECT.replace(HWID, HWID + b"\r\n" + AUTH)),
            (0, PANEL.replace(AUTH, AUTH + b"\r\n" + AUTH.lower())),
            (0, PANEL.replace(b"SYN443-Accept-Usage: v1\r\n", b"")),
            (0, PANEL.replace(b"Usage: v1", b"Usage: v2")),
            (0, PANEL.replace(AUTH, AUTH + b"\r\nSYN443-Accept-Usage: v1")),
            (1, DIRECT.replace(HWID, HWID + b"\r\nSYN443-Accept-Usage: v1")),
            (1, DIRECT.replace(HWID, HWID + b"\r\nCookie: synthetic")),
            (0, PANEL.replace(b"gzip", b"identity")), (1, DIRECT.replace(b"close", b"keep-alive")),
            (1, DIRECT.replace(b"gzip", b"gzip, identity")), (1, DIRECT.replace(b"gzip", b"br")),
            (1, DIRECT.replace(b"Accept-Encoding: gzip\r\n", b"")),
            (0, PANEL.replace(b"application/json", b"*/*")), (1, DIRECT.replace(b"/1\r\n", b"/2\r\n")),
            (0, PANEL.replace(b"\r\n", b"\n")), (1, DIRECT + b"body"), (0, PANEL + DIRECT),
        ):
            with self.subTest(step=step), self.assertRaises(feed.FixtureError):
                feed.validate_request(data, step, PORT, CA)

    def test_guard_and_vpn_precede_listener_and_instrumentation(self):
        self.prepare.side_effect = feed.FixtureError("denied")
        self.assertEqual(feed.main(), 1)
        self.prepare.side_effect = None
        self.off.return_value = False
        self.assertEqual(feed.main(), 1)
        self.certs.assert_not_called()
        self.adb.assert_not_called()
        self.socket.assert_not_called()
        self.off.return_value = True
        self.guard.side_effect = feed.FixtureError("denied")
        self.assertEqual(feed.main(), 1)
        self.adb.assert_not_called()
        self.process.assert_not_called()

    def test_reject_invalid_public_ca_or_port_before_adb(self):
        for port, ca in ((443, CA), (65536, CA), (PORT, b""), (PORT, b"x" * 3073)):
            self.server.getsockname.return_value = ("127.0.0.1", port)
            self.certs.return_value = (self.context, ca)
            self.assertEqual(feed.main(), 1)
        self.process.assert_not_called()

    def test_receipt_alone_or_extra_connections_cannot_pass(self):
        self.selector.select.side_effect = [self.done] * 3
        self.assertEqual(feed.main(), 1)
        self.selector.select.side_effect = [self.incoming] * 4 + [self.done] * 3 + [self.incoming]
        self.assertEqual(feed.main(), 1)
        self.assertEqual(self.tls.sendall.call_count, 4)
        self.assertFalse(self.console.getvalue())

    def test_fragmented_empty_stream_does_not_block_following_https(self):
        def interleaved(*args):
            yield b"\r\nINSTRUMENTATION_RE"
            self.assertEqual(self.tls.sendall.call_count, 1)
            yield b"SULT: stream=\r\n\n"
            self.assertEqual(self.tls.sendall.call_count, 4)
            yield OK + b"\n"

        self.output.side_effect = interleaved
        self.selector.select.side_effect = [self.done, self.incoming, self.done] + [self.incoming] * 3 + [
            self.done, self.done, []]
        feed.run()
        self.assertEqual(self.tls.sendall.call_count, 4)

    def test_guest_clock_waits_for_fixed_issuance_before_first_socket(self):
        self.adb.side_effect = [b"98", b"100"]
        with patch.object(feed.time, "sleep") as pause:
            feed.run()
        pause.assert_called_once_with(2)
        self.assertEqual(self.adb.call_count, 2)
        for call in self.adb.call_args_list:
            self.assertEqual(call.args, ("shell", "date", "+%s"))
            self.assertTrue(0 < call.kwargs["timeout"] <= 5)
        self.process.assert_called_once()
        self.assertEqual(self.server.accept.call_count, 4)

    def test_clock_outside_window_stalled_or_invalid_never_launches_driver(self):
        self.adb.side_effect = [b"84", b"116", b"private", b"99", b"99", b"99", b"99"]
        with patch.object(feed.time, "sleep"):
            for _ in range(4):
                self.assertEqual(feed.main(), 1)
        self.process.assert_not_called()
        self.server.accept.assert_not_called()
        self.assertIn("clock outside fixture window", self.errors.getvalue())
        self.assertIn("invalid emulator clock", self.errors.getvalue())
        self.assertIn("clock did not reach", self.errors.getvalue())
        self.assertNotIn("private", self.errors.getvalue())

    def test_clock_obeys_overall_deadline_before_adb_or_sleep(self):
        with patch.object(feed.time, "sleep") as pause:
            with self.assertRaises(feed.FixtureError):
                feed.await_issuance(100, time.monotonic() - 1)
            self.adb.assert_not_called()
            self.adb.return_value = b"95"
            with self.assertRaisesRegex(feed.FixtureError, "clock did not reach"):
                feed.await_issuance(100, time.monotonic() + 2)
            pause.assert_not_called()

    def test_socket_failures_report_fixed_phases_without_raw_errors_or_retries(self):
        for method, error, phase in (
            (self.server.accept, OSError("private"), "accept unavailable"),
            (self.context.wrap_socket, ssl.SSLError("private"), "handshake TLS error"),
            (self.tls.recv, ConnectionResetError("private"), "read peer closed"),
            (self.tls.sendall, BrokenPipeError("private"), "write peer closed"),
        ):
            with self.subTest(phase):
                self.selector.select.side_effect = [self.incoming]
                self.server.accept.reset_mock()
                self.tls.recv.side_effect = [PANEL]
                method.side_effect = error
                self.assertEqual(feed.main(), 1)
                self.server.accept.assert_called_once()
                self.assertIn("HTTPS exchange 1 " + phase, self.errors.getvalue())
                self.assertNotIn("private", self.errors.getvalue())
                method.side_effect = None

    def test_only_known_tls_reasons_reach_the_log(self):
        for reason, expected in (("SSLV3_ALERT_CERTIFICATE_EXPIRED", "certificate lifetime"),
                                 ("TLSV1_ALERT_UNKNOWN_CA", "unknown CA"), ("private", "TLS error")):
            error = ssl.SSLError("private")
            error.reason = reason
            self.selector.select.side_effect = [self.incoming]
            self.context.wrap_socket.side_effect = error
            self.assertEqual(feed.main(), 1)
            self.assertIn("HTTPS exchange 1 handshake " + expected, self.errors.getvalue())
            self.assertNotIn("private", self.errors.getvalue())

    def test_android_failure_category_survives_fragmented_output_after_alert(self):
        failed = OK.replace(b"=ok", b"=tls").replace(b"-1", b"0")
        self.selector.select.side_effect = [self.done, self.incoming]
        self.output.side_effect = [(x for x in [failed[:9]]), (x for x in [failed[9:]])]
        self.context.wrap_socket.side_effect = ConnectionResetError("private")
        self.assertEqual(feed.main(), 1)
        self.assertIn("handshake peer closed (Android tls)", self.errors.getvalue())
        self.assertNotIn("private", self.errors.getvalue())
        self.assertEqual(self.output.call_args.args[2], 4096 - 9)
        self.assertLessEqual(self.output.call_args.args[1], time.monotonic() + 3)
        self.process.assert_called_once()
        self.server.accept.assert_called_once()

    def test_drain_cannot_excuse_failure_or_disclose_malformed_output(self):
        failed = OK.replace(b"=ok", b"=transport").replace(b"-1", b"0")
        for raw in (OK, failed * 2, failed + b"private", failed.replace(b"transport", b"private"),
                    failed.replace(b"CODE: 0", b"CODE: -1")):
            self.selector.select.side_effect = [self.incoming]
            self.chunks = [raw]
            self.context.wrap_socket.side_effect = ConnectionResetError("private")
            self.assertEqual(feed.main(), 1)
        self.assertNotIn("private", self.errors.getvalue())
        self.assertNotIn("(Android", self.errors.getvalue())
        self.assertEqual(self.errors.getvalue().count("handshake peer closed"), 5)

    def test_drain_bound_or_timeout_preserves_first_failure(self):
        self.assertEqual(feed.failed_exchange_detail(self.child, b"x" * 4096, time.monotonic() + 100), "")
        self.output.assert_not_called()
        self.selector.select.side_effect = [self.incoming]
        self.output.side_effect = [(x for x in []), feed.FixtureError("private")]
        self.context.wrap_socket.side_effect = ssl.SSLError("private")
        self.assertEqual(feed.main(), 1)
        self.assertNotIn("private", self.errors.getvalue())
        self.assertIn("handshake TLS error", self.errors.getvalue())

    def test_exchange_error_reports_only_stage_and_step(self):
        self.selector.select.side_effect = [self.incoming]
        self.context.wrap_socket.side_effect = OSError("private")
        self.assertEqual(1, feed.main())
        self.assertIn("HTTPS exchange 1 handshake unavailable", self.errors.getvalue())
        self.assertNotIn("private", self.errors.getvalue())
        self.tls.sendall.assert_not_called()

    def test_deadline_and_request_size_fail_closed(self):
        self.selector.select.side_effect = [[]]
        self.assertEqual(feed.main(), 1)
        self.selector.select.side_effect = [self.incoming]
        self.tls.recv.side_effect = [b"a" * feed.REQUEST_LIMIT, b"b"]
        self.assertEqual(feed.main(), 1)
        self.selector.select.side_effect = [self.incoming]
        self.tls.recv.side_effect = [b"GET /source", b""]
        self.assertEqual(feed.main(), 1)
        self.selector.select.side_effect = [self.incoming]
        self.tls.selected_alpn_protocol.return_value = None
        self.assertEqual(feed.main(), 1)
        self.tls.sendall.assert_not_called()

    def test_receipts_allow_only_exact_result_and_fixed_failure_names(self):
        for stage in (b"unsupported", b"document", b"transport", b"observe", b"journal", b"restore",
                      b"capacity", b"cancelled", b"deadline", b"dns", b"tls", b"eof", b"protocol"):
            failure = OK.replace(b"=ok", b"=" + stage).replace(b"-1", b"0")
            with self.assertRaisesRegex(feed.FixtureError, "instrumentation rejected " + stage.decode() + "$"):
                feed.receipt(failure)
        stream = b"INSTRUMENTATION_RESULT: stream=\n"
        feed.receipt(OK.replace(b"INSTRUMENTATION_CODE:", stream + b"INSTRUMENTATION_CODE:"))
        for data in (b"", OK + OK, OK.replace(b"-1", b"0"), OK + b"unknown", OK.replace(b"ok", b"journal"),
                     stream * 2 + OK, stream[:-1] + b"extra\n" + OK, OK + stream,
                     b"INSTRUMENTATION_STATUS: extra=\n" + OK, OK + b"INSTRUMENTATION_CODE: 0\n"):
            with self.assertRaisesRegex(feed.FixtureError, "unexpected feed instrumentation receipt"):
                feed.receipt(data)
        self.selector.select.side_effect = [self.done] * 2
        self.chunks = [OK.replace(b"=ok", b"=untrusted")]
        self.assertEqual(feed.main(), 1)
        self.certs.side_effect = OSError("untrusted")
        self.assertEqual(feed.main(), 1)
        self.assertNotIn("untrusted", self.console.getvalue() + self.errors.getvalue())


class LocalFeedCertificateTest(unittest.TestCase):
    def test_ephemeral_key_directory_is_removed_including_signing_failure(self):
        paths = []

        def openssl(command, *, cwd, stdin, stdout, stderr, timeout, check):
            self.assertEqual(command[0], "openssl")
            self.assertEqual(cwd.stat().st_mode & 0o777, 0o700)
            self.assertTrue(check and 0 < timeout <= 12)
            self.assertEqual((stdin, stdout, stderr), (feed.subprocess.DEVNULL,) * 3)
            paths.append(cwd)
            if "-x509" in command:
                (cwd / "ca.pem").write_text(ssl.DER_cert_to_PEM_cert(CA), encoding="ascii")
            if command[1] == "x509":
                extensions = (cwd / "leaf.ext").read_text(encoding="ascii")
                self.assertIn("subjectAltName=DNS:panel.example.invalid,DNS:access.example.invalid", extensions)
                if len(paths) == 6:
                    raise OSError("signing failed")

        with patch.object(feed.subprocess, "run", side_effect=openssl), patch.object(feed.ssl, "SSLContext") as tls:
            context, ca = feed.certificates(time.monotonic() + 30)
            self.assertEqual(ca, CA)
            self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
            context.set_alpn_protocols.assert_called_once_with(["http/1.1"])
            context.load_cert_chain.assert_called_once_with(paths[0] / "leaf.pem", paths[0] / "leaf.key")
            self.assertIs(context, tls.return_value)
            with self.assertRaises(OSError):
                feed.certificates(time.monotonic() + 30)
        self.assertEqual(len(paths), 6)
        self.assertNotEqual(paths[0], paths[3])
        self.assertFalse(any(path.exists() for path in paths))


if __name__ == "__main__":
    unittest.main()
