import contextlib
import io
import json
import subprocess
import unittest
from unittest.mock import patch

import syn443ctl


class NetBirdViewControlTest(unittest.TestCase):
    def test_closed_view_survives_android_shell_quoting_and_is_only_queued(self):
        request = syn443ctl.view_argument("diagnostics", 63, "test-view")
        reply = {"pending": True, "section": "diagnostics", "page": 63, "request": "test-view"}
        output = ("Result: Bundle[{ok=true, json=" + json.dumps(reply) + "}]\n").encode()
        with patch("syn443ctl.subprocess.run", return_value=subprocess.CompletedProcess([], 0, output, b"")) as run:
            actual = syn443ctl.Device("synthetic-device", 3).call("netbird-view", request)
        self.assertEqual(actual, reply)
        self.assertEqual(run.call_args.args[0][-2:], ["--arg", "'" + request + "'"])
        self.assertNotIn("checked", actual)

    def test_malformed_view_and_nonview_options_never_invoke_adb(self):
        valid = syn443ctl.view_argument("peers", 0, "test-view")
        invalid = [None, "{}", valid + "{}", valid.replace('"page":0', '"page":64'),
                   valid.replace('"page":0', '"page":true'), valid.replace('"page":0', '"page":"0"'),
                   valid.replace('"request":"test-view"', '"page":0'),
                   valid.replace("test-view", "'$(command)"), valid.replace("test-view", "é"), " " * 1025]
        for raw in invalid:
            with patch("syn443ctl.subprocess.run") as run:
                with self.assertRaises(syn443ctl.ControlError):
                    syn443ctl.Device("synthetic-device", 3).call("netbird-view", raw)
                run.assert_not_called()
        for options in (["netbird-view"], ["netbird-view", "--section", "peers"],
                        ["netbird-status", "--page", "0"], ["vpn-start", "--section", "peers", "--page", "0"]):
            with patch("syn443ctl.subprocess.run") as run, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(syn443ctl.main(["--serial", "synthetic-device", *options]), 2)
                run.assert_not_called()

    def test_cli_view_dispatches_once_and_does_not_probe_or_poll(self):
        receipt = {"pending": True, "section": "peers", "page": 1, "request": "test-view"}
        with patch("syn443ctl.secrets.token_hex", return_value="test-view"), \
                patch.object(syn443ctl.Device, "call", return_value=receipt) as call, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(syn443ctl.main(["--serial", "synthetic-device", "netbird-view", "--section", "peers", "--page", "1"]), 0)
        call.assert_called_once_with("netbird-view", syn443ctl.view_argument("peers", 1, "test-view"))
        self.assertEqual(json.loads(output.getvalue())["result"], receipt)

    def _cli_view(self, raw, section, page, receipt, reverse, code):
        fields = (b"json=" + raw + b", ok=true") if reverse else (b"ok=true, json=" + raw)
        wire = b"Result: Bundle[{" + fields + b"}]\n"
        args = ["--serial", "synthetic", *(["--receipt"] if receipt else []),
                "netbird-view", "--section", section, "--page", str(page)]
        with patch("syn443ctl.secrets.token_hex", return_value="test-view"), \
                patch("syn443ctl.subprocess.run", return_value=subprocess.CompletedProcess([], 0, wire, b"")) as run, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(syn443ctl.main(args), code)
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0][-2:], ["--arg", "'" + syn443ctl.view_argument(section, page, "test-view") + "'"])
        return json.loads(out.getvalue())

    def test_cli_view_matches_both_bundle_orders_at_page_boundaries(self):
        for section, page in (("peers", 0), ("diagnostics", 63)):
            ack = {"request": "test-view", "page": page, "section": section, "pending": True}
            for receipt in (False, True):
                for reverse in (False, True):
                    with self.subTest(section=section, receipt=receipt, reverse=reverse):
                        result = self._cli_view(json.dumps(ack).encode(), section, page, receipt, reverse, 0)
                        expected = {"schemaVersion": 2 if receipt else 1, "operation": "netbird-view", "result": ack}
                        if receipt:
                            expected.update(state="accepted", revision=None)
                        self.assertEqual(result, expected)

    def test_cli_view_rejects_unbound_or_ambiguous_ack_without_disclosure_or_retry(self):
        ack = {"pending": True, "section": "peers", "page": 1, "request": "test-view"}
        invalid = [
            json.dumps({**ack, **change}).encode() for change in (
                {"request": "private-stale"}, {"section": "diagnostics"}, {"page": 0},
                {"page": True}, {"page": 1.0}, {"page": "1"}, {"pending": 1}, {"pending": False},
                {"private": "extra"}, {"jobId": "ab" * 16},
            )
        ]
        invalid.extend(json.dumps({k: v for k, v in ack.items() if k != field}).encode() for field in ack)
        invalid.append(b'{"request":"private-stale",' + json.dumps(ack).encode()[1:])
        for index, raw in enumerate(invalid):
            for receipt in (False, True):
                for reverse in (False, True):
                    with self.subTest(index=index, receipt=receipt, reverse=reverse):
                        result = self._cli_view(raw, "peers", 1, receipt, reverse, 5)
                        expected = {"schemaVersion": 2 if receipt else 1, "operation": "netbird-view",
                                    "error": "invalid_reply"}
                        if receipt:
                            expected.update(state="unknown", revision=None)
                        self.assertEqual(result, expected)

    def test_cancel_requires_the_displayed_job_and_only_queues_the_command(self):
        job = "cd" * 16
        reply = b'Result: Bundle[{ok=true, json={"pending":true}}]\n'
        with patch("syn443ctl.subprocess.run", return_value=subprocess.CompletedProcess([], 0, reply, b"")) as run, contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(syn443ctl.main(["--serial", "usb-fixture", "netbird-cancel", "--job-id", job]), 0)
        self.assertEqual(run.call_args.args[0][-4:], ["--method", "netbird-cancel", "--arg", job])
        self.assertEqual(json.loads(output.getvalue())["result"], {"pending": True})
        for args in (["netbird-cancel"], ["netbird-cancel", "--job-id", "not-a-job"], ["vpn-start", "--job-id", job]):
            with patch("syn443ctl.subprocess.run") as run, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(syn443ctl.main(["--serial", "usb-fixture", *args]), 2)
                run.assert_not_called()

    def test_older_and_locked_clients_do_not_advertise_addressed_cancellation(self):
        for state, supported in (({}, False), ({"phase": "NeedsUnlock"}, False), ({"netbirdDiagnosticCancellation": True}, True)):
            with patch.object(syn443ctl.Device, "call", return_value=state), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(syn443ctl.main(["--serial", "usb-fixture", "capabilities"]), 0)
            self.assertEqual("netbird-cancel" in json.loads(out.getvalue())["result"]["operations"], supported)

    def test_overlay_query_requires_a_supported_apk_and_closed_provider_status(self):
        cmd = ["--serial", "usb-fixture", "overlay-status", "--provider", "tailscale"]
        def result(raw):
            return subprocess.CompletedProcess([], 0, raw, b"")
        legacy = result(b"Result: null")
        with patch("syn443ctl.subprocess.run", return_value=legacy) as run, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(syn443ctl.main(cmd), 4)
        self.assertEqual(run.call_count, 1)
        self.assertIn("gettype", run.call_args.args[0])
        self.assertEqual(json.loads(out.getvalue())["error"], "unsupported_by_device")
        detected = result(b"Result: application/vnd.syn443.overlay-status-v1")
        expected = {"schemaVersion": 1, "provider": "tailscale", "implementation": "not_implemented"}
        for value, code in [(expected, 0), (dict(expected, control="connected"), 5),
                            (dict(expected, provider="zerotier"), 5), (dict(expected, schemaVersion=True), 5),
                            (dict(expected, private="private-fixture"), 5)]:
            reply = result(("Result: Bundle[{ok=true, json=" + json.dumps(value) + "}]").encode())
            with patch("syn443ctl.subprocess.run", side_effect=[detected, reply]) as run, contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(syn443ctl.main(cmd), code)
            self.assertEqual(run.call_args.args[0][-4:], ["--method", "overlay-status", "--arg", "tailscale"])
            self.assertNotIn("private-fixture", out.getvalue())
            if code == 0:
                self.assertEqual(json.loads(out.getvalue())["result"], expected)

    def test_overlay_health_is_opt_in_and_filters_invalid_scopes_and_private_fields(self):
        cmd = ["--serial", "usb-fixture", "overlay-health", "--provider", "netbird"]
        compact = dict(schemaVersion=1, provider="netbird", implementation="available",
                       configured=True, control="connected", controlTransport="direct")
        detailed = dict(compact, network="assigned", peerScope="page", dataPlane="connected_peers",
                        peerPath="mixed", routes="failed")
        with self.assertRaises(syn443ctl.ControlError):
            syn443ctl.overlay_health("netbird", detailed)
        with self.assertRaises(syn443ctl.ControlError):
            syn443ctl.overlay_health("netbird", compact, detailed=True)
        for provider in ("tailscale", "zerotier"):
            planned = {"schemaVersion": 1, "provider": provider, "implementation": "not_implemented"}
            self.assertEqual(syn443ctl.overlay_health(provider, planned, detailed=True), planned)
            with self.assertRaises(syn443ctl.ControlError):
                syn443ctl.overlay_health(provider, dict(planned, peerPath="unknown"), detailed=True)

        def result(raw):
            return subprocess.CompletedProcess([], 0, raw, b"")

        def reply(data):
            return result(("Result: Bundle[{ok=true, json=" + json.dumps(data) + "}]").encode())

        detected = result(b"Result: application/vnd.syn443.overlay-health-v1")
        for value, code in [
            (detailed, 0), (dict(detailed, dataPlane="no_peers", peerPath="unknown", peerScope="all"), 0),
            (dict(detailed, network="unknown"), 5), (dict(detailed, dataPlane="unknown"), 5),
            (dict(detailed, dataPlane="no_connected_peers"), 5), (dict(detailed, peerScope="unknown"), 5),
            (dict(detailed, peerPath="unknown"), 5), (dict(detailed, dataPlane="no_peers", peerPath="unknown"), 5),
            (dict(detailed, controlTransport="unknown"), 5), (dict(detailed, routes="synthetic-private"), 5),
            (dict(detailed, controlTransport="vless"), 5),
            (dict(detailed, control="unknown", controlTransport="unknown"), 5),
            (dict(detailed, address="synthetic-private"), 5),
        ]:
            with patch("syn443ctl.subprocess.run", side_effect=[detected, reply(value)]) as run, \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(syn443ctl.main(cmd), code)
            self.assertEqual(run.call_args.args[0][-4:], ["--method", "overlay-health", "--arg", "netbird"])
            self.assertNotIn("synthetic-private", out.getvalue())
            if code == 0:
                self.assertEqual(json.loads(out.getvalue())["result"], value)
        for supported in (False, True):
            capabilities = dict(schemaVersion=1, operations=list(syn443ctl.LOCAL_READ_BASE),
                                optionalOperations=["overlay-health"] if supported else ["overlay-status"])
            with patch("syn443ctl.subprocess.run", side_effect=[reply(capabilities), reply(detailed)]) as run, \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(syn443ctl.main(["--local-read", *cmd]), 0 if supported else 4)
            self.assertEqual(run.call_count, 2 if supported else 1)
            for call in run.call_args_list:
                self.assertIn(syn443ctl.LOCAL_READ_URI, call.args[0])

    def test_overlay_compatibility_rejects_inconsistent_current_transport(self):
        report = dict(schemaVersion=1, provider="netbird", implementation="available",
                      configured=True, control="connected", controlTransport="vless")
        self.assertEqual(syn443ctl.overlay_health("netbird", report), report)
        for bad in (dict(report, configured=False), dict(report, control="unknown"),
                    dict(report, controlTransport="relay"), dict(report, peer="private-fixture")):
            with self.assertRaises(syn443ctl.ControlError):
                syn443ctl.overlay_health("netbird", bad)
        for args in (["overlay-status"], ["vpn-start", "--provider", "netbird"], ["overlay-status", "--provider", "other"]):
            with patch("syn443ctl.subprocess.run") as run, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(syn443ctl.main(["--serial", "usb-fixture", *args]), 2)
            run.assert_not_called()
