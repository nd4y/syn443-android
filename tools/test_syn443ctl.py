import contextlib
import base64
import hashlib
import io
import json
import subprocess
import traceback
import unittest
from unittest.mock import patch

import syn443ctl


class AdbControlTest(unittest.TestCase):
    def test_addressed_route_jobs_issue_one_call_and_match_the_exact_job(self):
        key = "1a" * 16
        stamp = "33333333-2222-4444-8888-777777777777"
        for op, state, argument, status in (
            ("route-job-start", "queued", "route-2", "accepted"),
            ("route-job-status", "running", key, "accepted"),
            ("route-job-status", "finished", key, "completed"),
            ("route-job-status", "stale", key, "unknown"),
            ("route-job-cancel", "cancelling", key, "accepted"),
            ("route-job-cancel", "cancelled", key, "completed"),
        ):
            data = {"schemaVersion": 1, "jobId": key, "state": state}
            if state != "stale":
                data["configRevision"] = "ab" * 32
            start = op == "route-job-start"
            options = ["--route", argument, "--stamp", stamp] if start else ["--job-id", argument]
            output = ("Result: Bundle[{ok=true, json=" + json.dumps(data) + "}]").encode()
            with self.subTest(op=op, state=state), contextlib.redirect_stdout(io.StringIO()) as dest, \
                    patch.object(syn443ctl.Device, "_content_call", return_value=subprocess.CompletedProcess([], 0, output, b"")) as call:
                self.assertEqual(0, syn443ctl.main(["--serial", "fixture", "--receipt", op, *options]))
                self.assertEqual(json.loads(dest.getvalue()), dict(schemaVersion=2, operation=op, result=data,
                                                                    jobId=key, revision=data.get("configRevision"), state=status))
                call.assert_called_once()
                wire = argument + ":" + stamp if start else argument
                self.assertEqual(call.call_args.args[0][-4:], ["--method", op, "--arg", wire])

    def test_no_route_job_fallback_or_cross_job_results(self):
        key = "2b" * 16
        with patch.object(syn443ctl.Device, "_content_call") as call, contextlib.redirect_stdout(io.StringIO()):
            for arguments in (["route-job-cancel"], ["route-job-status", "--job-id", key + "a"],
                              ["route-job-start"], ["route-job-start", "--route", "route-1;echo"],
                              ["route-job-start", "--route", "route-1"],
                              ["route-job-start", "--route", "route-1", "--stamp", key],
                              ["route-job-start", "--route", "route-1", "--stamp", "bad;echo"],
                              ["route-job-status", "--job-id", key, "--stamp", key],
                              ["route-job-start", "--route", "route-1", "--job-id", key]):
                self.assertEqual(2, syn443ctl.main(["--serial", "fixture", *arguments]))
            self.assertEqual(4, syn443ctl.main(["--serial", "fixture", "--local-read", "route-job-cancel", "--job-id", key]))
            call.assert_not_called()
        base = dict(schemaVersion=1, state="running", jobId=key)
        for changes in (dict(jobId="c" * 32), dict(schemaVersion=True), dict(ticket="hidden"),
                        dict(configRevision="aa" * 31), dict(configRevision=None),
                        dict(state="unverified"), dict(state=[])):
            with patch.object(syn443ctl.Device, "call", return_value=dict(base, **changes)) as call, \
                    contextlib.redirect_stdout(io.StringIO()) as dest:
                self.assertEqual(5, syn443ctl.main(["--serial", "fixture", "route-job-status", "--job-id", key]))
                self.assertEqual("invalid_reply", json.loads(dest.getvalue())["error"])
                call.assert_called_once_with("route-job-status", key)

    def test_route_jobs_require_explicit_capability(self):
        for supported in (True, False, 1, None):
            with patch.object(syn443ctl.Device, "call", return_value={"addressedRouteJobs": supported}), \
                    contextlib.redirect_stdout(io.StringIO()) as dest:
                self.assertEqual(0, syn443ctl.main(["--serial", "fixture", "capabilities"]))
                operations = json.loads(dest.getvalue())["result"]["operations"]
                for op in syn443ctl.ROUTE_JOBS:
                    self.assertEqual(supported is True, op in operations)

    def test_login_reads_are_scoped_to_the_advertised_provider_and_closed_fields(self):
        base = {"schemaVersion": 1, "operations": list(syn443ctl.LOCAL_READ_BASE)}
        current = dict(base, optionalOperations=["auth-status"])
        public = {"schemaVersion": 1, "phase": "NEEDS_REAUTH", "reason": "ACCESS_DENIED",
                  "busy": False, "canReauthenticate": True}
        private = dict(public, pairCode="sensitive fixture", owner="sensitive fixture")
        for local, replies, expected in [
            (False, [private], 0), (True, [current, public], 0),
            (True, [base], 4), (True, [current, private], 5),
            (True, [current, dict(public, schemaVersion=True)], 5),
        ]:
            calls = []
            def reply(cmd, **kwargs):
                calls.append(cmd[cmd.index("--method") + 1])
                self.assertIn(syn443ctl.LOCAL_READ_URI if local else syn443ctl.URI, cmd)
                raw = ("Result: Bundle[{ok=true, json=" + json.dumps(replies[len(calls)-1]) + "}]").encode()
                return subprocess.CompletedProcess(cmd, 0, raw, b"")
            args = ["--serial", "synthetic"] + (["--local-read"] if local else []) + ["auth-status"]
            with patch("syn443ctl.subprocess.run", side_effect=reply), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(expected, syn443ctl.main(args))
            self.assertNotIn("sensitive fixture", out.getvalue())
            self.assertEqual(calls, (["capabilities"] if local else []) + (["auth-status"] if expected != 4 else []))
            if expected == 0:
                self.assertEqual(public, json.loads(out.getvalue())["result"])

    def test_login_status_cannot_promote_unknown_fields_or_an_earlier_busy_error(self):
        closed = syn443ctl.login_read_status
        for bad in ["sensitive fixture", [], {}, 1, None]:
            self.assertEqual({"schemaVersion": 1, "phase": "unknown", "reason": "unknown"},
                             closed({"phase":bad,"reason":"ACCESS_DENIED","busy":False}, False))
            self.assertEqual("unknown", closed({"phase":"BROWSER","reason":bad}, False)["reason"])
        self.assertEqual({"schemaVersion":1, "phase":"BROWSER","reason":"","busy":True},
                         closed({"phase":"BROWSER","reason":"ACCESS_DENIED","busy":True,"canReauthenticate":1}, False))

    def test_consented_overlay_negotiates_on_the_read_endpoint_before_asking_for_health(self):
        legacy = {"schemaVersion": 1, "operations": ["capabilities","status","logs"]}
        latest = dict(legacy, optionalOperations=["overlay-status"])
        health = {"schemaVersion":1,"provider":"netbird","implementation":"available","configured":True,
                  "control":"connected","controlTransport":"vless"}
        for caps, expected in [(legacy,4),(latest,0),(dict(legacy, optionalOperations=["bad value"]),5)]:
            payloads = [caps,health]
            def reply(command, **kwargs):
                self.assertEqual(command[command.index("--uri")+1], syn443ctl.LOCAL_READ_URI)
                self.assertEqual(command[command.index("--method")+1], "capabilities" if len(payloads)==2 else "overlay-status")
                raw = ("Result: Bundle[{ok=true, json="+json.dumps(payloads.pop(0))+"}]").encode()
                return subprocess.CompletedProcess(command,0,raw,b"")
            with patch("syn443ctl.subprocess.run", side_effect=reply), contextlib.redirect_stdout(io.StringIO()) as out:
                code = syn443ctl.main(["--serial","synthetic","--local-read","overlay-status","--provider","netbird"])
            self.assertEqual(code,expected)
            if code == 0:
                self.assertEqual(json.loads(out.getvalue())["result"]["controlTransport"],"vless")
            self.assertEqual(len(payloads),int(expected!=0))

    def test_consented_route_health_has_a_closed_schema_and_uses_only_the_read_endpoint(self):
        caps = {"schemaVersion": 1, "operations": list(syn443ctl.LOCAL_READ_BASE)}
        current = dict(caps, optionalOperations=["future-operation", "routes-status"])
        row = {"position": 1, "state": "working", "required": True, "ageMs": 0, "search": "VERIFIED"}
        good = {"schemaVersion": 1, "routes": [row, {"position": 2, "state": "off", "required": False}]}
        variants = [dict(row, position=True), dict(row, required=1), dict(row, ageMs=True), dict(row, ageMs=120001),
                    dict(row, ageMs=-1), dict(row, state=[]), dict(row, search="unexpected"), dict(row, position=2),
                    dict(row, label="private-test"), dict(row, state="failed"), {k: v for k, v in row.items() if k != "ageMs"}]
        cases = [(current, good, 0), (current, dict(good, routes=[]), 0), (caps, good, 4),
                 (current, dict(good, routes=[row] * 65), 5), (current, dict(good, extra="private-test"), 5)]
        cases.extend((current, dict(good, routes=[variant]), 5) for variant in variants)
        for capability, snapshot, expected in cases:
            with self.subTest(snapshot=snapshot, expected=expected):
                payloads = [capability, snapshot]

                def reply(command, **kwargs):
                    self.assertEqual(command[command.index("--uri") + 1], syn443ctl.LOCAL_READ_URI)
                    self.assertEqual(command[command.index("--method") + 1],
                                     "capabilities" if len(payloads) == 2 else "routes-status")
                    raw = ("Result: Bundle[{ok=true, json=" + json.dumps(payloads.pop(0)) + "}]").encode()
                    return subprocess.CompletedProcess(command, 0, raw, b"")

                with patch("syn443ctl.subprocess.run", side_effect=reply), contextlib.redirect_stdout(io.StringIO()) as out:
                    code = syn443ctl.main(["--serial", "synthetic", "--local-read", "routes-status"])
                self.assertEqual(code, expected)
                self.assertEqual(len(payloads), int(expected == 4))
                self.assertNotIn("private-test", out.getvalue())
                if code == 0:
                    self.assertEqual(json.loads(out.getvalue())["result"], snapshot)

    def test_stability_is_optional_closed_and_limited_to_granted_verified_routes(self):
        operation = "routes-stability-status"
        old = {"schemaVersion": 1, "operations": list(syn443ctl.LOCAL_READ_BASE),
               "optionalOperations": ["routes-status"]}
        current = dict(old, optionalOperations=["routes-status", operation])
        row = {"position": 1, "state": "working", "required": True, "ageMs": 120000, "search": "VERIFIED"}
        steady = dict(row, stability={"quality": "STEADY", "samples": 5})
        cases = [(operation, old, steady, 4), ("routes-status", current, steady, 5),
                 (operation, current, steady, 0), (operation, current, row, 0),
                 (operation, current, dict(steady, search="SEARCHING"), 5),
                 (operation, current, dict(steady, state="failed"), 5),
                 (operation, current, dict(steady, ageMs=120001), 5)]
        for quality, samples in (("INSUFFICIENT", 0), ("INSUFFICIENT", 1), ("DEGRADED", 5),
                                 ("STEADY", 3), ("STEADY", 4)):
            cases.append((operation, current, dict(row, stability={"quality": quality, "samples": samples}), 0))
        for value in [None, [], {}, dict(steady["stability"], id="private-test"),
                      {"quality": "DEGRADED", "samples": 0}, {"quality": "DEGRADED", "samples": 1},
                      {"quality": "INSUFFICIENT", "samples": -1},
                      {"quality": [], "samples": 3}, {"quality": "private-test", "samples": 3},
                      *[{"quality": "STEADY", "samples": n} for n in (2, 6, True, "3", 3.0)]]:
            cases.append((operation, current, dict(row, stability=value), 5))
        for method, caps, entry, expected in cases:
            with self.subTest(method=method, entry=entry, expected=expected):
                snapshot = {"schemaVersion": 1, "routes": [entry]}
                replies = [("capabilities", caps), (method, snapshot)]

                def reply(command, **kwargs):
                    name, data = replies.pop(0)
                    self.assertEqual(syn443ctl.LOCAL_READ_URI, command[command.index("--uri") + 1])
                    self.assertEqual(name, command[command.index("--method") + 1])
                    raw = ("Result: Bundle[{ok=true, json=" + json.dumps(data) + "}]").encode()
                    return subprocess.CompletedProcess(command, 0, raw, b"")

                with patch("syn443ctl.subprocess.run", side_effect=reply), contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(expected, syn443ctl.main(["--serial", "synthetic", "--local-read", method]))
                self.assertEqual(len(replies), int(expected == 4))
                self.assertNotIn("private-test", out.getvalue())
                if expected == 0:
                    self.assertEqual(snapshot, json.loads(out.getvalue())["result"])
        with patch("syn443ctl.subprocess.run") as adb, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(4, syn443ctl.main(["--serial", "synthetic", operation]))
            adb.assert_not_called()

    def test_consented_ingress_dependency_is_optional_closed_and_never_echoes_unknown_details(self):
        caps = {"schemaVersion": 1, "operations": list(syn443ctl.LOCAL_READ_BASE),
                "optionalOperations": ["routes-status"]}
        def dependency(remaining):
            return {"reason": "ingress_tcp_refused", "retryInMs": remaining}
        valid = [dependency(1), dependency(30000)]
        invalid = [None, [], {}, dependency(True), dependency("1"), dependency(1.0), dependency(0),
                   dependency(30001), dependency(2**63), dict(dependency(1), reason="synthetic-private-value"),
                   dict(dependency(1), host="synthetic-private-value")]
        for detail, expected in [(detail, 0) for detail in valid] + [(detail, 5) for detail in invalid]:
            with self.subTest(detail=detail):
                row = {"position": 1, "required": True, "state": "unverified", "ingressDependency": detail}
                snapshot = {"schemaVersion": 1, "routes": [row]}
                payloads = [caps, snapshot]
                def reply(command, **kwargs):
                    self.assertEqual(command[command.index("--uri") + 1], syn443ctl.LOCAL_READ_URI)
                    self.assertEqual(command[command.index("--method") + 1],
                                     "capabilities" if len(payloads) == 2 else "routes-status")
                    raw = ("Result: Bundle[{ok=true, json=" + json.dumps(payloads.pop(0)) + "}]").encode()
                    return subprocess.CompletedProcess(command, 0, raw, b"")
                with patch("syn443ctl.subprocess.run", side_effect=reply), contextlib.redirect_stdout(io.StringIO()) as out:
                    code = syn443ctl.main(["--serial", "synthetic", "--local-read", "routes-status"])
                self.assertEqual(expected, code)
                self.assertEqual([], payloads)
                self.assertNotIn("synthetic-private-value", out.getvalue())
                if code == 0:
                    self.assertEqual(snapshot, json.loads(out.getvalue())["result"])

    def test_consented_route_cooldown_is_discovered_and_accepts_only_ordinal_fresh_values(self):
        caps = {"schemaVersion": 1, "operations": list(syn443ctl.LOCAL_READ_BASE)}
        current = dict(caps, optionalOperations=["routes-status", "routes-cooldown-status"])
        row = {"position": 2, "state": "quarantined", "retryInMs": 36000,
               "evidenceAgeMs": 20, "evidenceCause": "connection_refused"}
        good = {"schemaVersion": 1, "availability": "current",
                "routes": [row, {"position": 4, "state": "revalidate", "retryInMs": 0}]}
        cases = [(current, good, 0), (current, dict(good, routes=[]), 0),
                 (current, dict(good, availability="unavailable", routes=[]), 0),
                 (current, dict(good, availability="unavailable"), 5), (caps, good, 4),
                 (current, dict(good, routes=[row, row]), 5), (current, dict(good, routes=[row] * 65), 5),
                 (current, dict(good, configRevision="private-test"), 5)]
        bad_rows = [dict(row, position=True), dict(row, position=65), dict(row, state="working"),
                    dict(row, retryInMs=0), dict(row, retryInMs=True), dict(row, retryInMs=600001),
                    dict(row, evidenceAgeMs=120001), dict(row, evidenceAgeMs=True),
                    dict(row, evidenceCause="private-test"), dict(row, receipt="private-test"),
                    {key: value for key, value in row.items() if key != "evidenceAgeMs"}]
        cases.extend((current, dict(good, routes=[invalid]), 5) for invalid in bad_rows)
        for capability, snapshot, expected in cases:
            with self.subTest(snapshot=snapshot, expected=expected):
                replies = [("capabilities", capability), ("routes-cooldown-status", snapshot)]

                def reply(command, **kwargs):
                    method, payload = replies.pop(0)
                    self.assertEqual(command[command.index("--uri") + 1], syn443ctl.LOCAL_READ_URI)
                    self.assertEqual(command[command.index("--method") + 1], method)
                    raw = ("Result: Bundle[{ok=true, json=" + json.dumps(payload) + "}]").encode()
                    return subprocess.CompletedProcess(command, 0, raw, b"")

                with patch("syn443ctl.subprocess.run", side_effect=reply), contextlib.redirect_stdout(io.StringIO()) as out:
                    code = syn443ctl.main(["--serial", "synthetic", "--local-read", "routes-cooldown-status"])
                self.assertEqual(code, expected)
                self.assertEqual(len(replies), int(expected == 4))
                self.assertNotIn("private-test", out.getvalue())
                if code == 0:
                    self.assertEqual(json.loads(out.getvalue())["result"], snapshot)
        with patch("syn443ctl.subprocess.run") as run, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(syn443ctl.main(["--serial", "synthetic", "routes-cooldown-status"]), 4)
            run.assert_not_called()

    def test_local_grant_uses_only_the_separate_read_endpoint(self):
        def invoke(operation, payload):
            wire = ("Result: Bundle[{ok=true, json=" + json.dumps(payload) + "}]").encode()
            with patch("syn443ctl.subprocess.run", return_value=subprocess.CompletedProcess([], 0, wire, b"")) as run, contextlib.redirect_stdout(io.StringIO()) as out:
                code = syn443ctl.main(["--serial", "synthetic", "--local-read", operation])
            self.assertEqual(run.call_args.args[0], ["adb", "-s", "synthetic", "shell", "content", "call", "--uri", syn443ctl.LOCAL_READ_URI, "--method", operation])
            return code, json.loads(out.getvalue())
        code, status = invoke("status", {"schemaVersion":1,"phase":"Online","reason":"required_https_ok","engineActive":True,
                                         "generation":4,"networkEpoch":-1,"address":"sensitive fixture"})
        self.assertEqual(code, 0)
        self.assertEqual(status["result"], {"phase":"Online","reason":"required_https_ok","engineActive":True,"generation":4})
        self.assertEqual(invoke("capabilities", {"schemaVersion":1,"operations":["capabilities","status","logs"]})[1]["result"]["access"], "local_read_grant")
        self.assertEqual(invoke("capabilities", {"schemaVersion":1,"operations":["status","connect"]})[0], 5)
        self.assertEqual(invoke("logs", {"events":[{"phase":"Recovering","code":"private fixture","target":"private fixture"}]})[1]["result"]["events"], [{"phase":"Recovering","code":"redacted"}])
        with patch("syn443ctl.subprocess.run") as run, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(syn443ctl.main(["--serial", "synthetic", "--local-read", "vpn-start"]), 4)
            run.assert_not_called()
        with patch("syn443ctl.subprocess.run", return_value=subprocess.CompletedProcess([], 0, b"Result: Bundle[{ok=false, error=local_consent_required}]", b"")), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(syn443ctl.main(["--serial", "synthetic", "--local-read", "status"]), 4)
            self.assertEqual(json.loads(out.getvalue())["error"], "local_consent_required")

    def test_debug_capabilities_never_advertise_grant_only_operations(self):
        local = ["config-render", "routes-cooldown-status", "routes-stability-status"]
        with patch.object(syn443ctl.Device, "call", return_value={"localConfigControl": True}) as call, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(syn443ctl.main(["--serial", "synthetic", "capabilities"]), 0)
        call.assert_called_once_with("status")
        advertised = json.loads(out.getvalue())["result"]["operations"]
        self.assertTrue(set(local).isdisjoint(advertised))
        self.assertTrue({"config-plan", "config-apply", "logs"} <= set(advertised))
        grant = {"schemaVersion": 1, "operations": ["capabilities", "status", "logs"], "optionalOperations": local}
        with patch.object(syn443ctl.Device, "call", return_value=grant), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(syn443ctl.main(["--serial", "synthetic", "--local-read", "capabilities"]), 0)
        self.assertEqual(json.loads(out.getvalue())["result"]["operations"], grant["operations"] + local)
        for operation in local:
            with patch.object(syn443ctl.Device, "call") as call, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(syn443ctl.main(["--serial", "synthetic", operation]), 4)
            call.assert_not_called()

    def test_logs_reject_malformed_snapshots_instead_of_reporting_an_empty_history(self):
        row = {"phase": "Recovering", "code": "network_changed", "sequence": 2**53 - 1}
        for size in (0, 64):
            snapshot = {"generation": 0, "events": [row] * size}
            self.assertEqual(syn443ctl.log_snapshot(snapshot), snapshot)
        for bad in ({}, {"events": None}, {"events": "private fixture"}, {"events": [row] * 65},
                    {"events": [row, None]}, {"events": [], "generation": True},
                    {"events": [dict(row, phase="private fixture")]}, {"events": [{"phase": "Online"}]},
                    {"events": [dict(row, code={})]}, {"events": [dict(row, sequence=2**53)]}):
            with self.subTest(snapshot=bad), patch.object(syn443ctl.Device, "call", return_value=bad), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(syn443ctl.main(["--serial", "synthetic", "logs"]), 5)
            self.assertEqual(json.loads(out.getvalue()), {"schemaVersion": 1, "operation": "logs", "error": "invalid_reply"})

    def test_follow_emits_only_changed_redacted_snapshots_until_the_deadline(self):
        first = {"eventSequence": 1, "events": [{"phase": "Online", "code": "private fixture", "label": "private fixture"}]}
        same = dict(first, private="other fixture")
        last = {"eventSequence": 2, "events": [{"phase": "Recovering", "code": "network_changed"}]}
        with patch.object(syn443ctl.Device, "call", side_effect=[first, same, last]) as call, \
                patch("syn443ctl.time.monotonic", side_effect=[0, 0, 2, 2, 4, 4, 5]), \
                patch("syn443ctl.time.sleep") as sleep, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(syn443ctl.main(["--serial", "synthetic", "--local-read", "logs", "--follow-seconds", "5"]), 0)
        self.assertEqual([item.args for item in call.call_args_list], [("logs",)] * 3)
        self.assertEqual([item.args for item in sleep.call_args_list], [(2,), (2,), (1,)])
        clean = {"eventSequence": 1, "events": [{"phase": "Online", "code": "redacted"}]}
        self.assertEqual([json.loads(line) for line in out.getvalue().splitlines()],
                         [{"schemaVersion": 1, "operation": "logs", "result": value} for value in (clean, last)])

    def test_follow_stops_on_invalid_next_reply_without_replaying_or_emitting_private_data(self):
        with patch.object(syn443ctl.Device, "call", side_effect=[{"events": []}, {"events": "private fixture"}]) as call, \
                patch("syn443ctl.time.monotonic", side_effect=[0, 0, 2]), patch("syn443ctl.time.sleep"), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(syn443ctl.main(["--serial", "synthetic", "logs", "--follow-seconds", "5"]), 5)
        self.assertEqual(call.call_count, 2)
        self.assertEqual([json.loads(line) for line in out.getvalue().splitlines()], [
            {"schemaVersion": 1, "operation": "logs", "result": {"events": []}},
            {"schemaVersion": 1, "operation": "logs", "error": "invalid_reply"}])

    def test_network_mode_negotiates_then_issues_one_safe_serial_scoped_command(self):
        stamp = "00000000-0000-4000-8000-000000000001"
        receipt = {"admitted": True, "generation": 5, "networkEpoch": 2}
        argv = ["--serial", "synthetic", "mode-set", "--stamp", stamp, "--mode", "WIFI", "--minutes", "15"]
        with patch.object(syn443ctl.Device, "supports_type", return_value=True), patch.object(syn443ctl.Device, "call", return_value=receipt) as call:
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(0, syn443ctl.main(argv))
        call.assert_called_once_with("mode-set", stamp + ":WIFI:15")
        self.assertEqual(receipt, json.loads(output.getvalue())["result"])
        with patch.object(syn443ctl.Device, "supports_type", return_value=False), patch.object(syn443ctl.Device, "call") as old:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(4, syn443ctl.main(argv))
            old.assert_not_called()
        for unsafe in (stamp + ":WIFI:0", stamp + ":AUTO:3", stamp + ":WIFI:5|other", stamp + ":WIFI:1441"):
            with patch("syn443ctl.subprocess.run") as transport, self.assertRaises(syn443ctl.ControlError):
                syn443ctl.Device("synthetic", 5).call("mode-set", unsafe)
            transport.assert_not_called()

    def test_network_mode_never_exposes_private_fields_or_invents_a_mode(self):
        stamp = "00000000-0000-4000-8000-000000000001"
        off = {"state": "unavailable", "networkEpoch": 3}
        self.assertEqual(off, syn443ctl.mode_reply("mode-get", off))
        live = dict(state="observed", effective="WIFI", source="manual", allowed=["WIFI"], maxMinutes=15,
                    generation=3, networkEpoch=2, stamp=stamp, remainingMs=40)
        self.assertEqual(live, syn443ctl.mode_reply("mode-get", live))
        for changes in ({"ssid": "synthetic"}, {"allowed": ["WIFI", "WIFI"]}, {"remainingMs": True},
                        {"stamp": "synthetic"}, {"effective": "invented"}, {"allowed": [{}]}):
            with self.assertRaises(syn443ctl.ControlError):
                syn443ctl.mode_reply("mode-get", dict(live, **changes))

    def test_adb_uses_explicit_device_and_never_interprets_provider_json(self):
        data = {"phase": "Off", "label": "ok=false, error=command_rejected"}
        for content in ("ok=true, json=" + json.dumps(data), "json=" + json.dumps(data) + ", ok=true"):
            encoded = ("Result: Bundle[{" + content + "}]\n").encode()
            with patch("syn443ctl.subprocess.run", return_value=subprocess.CompletedProcess([], 0, encoded, b"")) as run:
                actual = syn443ctl.Device("synthetic-device", 7).call("routes-check", "route-2")
            self.assertEqual(actual, data)
            self.assertEqual(run.call_args.args[0][0:3], ["adb", "-s", "synthetic-device"])
            self.assertEqual(run.call_args.args[0][-2:], ["--arg", "route-2"])
            self.assertEqual(run.call_args.kwargs["timeout"], 7)

    def test_rejection_and_transport_timeout_remain_distinct(self):
        with patch("syn443ctl.subprocess.run", return_value=subprocess.CompletedProcess([], 0,
                   b"Result: Bundle[{error=needs_unlock, ok=false}]\n", b"")):
            with self.assertRaises(syn443ctl.ControlError) as rejected:
                syn443ctl.Device("synthetic-device", 3).call("vpn-start")
        self.assertEqual((rejected.exception.code, rejected.exception.exit_status), ("needs_unlock", 4))
        with patch("syn443ctl.subprocess.run", side_effect=subprocess.TimeoutExpired([], 3)):
            with self.assertRaises(syn443ctl.ControlError) as timeout:
                syn443ctl.Device("synthetic-device", 3).call("status")
        self.assertEqual((timeout.exception.code, timeout.exception.exit_status), ("adb_timeout", 3))

    def test_managed_policy_lock_is_bound_to_debug_config_apply(self):
        payload = b'{"outbounds":[{"type":"direct","tag":"fixture"}]}'
        candidate = hashlib.sha256(payload).hexdigest()
        base, nonce = "ab" * 32, "cd" * 16
        for fields in ("ok=false, error=managed_policy_locked", "error=managed_policy_locked, ok=false"):
            wire = ("Result: Bundle[{" + fields + "}]\n").encode()
            for receipt in (False, True):
                args = ["--serial", "synthetic", *(["--receipt"] if receipt else []), "config-apply",
                        "--file", "fixture", "--expected-revision", base, "--expected-candidate", candidate]
                with self.subTest(receipt=receipt, fields=fields), \
                        patch("syn443ctl.config_input", return_value=(payload, candidate)), \
                        patch("syn443ctl.secrets.token_hex", return_value=nonce), \
                        patch.object(syn443ctl.Device, "_stage", return_value=True) as stage, \
                        patch("syn443ctl.subprocess.run", return_value=subprocess.CompletedProcess([], 0, wire, b"")) as run, \
                        contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(syn443ctl.main(args), 4)
                    run.assert_called_once()
                    self.assertEqual(run.call_args.args[0][-4:],
                                     ["--method", "config-apply-file", "--arg", f"{base}:{candidate}:{nonce}"])
                    self.assertEqual([entry.args for entry in stage.call_args_list], [
                        (syn443ctl.STAGE.format(nonce), base64.b64encode(payload) + b"\n"),
                        (syn443ctl.CLEANUP.format(nonce),),
                    ])
                    self.assertEqual(json.loads(out.getvalue()), {
                        "schemaVersion": 2, "operation": "config-apply", "state": "rejected",
                        "revision": None, "error": "managed_policy_locked",
                    } if receipt else {"schemaVersion": 1, "operation": "config-apply", "error": "command_rejected"})

    def test_managed_policy_lock_never_promotes_reads_plans_or_unverified_cleanup(self):
        wire = b"Result: Bundle[{error=managed_policy_locked, ok=false}]\n"
        response = subprocess.CompletedProcess([], 0, wire, b"")
        ticket = "none:" + "ab" * 32 + ":" + "cd" * 16
        for local, operation, argument in ((False, "config-plan", ticket), (False, "config-apply", None),
                                            (False, "status", None), (True, "status", None)):
            device = syn443ctl.Device("synthetic", 3, local_read=local)
            device.receipt = True
            with self.subTest(local=local, operation=operation), patch("syn443ctl.subprocess.run", return_value=response) as run:
                with self.assertRaises(syn443ctl.ControlError) as denied:
                    device.call(operation, argument)
                run.assert_called_once()
                self.assertEqual((denied.exception.code, denied.exception.exit_status), ("command_rejected", 4))
        device = syn443ctl.Device("synthetic", 3)
        device.receipt = True
        with patch.object(device, "_stage", side_effect=[True, False]) as stage, \
                patch("syn443ctl.subprocess.run", return_value=response) as run, \
                self.assertRaises(syn443ctl.ControlError) as uncertain:
            device.config("config-apply", b"{}", "none", hashlib.sha256(b"{}").hexdigest())
        self.assertEqual((uncertain.exception.code, uncertain.exception.exit_status), ("config_cleanup_unverified", 3))
        self.assertEqual(stage.call_count, 2)
        run.assert_called_once()

    def test_vpn_start_explains_foreground_policy_refresh_without_claiming_success(self):
        wire = b"Result: Bundle[{ok=false, error=policy_refresh_requires_foreground}]\n"
        for operation, expected in (
            ("vpn-start", {"error": "policy_refresh_requires_foreground",
                           "hint": "Open SYN443 to refresh the VPN policy, then connect."}),
            ("status", {"error": "command_rejected"}),
        ):
            with self.subTest(operation=operation), patch(
                "syn443ctl.subprocess.run", return_value=subprocess.CompletedProcess([], 0, wire, b"")
            ) as run, contextlib.redirect_stdout(io.StringIO()) as out:
                code = syn443ctl.main(["--serial", "synthetic", operation])
            self.assertEqual(code, 4)
            run.assert_called_once()
            self.assertEqual(json.loads(out.getvalue()), {"schemaVersion": 1, "operation": operation, **expected})

    def test_wifi_bundle_keeps_only_public_link_facts_and_portal_reason(self):
        link = {"transport": "WIFI", "homeProof": "verified", "ipv4Address": True,
                "ipv4Default": False, "ipv6Default": "invalid", "ssid": "private-fixture",
                "address": "private-fixture", "spkiSha256": "private-fixture"}
        state = {"desiredOn": True, "phase": "NoNetwork", "reason": "captive_portal", "physicalLink": link,
                 "events": [{"phase": "NoNetwork", "code": "captive_portal"}]}
        device = syn443ctl.Device("synthetic-device", 3)
        def snapshot():
            with patch.object(device, "call", side_effect=[state, {}]):
                return syn443ctl.bundle(device)
        result = snapshot()
        self.assertEqual(result["state"]["physicalLink"], {
            "transport": "WIFI", "homeProof": "verified", "ipv4Address": True, "ipv4Default": False})
        self.assertEqual(result["state"]["reason"], "captive_portal")
        self.assertEqual(result["events"][0]["code"], "captive_portal")
        self.assertNotIn("private-fixture", json.dumps(result))
        link.update(androidValidated=False, metered=True)
        state["events"].append({"phase": "Recovering", "code": "wifi_validation_refresh"})
        current = snapshot()
        self.assertIs(current["state"]["physicalLink"]["androidValidated"], False)
        self.assertIs(current["state"]["physicalLink"]["metered"], True)
        self.assertEqual(current["events"][-1]["code"], "wifi_validation_refresh")
        link.update(androidValidated=1, metered="private-fixture")
        self.assertEqual(result["state"]["physicalLink"], snapshot()["state"]["physicalLink"])
        link.update(androidValidated=False, metered=True)
        for transport in ("CELLULAR", "OTHER"):
            link["transport"] = transport
            self.assertTrue({"androidValidated", "metered", "homeProof"}.isdisjoint(snapshot()["state"]["physicalLink"]))
        state["desiredOn"] = False
        self.assertNotIn("physicalLink", snapshot()["state"])

    def test_bundle_omits_peers_labels_and_free_form_fields(self):
        state = {"generation": 5, "phase": "Recovering", "desiredOn": True,
                 "routeHealth": {"routes": [{"label": "synthetic route", "state": "working"}]}, "netbird": {"peers": ["synthetic peer"]},
                 "policyChecks": {"current": True, "ageMs": 3, "target": "example.invalid"},
                 "events": [{"phase": "Recovering", "code": "network_changed", "sequence": 1, "note": "example.invalid"},
                            {"phase": "Online", "code": "private_unknown_value"}]}
        resources = {"sampleAgeMs": 3, "processes": [{"role": "engine", "rssBytes": 4096, "command": "example.invalid"}]}
        with patch.object(syn443ctl.Device, "call", side_effect=[state,resources]):
            bundle = syn443ctl.bundle(syn443ctl.Device("synthetic-device", 3))
        serialized = json.dumps(bundle)
        for excluded in ("example.invalid", "synthetic route", "synthetic peer", "private_unknown_value"):
            self.assertNotIn(excluded, serialized)
        self.assertEqual(bundle["events"][1]["code"], "redacted")
        self.assertTrue(bundle["state"]["policyChecks"]["current"])
        self.assertEqual(bundle["routeCounts"], {"working": 1})
        self.assertEqual(bundle["resources"]["processes"], [{"role": "engine", "rssBytes": 4096}])

    def test_bad_arguments_never_call_adb_and_output_a_json_error(self):
        with patch("syn443ctl.subprocess.run") as run, contextlib.redirect_stdout(io.StringIO()) as output:
            code = syn443ctl.main(["--serial", "synthetic-device", "vpn-start", "--route", "route-2"])
        run.assert_not_called()
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(output.getvalue())["error"], "invalid_arguments")

    def test_local_routes_rejected_before_status_or_staging(self):
        source = {"panel": {"token": "synthetic-marker"}, "direct": {"url": "https://source.example/fixture"}}
        document = {"local_routes": {"subscriptions": [source]}, "outbounds": []}
        payload = json.dumps(document).encode()
        for operation in ("config-plan", "config-apply"):
            for receipt in (False, True):
                args = ["--serial", "synthetic", *(["--receipt"] if receipt else []), operation, "--file", "fixture"]
                if operation == "config-apply":
                    args += ["--expected-revision", "none", "--expected-candidate", hashlib.sha256(payload).hexdigest()]
                with self.subTest(operation=operation, receipt=receipt), \
                        patch("syn443ctl.open", return_value=io.BytesIO(payload), create=True), \
                        patch("syn443ctl.subprocess.run") as adb, patch.object(syn443ctl.Device, "_stage") as stage, \
                        contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(syn443ctl.main(args), 2)
                    adb.assert_not_called()
                    stage.assert_not_called()
                    expected = {"schemaVersion": 2 if receipt else 1, "operation": operation, "error": "invalid_config_file"}
                    if receipt:
                        expected.update(state="rejected", revision=None)
                    self.assertEqual(json.loads(out.getvalue()), expected)
                    self.assertEqual(err.getvalue(), "")

    def test_library_config_rejects_reserved_fields_without_adb(self):
        device = syn443ctl.Device("synthetic", 3)
        payloads = (b'{"local_routes":null}', br'{"\u006cocal\u005froutes":{}}',
                    b'{"wrapper":[{"LOCAL_ROUTES":false}]}', b'{"local_routes":{},"local_routes":null}')
        with patch.object(device, "_stage") as stage, patch("syn443ctl.subprocess.run") as adb:
            for operation in ("config-plan", "config-apply"):
                for payload in payloads:
                    with self.subTest(operation=operation):
                        with self.assertRaises(syn443ctl.ControlError) as rejected:
                            device.config(operation, payload, "none", hashlib.sha256(payload).hexdigest())
                        self.assertEqual(rejected.exception.code, "invalid_config_file")
            stage.assert_not_called()
            adb.assert_not_called()

    def test_provider_import_methods_are_not_cli_or_library_operations(self):
        device = syn443ctl.Device("synthetic", 3)
        payload = b'{"local_routes":{}}'
        for method in ("config-plan-file", "config-apply-file", "import", "import-file"):
            with self.subTest(method=method), patch("syn443ctl.subprocess.run") as adb, \
                    patch.object(device, "_stage") as stage, contextlib.redirect_stdout(io.StringIO()) as out, \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(syn443ctl.main(["--serial", "synthetic", method, "--file", "fixture"]), 2)
                self.assertEqual(json.loads(out.getvalue())["error"], "invalid_arguments")
                self.assertEqual(err.getvalue(), "")
                with self.assertRaises(syn443ctl.ControlError):
                    device.call(method, payload.decode())
                with self.assertRaises(syn443ctl.ControlError):
                    device.config(method, payload, "none", hashlib.sha256(payload).hexdigest())
                stage.assert_not_called()
                adb.assert_not_called()

    def test_config_input_does_not_chain_sensitive_read_or_parse_errors(self):
        location = "https://source.example/private-marker"
        for source in (OSError(location), io.BytesIO(b'{"url":"' + location.encode() + b'"'), io.BytesIO(b"\xff")):
            with patch("syn443ctl.open", side_effect=[source], create=True):
                try:
                    syn443ctl.config_input(location)
                except syn443ctl.ControlError as error:
                    self.assertEqual((error.code, error.exit_status), ("invalid_config_file", 2))
                    self.assertIsNone(error.__cause__)
                    self.assertIsNone(error.__context__)
                    self.assertNotIn(location, traceback.format_exc())
                else:
                    self.fail("invalid configuration accepted")

    def test_config_input_preserves_ordinary_bytes_and_size_limit(self):
        payload = b'{"outbounds":[{"type":"direct","tag":"local_routes"}]}'.ljust(syn443ctl.MAX_CONFIG)
        with patch("syn443ctl.open", return_value=io.BytesIO(payload), create=True):
            self.assertEqual(syn443ctl.config_input("fixture"), (payload, hashlib.sha256(payload).hexdigest()))
        with patch("syn443ctl.open", return_value=io.BytesIO(payload + b" "), create=True), self.assertRaises(syn443ctl.ControlError):
            syn443ctl.config_input("fixture")

    def test_config_is_staged_on_stdin_with_hashes_and_unique_cleanup(self):
        device = syn443ctl.Device("synthetic-device", 3)
        payload = b'{"outbounds":[{"type":"direct","tag":"fixture"}]}'
        base, candidate, nonce = "none", "b"*64, "a"*32
        planned = {"schemaVersion": 1, "baseRevision": base, "candidateRevision": candidate,
                   "generation": 0, "different": True, "written": False, "currentRevision": base,
                   "outboundCount": 1, "configuredCheckCount": 0}
        with patch("syn443ctl.secrets.token_hex", return_value=nonce), \
             patch.object(device, "_stage", return_value=True) as stage, patch.object(device, "call", return_value=planned) as call:
            self.assertEqual(device.config("config-plan", payload, base, candidate), planned)
        self.assertEqual(stage.call_args_list[0].args, (syn443ctl.STAGE.format(nonce), base64.b64encode(payload)+b"\n"))
        call.assert_called_once_with("config-plan", base+":"+candidate+":"+nonce)
        self.assertEqual(stage.call_args_list[1].args, (syn443ctl.CLEANUP.format(nonce),))

    def test_config_receipt_matches_operation_revision_and_android_bounds(self):
        base, candidate = "a" * 64, "b" * 64
        changed = {"schemaVersion": 1, "baseRevision": base, "candidateRevision": candidate,
                   "generation": (1 << 63) - 1, "different": True, "written": True, "currentRevision": candidate,
                   "outboundCount": 64, "configuredCheckCount": 16}
        self.assertEqual(syn443ctl.config_receipt("config-apply", changed, base, candidate), changed)
        unchanged = dict(changed, baseRevision=candidate, different=False, written=False)
        for operation in ("config-plan", "config-apply"):
            self.assertEqual(syn443ctl.config_receipt(operation, unchanged, candidate, candidate), unchanged)
        with self.assertRaises(syn443ctl.ControlError):
            syn443ctl.config_receipt("config-plan", changed, base, candidate)
        for key in changed:
            with self.subTest(missing=key), self.assertRaises(syn443ctl.ControlError):
                syn443ctl.config_receipt("config-apply", {k: v for k, v in changed.items() if k != key}, base, candidate)
        for mutation in ({"secret": "private fixture"}, {"schemaVersion": True}, {"schemaVersion": 2},
                         {"baseRevision": candidate}, {"candidateRevision": base}, {"currentRevision": base},
                         {"different": False}, {"written": False}, {"written": 1}, {"different": 1},
                         {"generation": -1}, {"generation": 1 << 63}, {"generation": True},
                         {"outboundCount": 0}, {"outboundCount": 65}, {"outboundCount": 1},
                         {"configuredCheckCount": 17}, {"configuredCheckCount": False}):
            with self.subTest(mutation=mutation), patch("syn443ctl.config_input", return_value=(b"{}", candidate)), \
                    patch.object(syn443ctl.Device, "_stage", return_value=True) as stage, \
                    patch.object(syn443ctl.Device, "call", return_value={**changed, **mutation}) as call, \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(syn443ctl.main(["--serial", "synthetic", "config-apply", "--file", "fixture",
                                                "--expected-revision", base, "--expected-candidate", candidate]), 5)
            self.assertEqual(call.call_count, 1)
            self.assertEqual(stage.call_count, 2)
            self.assertEqual(json.loads(out.getvalue()), {"schemaVersion": 1, "operation": "config-apply", "error": "invalid_reply"})

    def test_debug_config_and_log_replies_reject_duplicate_keys_and_invalid_utf8(self):
        device = syn443ctl.Device("synthetic", 3)
        for operation in ("config-plan", "config-apply", "logs"):
            for raw in (b'{"events":"private fixture","events":[]}', b'{"events":[],"private":"\xff"}'):
                wire = b"Result: Bundle[{ok=true, json=" + raw + b"}]\n"
                with patch("syn443ctl.subprocess.run", return_value=subprocess.CompletedProcess([], 0, wire, b"")), \
                        self.assertRaises(syn443ctl.ControlError) as refused:
                    device.call(operation)
                self.assertEqual((refused.exception.code, refused.exception.exit_status), ("invalid_reply", 5))


class CommandReceiptTest(unittest.TestCase):
    def invoke(self, *args, status=0, receipt=True):
        argv = ["--serial", "synthetic", *(["--receipt"] if receipt else []), *args]
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(syn443ctl.main(argv), status)
        return [json.loads(line) for line in output.getvalue().splitlines()]

    def test_opt_in_wraps_an_observation_or_intent_without_polling(self):
        revision = "de" * 32
        data = {"configRevision": revision, "phase": "Off", "generation": 42}
        for operation, state in (("status", "completed"), ("vpn-start", "accepted"),
                                 ("vpn-stop", "accepted"), ("vpn-resume", "accepted")):
            with self.subTest(operation=operation), patch.object(syn443ctl.Device, "call", return_value=data) as call:
                self.assertEqual(self.invoke(operation), [{"schemaVersion": 2, "operation": operation,
                    "state": state, "revision": revision, "result": data}])
                call.assert_called_once_with(operation, None)
        with patch.object(syn443ctl.Device, "call", return_value=data):
            self.assertEqual(self.invoke("status", receipt=False),
                             [{"schemaVersion": 1, "operation": "status", "result": data}])

    def test_plan_and_apply_use_the_verified_current_revision_only(self):
        base, candidate = "a" * 64, "b" * 64
        for applying in (False, True):
            operation = "config-apply" if applying else "config-plan"
            revision = candidate if applying else base
            options = ["--expected-revision", base, "--expected-candidate", candidate] if applying else []
            reply = {"schemaVersion": 1, "baseRevision": base, "candidateRevision": candidate,
                     "generation": 0, "different": True, "written": applying, "currentRevision": revision,
                     "outboundCount": 1, "configuredCheckCount": 0}
            responses = [reply] if applying else [{"configRevision": base}, reply]
            with patch("syn443ctl.config_input", return_value=(b"{}", candidate)), \
                    patch.object(syn443ctl.Device, "_stage", return_value=True) as stage, \
                    patch.object(syn443ctl.Device, "call", side_effect=responses) as call:
                item, = self.invoke(operation, "--file", "fixture", *options)
                self.assertEqual((item["state"], item["revision"]), ("completed", revision))
                self.assertEqual(call.call_count, len(responses))
                self.assertEqual(stage.call_count, 2)

    def test_consent_never_promotes_private_fields_or_unknown_job_handles(self):
        raw = {"schemaVersion": 1, "phase": "Online", "reason": "private fixture", "jobId": "a" * 32,
               "configRevision": "b" * 64, "deviceId": "private fixture", "policy": {"activeRevision": 4}}
        with patch.object(syn443ctl.Device, "call", return_value=raw) as call:
            self.assertEqual(self.invoke("--local-read", "status"), [{
                "schemaVersion": 2, "operation": "status", "state": "completed", "revision": None,
                "result": {"phase": "Online", "reason": "unknown"}}])
            call.assert_called_once_with("status")
        with patch.object(syn443ctl.Device, "call") as call:
            self.assertEqual(self.invoke("--local-read", "vpn-start", status=4), [{
                "schemaVersion": 2, "operation": "vpn-start", "state": "rejected", "revision": None,
                "error": "unsupported_operation"}])
            call.assert_not_called()

    def test_job_handle_must_come_from_the_matching_live_reply(self):
        job = "cd" * 16
        for state, expected in (("collecting", "accepted"), ("ready", "completed"), ("busy", "rejected")):
            with patch.object(syn443ctl.Device, "call", return_value={"state": state, "id": job}) as call:
                item, = self.invoke("support-bundle-collect")
                self.assertEqual((item["state"], item.get("jobId")), (expected, None if state == "busy" else job))
                self.assertEqual(call.call_count, 1)
        with patch.object(syn443ctl.Device, "call", return_value={"state": "cancelled", "id": job}) as call:
            item, = self.invoke("support-bundle-cancel", "--bundle-id", job)
            self.assertEqual((item["state"], item["jobId"]), ("completed", job))
            call.assert_called_once_with("support-bundle-cancel", job)
        with patch.object(syn443ctl.Device, "call", return_value={"state": "not_found"}) as call:
            item, = self.invoke("support-bundle-status", "--bundle-id", job)
            self.assertNotIn("jobId", item)
            call.assert_called_once_with("support-bundle-status", job)
        with patch.object(syn443ctl.Device, "call", return_value={"pending": True}) as call:
            item, = self.invoke("netbird-cancel", "--job-id", job)
            self.assertEqual(item["state"], "accepted")
            self.assertNotIn("jobId", item)
            call.assert_called_once_with("netbird-cancel", job)
        with patch.object(syn443ctl.Device, "call", return_value={"pending": False}) as call:
            item, = self.invoke("netbird-diagnose", status=5)
            self.assertEqual((item["state"], item["error"]), ("unknown", "invalid_reply"))
            self.assertEqual(call.call_count, 1)
        for active, stale, state, handle, expected in (
                (True, False, "preparing", job, job), (True, False, "running", job, job),
                (False, False, "running", job, None), (True, True, "running", job, None),
                (True, False, "running", job[:-1], None), (True, False, "completed", job, None)):
            data = {"netbird": {"active": active, "diagnostics": {"stale": stale, "state": state, "job_id": handle}}}
            with patch.object(syn443ctl.Device, "call", return_value=data) as call:
                item, = self.invoke("netbird-status")
                self.assertEqual(item.get("jobId"), expected)
                self.assertEqual(call.call_count, 1)

    def test_job_receipt_requires_a_real_handle_and_known_state(self):
        job = "bc" * 16
        for state, expected in (("queued", "accepted"), ("running", "accepted"), ("cancelling", "accepted"),
                                ("finished", "completed"), ("cancelled", "completed"), ("rejected", "rejected"),
                                ("stale", "unknown")):
            result = {"state": state, "jobId": job}
            self.assertEqual(syn443ctl.job_receipt_fields(result), {"state": expected, "jobId": job, "revision": None})
            result["configRevision"] = "ab" * 32
            self.assertEqual(syn443ctl.job_receipt_fields(result)["revision"], result["configRevision"])
            self.assertEqual(syn443ctl.receipt_fields("status", result, True), {"state": "completed", "revision": None})
        for invalid in (None, {}, {"state": "running"}, {"jobId": job}, {"state": [], "jobId": job},
                        {"state": "done", "jobId": job}, {"state": "queued", "jobId": job.upper()},
                        {"state": "running", "jobId": job[:-1]}, {"state": "running", "jobId": job + "1"}):
            with self.subTest(invalid=invalid), self.assertRaises(syn443ctl.ControlError) as error:
                syn443ctl.job_receipt_fields(invalid)
            self.assertEqual((error.exception.code, error.exception.exit_status), ("invalid_reply", 5))

    def test_invalid_arguments_unknown_delivery_interrupt_and_explicit_denial(self):
        with patch.object(syn443ctl.Device, "call") as call:
            self.assertEqual(self.invoke("private-input", status=2), [{"schemaVersion": 2, "operation": None,
                "state": "rejected", "revision": None, "error": "invalid_arguments"}])
            call.assert_not_called()
        for code, status, state in (("unauthorized", 4, "rejected"), ("adb_timeout", 3, "unknown"),
                                    ("invalid_reply", 5, "unknown"), ("interrupted", 130, "unknown")):
            failure = KeyboardInterrupt() if status == 130 else syn443ctl.ControlError(code, status)
            with patch.object(syn443ctl.Device, "call", side_effect=failure) as call:
                self.assertEqual(self.invoke("vpn-start", status=status), [{"schemaVersion": 2,
                    "operation": "vpn-start", "state": state, "revision": None, "error": code}])
                call.assert_called_once_with("vpn-start", None)
        with patch.object(syn443ctl.Device, "call", side_effect=KeyboardInterrupt) as call:
            self.assertEqual(self.invoke("vpn-start", status=130, receipt=False), [])
            self.assertEqual(call.call_count, 1)

    def invoke_debug_wire(self, raw, *, receipt, json_first, status):
        content = b"json=" + raw + b", ok=true" if json_first else b"ok=true, json=" + raw
        wire = b"Result: Bundle[{" + content + b"}]\n"
        with patch("syn443ctl.subprocess.run", return_value=subprocess.CompletedProcess([], 0, wire, b"")) as run, \
                contextlib.redirect_stderr(io.StringIO()) as errors:
            item, = self.invoke("vpn-stop", receipt=receipt, status=status)
        run.assert_called_once()
        self.assertEqual(errors.getvalue(), "")
        return item

    def test_ambiguous_or_nonfinite_debug_acknowledgements_are_never_replayed(self):
        invalid = (
            b'{"generation":1,"generation":2}',
            rb'{"rows":[{"generation":1,"\u0067eneration":2}]}',
            b'{"value":"\xff"}',
            b'{"rows":[{"value":"\xc3("}]}',
            b'{"value":1e999}',
            b'{"rows":[{"value":-1e999}]}',
            b'{"value":NaN}',
            b'{"rows":[Infinity,-Infinity]}',
        )
        for receipt in (False, True):
            expected = dict(schemaVersion=2 if receipt else 1, operation="vpn-stop", error="invalid_reply")
            if receipt:
                expected.update(state="unknown", revision=None)
            for json_first in (False, True):
                for i, raw in enumerate(invalid):
                    with self.subTest(receipt=receipt, json_first=json_first, case=i):
                        item = self.invoke_debug_wire(raw, receipt=receipt, json_first=json_first, status=5)
                        self.assertEqual(item, expected)

    def test_finite_debug_acknowledgements_keep_both_response_schemas(self):
        raw = (b'{"generation":2,"label":"\xe2\x9c\x93","rows":'
               b'[{"value":1.7976931348623157e308},{"value":-3.5e-12}]}')
        result = dict(generation=2, label="\u2713", rows=[dict(value=1.7976931348623157e308), dict(value=-3.5e-12)])
        for receipt in (False, True):
            expected = dict(schemaVersion=2 if receipt else 1, operation="vpn-stop", result=result)
            if receipt:
                expected.update(state="accepted", revision=None)
            for json_first in (False, True):
                with self.subTest(receipt=receipt, json_first=json_first):
                    item = self.invoke_debug_wire(raw, receipt=receipt, json_first=json_first, status=0)
                    self.assertEqual(item, expected)

    def test_follow_preserves_projection_and_reports_interrupt_once(self):
        snapshot = {"events": [], "configRevision": "ad" * 32, "jobId": "bc" * 16}
        with patch.object(syn443ctl.Device, "call", side_effect=[snapshot, snapshot, KeyboardInterrupt]) as call, \
                patch("syn443ctl.time.monotonic", side_effect=[0, 0, 2, 2, 4]), patch("syn443ctl.time.sleep"):
            self.assertEqual(self.invoke("--local-read", "logs", "--follow-seconds", "5", status=130), [
                {"schemaVersion": 2, "operation": "logs", "state": "completed", "revision": None, "result": {"events": []}},
                {"schemaVersion": 2, "operation": "logs", "state": "unknown", "revision": None, "error": "interrupted"}])
            self.assertEqual([entry.args for entry in call.call_args_list], [("logs",)] * 3)


if __name__ == "__main__":
    unittest.main()
