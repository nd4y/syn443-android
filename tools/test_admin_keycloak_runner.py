"""Guards for the hosted administrator HTTPS integration fixture."""

import base64
from email.utils import format_datetime, parsedate_to_datetime
import http.client
import io
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch
from urllib.parse import urlencode

import admin_keycloak_gateway as ingress
from admin_keycloak_realm import configure
import run_admin_keycloak as runner


def synthetic_device():
    return (base64.b64encode(b"key-only-for-client"), base64.b64encode(b"p" * 91),
            *(base64.urlsafe_b64encode(bytes([n]) * 32).rstrip(b"=") for n in range(1, 4)),
            b"1800000000", base64.b64encode(b"s" * 91))


class AdminKeycloakRunnerTest(unittest.TestCase):
    env = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Linux", "SYN443_RUNNER": "github-hosted"}

    def test_only_hosted_runners_without_key_logging_or_remote_docker(self):
        runner.require_runner(self.env)
        for key in self.env:
            invalid = dict(self.env)
            invalid.pop(key)
            with self.assertRaises(RuntimeError):
                runner.require_runner(invalid)
        for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "SSLKEYLOGFILE"):
            with self.assertRaises(RuntimeError):
                runner.require_runner(dict(self.env, **{key: "synthetic"}))
        with patch.dict(os.environ, {"GITHUB_TOKEN": "fixture",
                                     "SYN443_INSTALLATION_PROFILE": "fixture"}, clear=True):
            self.assertEqual({}, runner.environment())

    def test_pinned_https_listener_and_memory_database(self):
        args = runner.container_args(Path("/dev/shm/synthetic"), 37731, "synthetic", 37732)
        self.assertRegex(runner.IMAGE, r"^quay[.]io/keycloak/keycloak:[0-9.]+@sha256:[a-f0-9]{64}$")
        self.assertEqual(1, args.count(runner.IMAGE))
        self.assertEqual(1, args.count("--publish"))
        self.assertEqual("127.0.0.1:37731:8443", args[args.index("--publish") + 1])
        self.assertEqual("--hostname=https://127.0.0.1:37732", next(i for i in args if i.startswith("--hostname=")))
        for expected in ("--log-driver=none", "--db=dev-mem", "--http-enabled=false",
                         "--security-opt=no-new-privileges", "--cap-drop=ALL"):
            self.assertIn(expected, args)
        self.assertIn("KC_BOOTSTRAP_ADMIN_PASSWORD", args)
        self.assertFalse(any(i.startswith("KC_BOOTSTRAP_ADMIN_PASSWORD=") for i in args))
        for port in (None, True, 1023, 65536, "8443"):
            with self.assertRaises(ValueError):
                runner.origin(port)

    def test_realm_rejects_nonlocal_targets_and_untrusted_context_before_network(self):
        valid = runner.origin(37731) + "/realms/syn443-test"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with patch.dict(os.environ, self.env, clear=True), patch("http.client.HTTPSConnection") as attempted:
            for candidate in (valid.replace("https:", "http:"), valid.replace("127.0.0.1", "localhost"),
                              valid.replace("127.0.0.1", "example.invalid"), valid + "#other", valid + "/",
                              valid.replace("37731", "443"), valid.replace("37731", "65536"),
                              valid.replace("syn443-test", "master"), valid.replace("37731", "037731")):
                with self.assertRaisesRegex(RuntimeError, "^keycloak_fixture_admission$"):
                    configure(candidate, context, "x" * 40)
            with self.assertRaisesRegex(RuntimeError, "^keycloak_fixture_admission$"):
                configure(valid, object(), "x" * 40)
            attempted.assert_not_called()

    def test_stage_inventory_matches_only_the_closed_jvm_enum(self):
        fixture = runner.ROOT / "core/identity/src/test/kotlin/io/syn443/identity/AdminKeycloakFixture.kt"
        body = fixture.read_bytes().split(b"private enum class Stage {", 1)[1].split(b"}", 1)[0]
        stages = [word.strip().lower() for word in body.split(b",") if word.strip()]
        self.assertEqual(len(stages), len(set(stages)))
        self.assertEqual(90, len(stages))
        self.assertEqual(runner.STAGES, set(stages))
        for marker in (b"discovery_rs256", b"discovery_width", b"jwks_keys", b"refresh_cnf"):
            with self.assertRaises(RuntimeError) as failure:
                runner.verify_result(1, runner.FAIL + marker + b"_INVALID_REPLY")
            self.assertEqual(str(failure.exception), "native_" + marker.decode("ascii") + "_INVALID_REPLY")
        with self.assertRaisesRegex(RuntimeError, "^native_gradle$"):
            runner.verify_result(1, runner.FAIL + b"discovery_width_INVALID_REPLY private test detail")

    def test_only_a_single_observed_success_and_closed_failure_labels(self):
        good = runner.OK + b"\n"
        runner.verify_result(0, good)
        marker = runner.FAIL + b"exchange_INVALID_REPLY\n"
        with self.assertRaisesRegex(RuntimeError, "^native_exchange_INVALID_REPLY$"):
            runner.verify_result(1, marker)
        for code, raw in ((1, good), (0, good * 2), (0, b""), (0, good + marker),
                          (1, runner.FAIL + b"secret-value"), (1, b"private" + good),
                          (1, marker * 2), (1, runner.FAIL + b"browser_TRANSPORT extra")):
            with self.assertRaises(RuntimeError) as failure:
                runner.verify_result(code, raw)
            self.assertIn(str(failure.exception), runner.ADMITTED)
            self.assertNotIn("secret", str(failure.exception))

    def test_exact_container_is_released_on_failure(self):
        expected = b"f" * 64
        with patch.object(runner, "command", side_effect=[expected, b"", b"127.0.0.1:37731", expected]) as calls:
            with self.assertRaisesRegex(RuntimeError, "^synthetic failure$"):
                with runner.local_issuer(Path("/dev/shm/synthetic"), 37731, "synthetic", 37732):
                    raise RuntimeError("synthetic failure")
            self.assertEqual(("docker", "rm", "-f", expected.decode()), calls.call_args.args)

    def test_fifteen_fields_disallow_an_appended_line(self):
        issuer = runner.origin(37731) + "/realms/syn443-test"
        values = ("user", "subject", "p" * 30, "t" * 32)
        api = runner.origin(37732), b"control-root", synthetic_device()
        payload = runner.fixture_input(issuer, b"ca", values, api)
        self.assertEqual(15, len(payload.splitlines()))
        self.assertEqual([api[0].encode(), base64.b64encode(api[1])], payload.splitlines()[6:8])
        self.assertEqual(list(api[2]), payload.splitlines()[8:])
        for destination in [(runner.origin(37731), api[1]), (api[0], b"ca"),
                            (api[0] + "/redirect", api[1]), (api[0] + "\nextra", api[1]),
                            (api[0], b""), (api[0], b"a" * 4097)]:
            with self.assertRaises(ValueError):
                runner.fixture_input(issuer, b"ca", values, (*destination, api[2]))
        for index in range(7):
            malformed = list(api[2])
            malformed[index] += b"\nextra"
            with self.assertRaises(ValueError):
                runner.fixture_input(issuer, b"ca", values, (*api[:2], malformed))
        with self.assertRaises(ValueError):
            runner.fixture_input(issuer, b"ca", values, (*api[:2], (*api[2][:6], api[2][1])))
        for index in range(len(values)):
            invalid = list(values)
            invalid[index] += "\nseventh"
            with self.assertRaises(ValueError):
                runner.fixture_input(issuer, b"ca", invalid, api)


class AdminControlFixtureTest(unittest.TestCase):
    issuer = runner.origin(37481) + ingress.REALM
    subject = "a13d4248-5556-4199-bbcd-afd5367ffe6f"
    credentials = ("fiction", subject, "w" * 24, "z" * 32)

    def test_api_receives_no_administrator_secrets_or_device_key(self):
        device = synthetic_device()[:6]
        value = runner.control.control_input(self.issuer, 37482, self.subject, b"issuer-cert", device)
        self.assertNotIn(device[0], value)
        with self.assertRaisesRegex(RuntimeError, "^control_device_input$"):
            runner.control.control_input(self.issuer, 37482, self.subject, b"issuer-cert", (*device[:4], *device[3:4], device[5]))
        record = json.loads(value)
        self.assertEqual({"issuer": self.issuer, "backend": 37482, "subject": self.subject,
                          "ca": base64.b64encode(b"issuer-cert").decode(),
                          "device": dict(spki=device[1].decode(), access=device[2].decode(),
                                         refresh=device[3].decode(), nonce=device[4].decode(), issued=int(device[5]))}, record)
        self.assertEqual(1, value.count(b"\n"))
        for text in (self.credentials[0], *self.credentials[2:]):
            self.assertNotIn(text.encode(), value)
        for address, port, sub in [
            (self.issuer.replace("127.0.0.1", "localhost"), 37482, self.subject),
            (self.issuer + "?realm=other", 37482, self.subject),
            (self.issuer.replace("37481", "99999"), 37482, self.subject),
            (self.issuer, 37481, self.subject), (self.issuer, 443, self.subject),
            (self.issuer, 37482, "not-an-id"), (self.issuer, 37482, self.subject + "\nmore"),
        ]:
            with self.assertRaises((ValueError, RuntimeError)):
                runner.control.control_input(address, port, sub, b"issuer-cert", device)

    def test_test_api_requires_exact_port_fresh_ca_and_no_more_lines(self):
        control = runner.control
        signer = synthetic_device()[-1]
        good = b"READY 37483 " + base64.b64encode(b"separate") + b" " + signer + b"\n"
        self.assertEqual((runner.origin(37483), b"separate", signer),
                         control.parse_start(good, self.issuer, 37482, b"issuer-cert"))
        for bad in [good + b"extra", good * 2, good.replace(b"READY", b"OTHER"),
                    good.replace(b"37483", b"37481"), good.replace(b"37483", b"37482"),
                    good.replace(b"37483", b"65536"), good.replace(b"37483", b"443"),
                    good.replace(signer, b""), good.replace(signer, b"not-spki"), good.replace(signer, signer + signer),
                    good.replace(base64.b64encode(b"separate"), b"AAA"),
                    good.replace(base64.b64encode(b"separate"), base64.b64encode(b"issuer-cert")),
                    good.replace(base64.b64encode(b"separate"), base64.b64encode(b"a" * 4097))]:
            with self.assertRaisesRegex(RuntimeError, "^control_ready$"):
                control.parse_start(bad, self.issuer, 37482, b"issuer-cert")

    def test_handshake_has_a_size_limit_and_fails_on_eof(self):
        def read(value):
            r, w = os.pipe()
            with os.fdopen(r, "rb") as stream:
                with os.fdopen(w, "wb") as writer:
                    writer.write(value)
                return runner.control.read_start(stream)
        self.assertEqual(b"hello\n", read(b"hello\n"))
        for raw in (b"", b"truncated", b"a" * 6000):
            with self.assertRaisesRegex(RuntimeError, "^control_ready$"):
                read(raw)

    def test_no_missing_or_duplicate_results_or_unredacted_child_errors(self):
        check = runner.control.checked_completion
        good = b"CONTROL_OK 54 3 6\nPASS\n"
        check(0, good, b"")
        for code, out, err in [(0, b"PASS\n", b""), (0, good * 2, b""), (0, b"CONTROL_OK\n", b""),
                               (0, b"CONTROL_OK\nPASS\n", b""), (0, b"CONTROL_OK 54 2 6\nPASS\n", b""),
                               (0, b"CONTROL_OK 52 3\nPASS\n", b""), (0, b"CONTROL_OK 54 3 5\nPASS\n", b""),
                               (0, b"CONTROL_OK 53 3 6\nPASS\n", b""),
                               (0, good, b"private detail"), (1, good, b""), (0, b"private" + good, b"")]:
            with self.assertRaises(RuntimeError) as failure:
                check(code, out, err)
            self.assertIn(str(failure.exception), runner.control.CONTROL_FAILURES)

    def test_only_bounded_publication_categories_and_offsets_can_be_reported(self):
        ctrl = runner.control
        good = b"    android_inventory_test.go:93: step 44 control_signer_preview\n"
        self.assertEqual("control_signer_preview_step_44", ctrl.failure_marker(good))
        self.assertIn(ctrl.failure_marker(good), runner.ADMITTED)
        first = b"    android_signer_test.go:83: control_signer_setup\n"
        self.assertEqual("control_signer_setup", ctrl.failure_marker(first))
        for bad in (good * 2, good + first, good.replace(b"44", b"55"), good.replace(b"44", b"00"),
                    good.replace(b"preview", b"secret"), good.replace(b"preview", b"preview detail"),
                    good.replace(b"android_inventory", b"other"), b"control_signer_preview\n"):
            self.assertIsNone(ctrl.failure_marker(bad))
            with self.assertRaisesRegex(RuntimeError, "^control_exit$"):
                ctrl.checked_completion(1, bad, b"private details")

    def test_postgres_is_loopback_only_and_cleaned_up_on_failure(self):
        control = runner.control
        args = control.database_args("synthetic")
        self.assertEqual(args[-1], control.POSTGRES)
        self.assertRegex(control.POSTGRES, r"^postgres@sha256:[0-9a-f]{64}$")
        self.assertIn("127.0.0.1::5432", args)
        self.assertIn("POSTGRES_PASSWORD", args)
        self.assertNotIn("POSTGRES_HOST_AUTH_METHOD=trust", args)
        self.assertIn("--log-driver=none", args)
        self.assertIn("--tmpfs", args)
        for raw in [b"0.0.0.0:37483", b"127.0.0.1:99", b"127.0.0.1:65536",
                    b"127.0.0.1:37483\n127.0.0.1:37484", b"localhost:37483"]:
            with self.assertRaisesRegex(RuntimeError, "^control_database$"):
                control.database_endpoint(raw)
        identifier = "c" * 64
        reply = identifier.encode()
        command = Mock(side_effect=[reply, reply, b"127.0.0.1:37483", reply])
        with patch.object(control.subprocess, "run", return_value=Mock(returncode=0)):
            with self.assertRaisesRegex(ValueError, "synthetic"):
                with control.database(command, {}) as env:
                    self.assertNotIn("POSTGRES_PASSWORD", env)
                    self.assertEqual("postgres://postgres@127.0.0.1:37483/postgres?sslmode=disable",
                                     env["SYN443_TEST_DATABASE"])
                    self.assertNotIn(env["PGPASSWORD"], command.call_args_list[0].args)
                    self.assertEqual(env["PGPASSWORD"], command.call_args_list[0].kwargs["env"]["POSTGRES_PASSWORD"])
                    raise ValueError("synthetic")
        command.assert_called_with("docker", "rm", "-f", "-v", identifier)

    def test_isolated_checkout_leaves_only_the_allowed_android_inventory(self):
        control = runner.control
        for fails in (False, True):
            with self.subTest(fails=fails), tempfile.TemporaryDirectory() as parent:
                root = Path(parent).resolve() / "android"
                temp = root.parent / "runner"
                temp.mkdir()
                root.mkdir()
                runner.command("git", "init", "-q", root)
                inventory = root / "dependency-inventory.txt"
                inventory.write_bytes(b"synthetic")
                checkout = root / ".control-inventory"
                checkout.mkdir()
                runner.command("git", "init", "-q", checkout)
                path = checkout / "integration" / "keycloak"
                path.mkdir(parents=True)
                (path / "control.go").write_bytes(b"package keycloak")
                runner.command("git", "-C", checkout, "add", "integration")
                runner.command("git", "-C", checkout, "-c", "user.name=CI",
                               "-c", "user.email=ci@example.invalid", "-c", "commit.gpgsign=false",
                               "commit", "-qm", "Synthetic checkout")
                head = runner.command("git", "-C", checkout, "rev-parse", "HEAD").decode("ascii")

                def status():
                    return runner.command("git", "-C", root, "status", "--porcelain", "--untracked-files=all")

                self.assertIn(b"?? .control-inventory/", status())
                compiled = []

                def compile_fixture(workspace, output, source, env):
                    compiled.append(source)
                    self.assertEqual(root, workspace)
                    self.assertEqual(temp, output)
                    self.assertEqual(temp, source.parent.parent)
                    self.assertTrue((source / "integration/keycloak/control.go").is_file())
                    self.assertEqual(b"?? dependency-inventory.txt", status())
                    if fails:
                        raise RuntimeError("control_build")
                    return temp / control.BINARY

                with patch.object(control, "CONTROL_SOURCE", head), \
                        patch.object(control, "build_control", side_effect=compile_fixture):
                    if fails:
                        with self.assertRaisesRegex(RuntimeError, "^control_build$"):
                            control.compile_control(root, temp, runner.command, {})
                    else:
                        self.assertEqual(temp / control.BINARY,
                                         control.compile_control(root, temp, runner.command, {}))
                self.assertEqual(1, len(compiled))
                self.assertFalse(compiled[0].exists())
                self.assertEqual(b"?? dependency-inventory.txt", status())
                self.assertEqual(b"synthetic", inventory.read_bytes())

    def test_control_checkout_is_not_moved_on_scope_or_provenance_failure(self):
        control = runner.control
        with tempfile.TemporaryDirectory() as parent:
            root = Path(parent).resolve() / "android"
            temp = root.parent / "runner"
            temp.mkdir()
            source = root / ".control-inventory"
            (source / ".git").mkdir(parents=True)
            nested = root / "temp"
            nested.mkdir()
            alias = temp / "alias"
            alias.symlink_to(root, target_is_directory=True)
            with patch.object(control, "build_control") as compiler:
                for output in (root, nested, alias / "temp"):
                    with self.assertRaisesRegex(RuntimeError, "^control_build$"):
                        control.compile_control(root, output, Mock(), {})
                for replies in ([b"unreviewed"], [control.CONTROL_SOURCE.encode(), b"?? extra"]):
                    with self.assertRaisesRegex(RuntimeError, "^control_source$"):
                        control.compile_control(root, temp, Mock(side_effect=replies), {})
                    self.assertTrue((source / ".git").is_dir())
                compiler.assert_not_called()

    def test_workflows_require_the_same_control_plane_as_the_fixture(self):
        for workflow in ("ci.yml", "admin-https.yml"):
            text = (runner.ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
            self.assertEqual(1, text.count("ref: " + runner.control.CONTROL_SOURCE + "\n"))
            self.assertEqual(1, text.count("path: .control-inventory"))
            self.assertEqual(1, text.count("python3 -B tools/run_admin_keycloak.py"))
            self.assertLess(text.index("path: .control-inventory"), text.index("python3 -B tools/run_admin_keycloak.py"))
            self.assertIn("persist-credentials: false", text.split("path: .control-inventory", 1)[1].split("- name:", 1)[0])


class AdminKeycloakGatewayTest(unittest.TestCase):
    public = 37732
    backend = 37731
    host = b"Host: 127.0.0.1:37732\r\n"
    token = "/realms/syn443-test/protocol/openid-connect/token"
    client = "syn443-control-mobile"
    callback = "syn443://admin/oauth/callback"

    def test_gateway_limits_request_destination_headers_and_bodies(self):
        def read(headers, data=b"", method=b"GET"):
            return ingress._request(io.BytesIO(method + b" / HTTP/1.1\r\n" + headers + b"\r\n" + data), self.public)

        self.assertEqual("127.0.0.1:37732", read(self.host)[2]["host"])
        for header in (b"", b"Host: localhost:37732\r\n", b"Host: 127.0.0.1:37731\r\n",
                       self.host + self.host.lower(), self.host + b"X-Forwarded-Host: example.invalid\r\n",
                       self.host + b"Authorization: synthetic\r\n", self.host + b"Transfer-Encoding: chunked\r\n",
                       self.host + b"Cookie: " + b"a" * 16384 + b"\r\n"):
            with self.assertRaises(ValueError):
                read(header)
        post = self.host + b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: "
        self.assertEqual(b"x" * 8192, read(post + b"8192\r\n", b"x" * 8192, b"POST")[3])
        for bad in (b"8193", b"0", b"01", b"2", b"1\r\nContent-Length: 1"):
            with self.assertRaises(ValueError):
                read(post + bad + b"\r\n", b"x", b"POST")
        for path in ("/admin/realms", "/realms/master/protocol/openid-connect/token", self.token,
                     runner.origin(self.public) + ingress._FLOW[0], ingress._FLOW[0] + "?next=other"):
            with self.assertRaises(ValueError):
                ingress._Flow(self.public).admit("GET", path, {}, b"")

    @staticmethod
    def response(headers, data=b"{}", limit=65536):
        peer = Mock()
        peer.makefile.return_value = io.BytesIO(b"HTTP/1.1 200 OK\r\n" + headers + b"\r\n" + data)
        with http.client.HTTPResponse(peer) as reply:
            reply.begin()
            return ingress._response(reply, limit)

    def test_gateway_adds_only_missing_date_and_keeps_raw_response(self):
        cookies = b"Set-Cookie: a=1\r\nSet-Cookie: b=2\r\n"
        raw = b'{ "fixture": "data" }\n'
        _, head, body = self.response(cookies, raw)
        self.assertEqual(raw, body)
        self.assertIn(cookies, head)
        date, = (line[6:] for line in head.splitlines() if line.startswith(b"Date: "))
        self.assertEqual(date.decode(), format_datetime(parsedate_to_datetime(date.decode()), usegmt=True))
        for value in (b"Sun, 06 Nov 1994 08:49:37 GMT", b"invalid"):
            _, head, _ = self.response(b"dAtE: " + value + b"\r\n")
            self.assertIn(b"dAtE: " + value + b"\r\n", head)
            self.assertEqual(1, head.lower().count(b"\r\ndate: "))
        _, head, body = self.response(b"Transfer-Encoding: chunked\r\n", b"2\r\n{}\r\n0\r\n\r\n")
        self.assertEqual(b"{}", body)
        self.assertIn(b"Content-Length: 2\r\n", head)
        self.assertNotIn(b"Transfer-Encoding:", head)

    def test_gateway_rejects_ambiguous_or_oversized_reply_framing(self):
        for headers in (b"Date: first\r\ndATE: second\r\n", b"Content-Length: 2\r\ncontent-length: 2\r\n",
                        b"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n", b"Content-Length: 3\r\n",
                        b"Content-Encoding: gzip\r\n", b"X-Long: " + b"a" * 16384 + b"\r\n"):
            with self.assertRaises(ValueError):
                self.response(headers)
        with self.assertRaises(ValueError):
            self.response(b"", limit=1)

    def login(self, location=None):
        flow = ingress._Flow(self.public)
        state = "a" * 43
        auth = urlencode(dict(client_id=self.client, response_type="code", redirect_uri=self.callback, state=state))
        flow.admit("GET", ingress.REALM + "/.well-known/openid-configuration", {}, b"")
        flow.admit("GET", ingress.REALM + "/protocol/openid-connect/certs", {}, b"")
        flow.admit("GET", ingress.REALM + "/protocol/openid-connect/auth?" + auth, {}, b"")
        form = ingress.REALM + "/login-actions/authenticate?client_id=" + self.client + "&tab_id=fixture"
        for data in (b"username=example&password=synthetic&credentialId=", b"otp=", b"otp=123456"):
            flow.admit("POST", form, {"cookie": "a=1"}, data)
        query = urlencode(dict(iss=runner.origin(self.public) + ingress.REALM, state=state, code="synthetic"))
        flow.received(302, [("Location", location or self.callback + "?" + query)], b"", b"")
        return flow

    def send(self, flow, sequence, grant="authorization_code", nonce="", address=None, **changes):
        # Only the gateway's routing checks are under test here. The real server verifies signatures.
        fields = dict(client_id=self.client, grant_type=grant)
        if grant == "authorization_code":
            fields.update(code="synthetic", code_verifier="fixture", redirect_uri=self.callback)
        else:
            fields.update(refresh_token="rotating")
        data = urlencode({**fields, **changes}).encode("ascii")
        payload = dict(htm="POST", htu=address or runner.origin(self.public) + self.token, jti=str(sequence) * 43)
        if nonce:
            payload["nonce"] = nonce
        proof = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
        flow.admit("POST", self.token, {"dpop": "fixture." + proof + ".synthetic"}, data)
        return data

    def test_gateway_one_ordered_login_and_bound_nonce_retry(self):
        flow = self.login()
        for index, grant in enumerate(("authorization_code", "refresh_token")):
            data = self.send(flow, 1 + index * 2, grant)
            flow.received(400, [("DPoP-Nonce", "fixture")], b'{"error":"use_dpop_nonce"}', data)
            number = 2 + index * 2
            with self.assertRaises(ValueError):
                self.send(flow, number, grant, "different")
            with self.assertRaises(ValueError):
                self.send(flow, number - 1, grant, "fixture")
            if index == 0:
                with self.assertRaises(ValueError):
                    self.send(flow, number, grant, "fixture", code_verifier="changed")
            self.assertEqual(data, self.send(flow, number, grant, "fixture"))
            flow.received(200, [], b'{"refresh_token":"rotating"}', data)
        self.assertEqual(len(ingress._FLOW), flow.step)
        self.assertFalse(flow.failed)
        with self.assertRaises(ValueError):
            self.send(flow, 5, "refresh_token")

    def test_gateway_rejects_foreign_callback_token_and_arbitrary_replay(self):
        for uri in ("https://example.invalid/", self.callback + "?state=" + "a" * 43 +
                    "&code=x&iss=" + runner.origin(self.backend) + ingress.REALM):
            with self.assertRaises(ValueError):
                self.login(uri)
        flow = self.login()
        for invalid in (dict(address=runner.origin(self.backend) + self.token), dict(code="wrong"),
                        dict(redirect_uri="https://example.invalid/"), dict(client_id="foreign"), dict(extra="x")):
            with self.assertRaises(ValueError):
                self.send(flow, 1, **invalid)
        flow.received(200, [], b'{"refresh_token":"rotating"}', self.send(flow, 1))
        with self.assertRaises(ValueError):
            self.send(flow, 2)
        with self.assertRaises(ValueError):
            self.send(flow, 2, "refresh_token", refresh_token="foreign")
        for status, nonces in ((401, []), (400, [("DPoP-Nonce", "a"), ("dpop-nonce", "b")]),
                               (503, [("DPoP-Nonce", "a")])):
            flow = self.login()
            flow.received(status, nonces, b'{"error":"use_dpop_nonce"}', self.send(flow, 1))
            with self.assertRaises(ValueError):
                self.send(flow, 2, nonce="a")
        flow = self.login()
        for number, nonce in ((1, ""), (2, "a")):
            data = self.send(flow, number, nonce=nonce)
            flow.received(401, [("DPoP-Nonce", "a")], b'{"error":"use_dpop_nonce"}', data)
        with self.assertRaises(ValueError):
            self.send(flow, 3, nonce="a")

    def test_gateway_closes_and_requires_all_steps_even_when_client_exits(self):
        self.assertTrue(ingress.GATEWAY_FAILURES <= runner.ADMITTED)
        for marker in ("gateway_sequence", "synthetic", "gateway_tls"):
            server = Mock(spec=ingress.Gateway)
            server.failure = "gateway_tls" if marker == "gateway_tls" else None
            server.flow = ingress._Flow(self.public)
            with patch.object(ingress.threading, "Thread") as thread:
                with self.assertRaisesRegex(RuntimeError, "^" + marker + "$"):
                    with ingress.Gateway.serving(server, self.backend):
                        if marker != "gateway_sequence":
                            raise RuntimeError("synthetic")
                server.shutdown.assert_called_once_with()
                thread.return_value.join.assert_called_once_with()
                server.server_close.assert_called_once_with()
                with self.assertRaises(ValueError):
                    with ingress.Gateway.serving(server, self.backend):
                        self.fail("A closed gateway cannot start again")
                thread.assert_called_once()

    def test_gateway_verifies_two_legs_and_dispatches_jvm_only_to_public_port(self):
        with patch.object(ingress.socketserver.TCPServer, "__init__") as created:
            for ca in (object(), ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)):
                with self.assertRaises(ValueError):
                    ingress.Gateway(Path("/dev/shm/synthetic"), ca)
            created.assert_not_called()
        for bad in (self.backend, True, 1023, 65536, "37732"):
            with self.assertRaises(ValueError):
                runner.container_args(Path("/dev/shm/synthetic"), self.backend, "test", bad)
        server = MagicMock(port=self.public)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        credentials = ("synthetic", "example", "p" * 30, "t" * 32)
        binary = Path("/tmp/synthetic-admin")
        database = {"PGPASSWORD": "test_database_only"}
        with patch.object(runner, "ready") as ready, \
                patch.object(runner.control, "serve") as control, \
                patch.object(runner, "configure", return_value=credentials) as setup, \
                patch.object(runner.subprocess, "run", return_value=Mock(returncode=0, stdout=runner.OK)) as run:
            control.return_value.__enter__.return_value = (runner.origin(37733), b"control-root", synthetic_device())
            runner.verify(self.backend, context, b"ca", "fixture", server, binary, database)
            control.assert_called_once_with(binary, database, runner.origin(self.public) + ingress.REALM,
                                            self.backend, credentials[1], b"ca")
            self.assertNotIn("PGPASSWORD", run.call_args.kwargs["env"])
            self.assertNotIn(database["PGPASSWORD"].encode(), run.call_args.kwargs["input"])
            ready.assert_called_once_with(self.backend, context, self.public)
            setup.assert_called_once_with(runner.origin(self.backend) + ingress.REALM, context, "fixture")
            server.serving.assert_called_once_with(self.backend)
            fields = run.call_args.kwargs["input"].splitlines()
            self.assertEqual((runner.origin(self.public) + ingress.REALM).encode(), fields[0])
            self.assertEqual(base64.b64encode(b"ca"), fields[1])
            self.assertEqual([runner.origin(37733).encode(), base64.b64encode(b"control-root")], fields[6:8])
            self.assertEqual(list(synthetic_device()), fields[8:])

    def test_gateway_does_not_log_or_retry_negative_tls_or_upstream_failure(self):
        server = MagicMock(port=self.public, backend=self.backend, failure=None)
        server.flow = ingress._Flow(self.public)
        server.ca = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls = server.tls.wrap_socket.return_value.__enter__.return_value
        tls.do_handshake.side_effect = ssl.SSLError("synthetic")
        peer = ("127.0.0.1", 37733)
        with patch.object(ingress.http.client, "HTTPSConnection") as start, \
                patch.object(ingress.threading, "Timer") as deadline, \
                patch("sys.stderr", new_callable=io.StringIO) as errors:
            ingress._Handler(Mock(), peer, server)
            start.assert_not_called()
            self.assertFalse(server.flow.failed)
            tls.do_handshake.side_effect = None
            raw = b"GET /realms/syn443-test/.well-known/openid-configuration HTTP/1.1\r\n" + self.host + b"\r\n"
            tls.makefile.return_value = io.BytesIO(raw)
            start.return_value.connect.side_effect = ssl.SSLCertVerificationError("synthetic")
            with self.assertRaises(ssl.SSLCertVerificationError):
                ingress._Handler(Mock(), peer, server)
            ingress.Gateway.handle_error(server, None, peer)
            start.assert_called_once_with("127.0.0.1", self.backend, context=server.ca, timeout=5)
            start.return_value.close.assert_called_once_with()
            start.return_value.request.assert_not_called()
            deadline.return_value.cancel.assert_called_once_with()
            deadline.return_value.join.assert_called_once_with()
            self.assertTrue(server.flow.failed)
            self.assertEqual("gateway_tls", server.failure)

            def expire_during_connect():
                timer = deadline.call_args
                timer.args[1](*timer.kwargs["args"])

            server.flow = ingress._Flow(self.public)
            server.failure = None
            tls.makefile.return_value = io.BytesIO(raw)
            start.return_value.connect.side_effect = expire_during_connect
            with self.assertRaises(ValueError):
                ingress._Handler(Mock(), peer, server)
            ingress.Gateway.handle_error(server, None, peer)
            start.return_value.request.assert_not_called()
            self.assertEqual(2, start.return_value.close.call_count)
            self.assertEqual("gateway_timeout", server.failure)
            self.assertEqual("", errors.getvalue())
