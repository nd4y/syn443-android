"""Guards for the hosted administrator HTTPS integration fixture."""

import os
from pathlib import Path
import ssl
import unittest
from unittest.mock import patch

from admin_keycloak_realm import configure
import run_admin_keycloak as runner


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
        args = runner.container_args(Path("/dev/shm/synthetic"), 37731, "synthetic")
        self.assertRegex(runner.IMAGE, r"^quay[.]io/keycloak/keycloak:[0-9.]+@sha256:[a-f0-9]{64}$")
        self.assertEqual(1, args.count(runner.IMAGE))
        self.assertEqual(1, args.count("--publish"))
        self.assertEqual("127.0.0.1:37731:8443", args[args.index("--publish") + 1])
        self.assertEqual("--hostname=https://127.0.0.1:37731", next(i for i in args if i.startswith("--hostname=")))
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
                with runner.local_issuer(Path("/dev/shm/synthetic"), 37731, "synthetic"):
                    raise RuntimeError("synthetic failure")
            self.assertEqual(("docker", "rm", "-f", expected.decode()), calls.call_args.args)

    def test_six_fields_disallow_an_appended_line(self):
        issuer = runner.origin(37731) + "/realms/syn443-test"
        values = ("user", "subject", "p" * 30, "t" * 32)
        self.assertEqual(6, len(runner.fixture_input(issuer, b"ca", values).splitlines()))
        for index in range(len(values)):
            invalid = list(values)
            invalid[index] += "\nseventh"
            with self.assertRaises(ValueError):
                runner.fixture_input(issuer, b"ca", invalid)
