import hashlib
import io
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
import zipfile
from unittest.mock import patch

from run_route_lifecycle import exchange_through_proxy
from protected_upgrade_inputs import PRE_XMUX_COMMIT, REPOSITORY, artifact_transport_failure, read_members, select_rollback_runs, select_runs


class ProtectedUpgradeTest(unittest.TestCase):
    def run_record(self, number, sha, **overrides):
        record = dict(id=number, event="push", head_branch="main", conclusion="success", head_sha=sha,
                      path=".github/workflows/ci.yml", head_repository={"full_name": REPOSITORY})
        return {**record, **overrides}

    def test_closest_older_version_among_protected_ancestors(self):
        history = ["new", "same", "prior", "earlier"]
        runs = [self.run_record(i, sha) for i, sha in enumerate(history, 1)]
        runs += [self.run_record(9, "other"), self.run_record(10, "same", event="pull_request")]
        with patch("protected_upgrade_inputs.version", side_effect={"new": 7, "same": 7, "prior": 5, "earlier": 4}.__getitem__):
            old, new = select_runs(runs[::-1], history, None, None)
            self.assertEqual((old["id"], new["id"]), (3, 1))
            self.assertEqual(select_runs(runs, history, 2, 4)[0]["id"], 4)
            for previous in (1, 2, 9, 10):
                with self.subTest(previous=previous), self.assertRaises(ValueError):
                    select_runs(runs, history, 1, previous)

    def test_untrusted_job_fork_and_pr_are_excluded(self):
        good = self.run_record(1, "new")
        for invalid in ({"event": "pull_request"}, {"head_branch": "other"}, {"conclusion": "failure"},
                        {"path": ".github/workflows/unrelated.yml"}, {"head_repository": {"full_name": "elsewhere/fork"}}):
            excluded = self.run_record(2, "prior", **invalid)
            with self.subTest(invalid=invalid), patch("protected_upgrade_inputs.version", return_value=9):
                with self.assertRaises(ValueError):
                    select_runs([good, excluded], ["new", "prior"], 2, None)

    def test_same_version_rollback_requires_the_exact_protected_pre_xmux_build_and_checkout(self):
        protected = self.run_record(1, PRE_XMUX_COMMIT)
        candidate = self.run_record(2, "candidate", event="pull_request", head_branch="candidate")
        history = ["new", PRE_XMUX_COMMIT]
        with patch("protected_upgrade_inputs.version", return_value=161):
            self.assertEqual(select_rollback_runs([protected, candidate], history, "candidate", 2, 1),
                             (protected, candidate))
            for invalid in ({"head_sha": "other"}, {"event": "workflow_dispatch"},
                            {"head_repository": {"full_name": "another/repo"}}, {"conclusion": "failure"}):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    select_rollback_runs([protected, candidate | invalid], history, "candidate", 2, 1)
            with self.assertRaises(ValueError):
                select_rollback_runs([protected, candidate], history, "other", 2, 1)
            with self.assertRaises(ValueError):
                select_rollback_runs([protected, candidate], ["new"], "candidate", 2, 1)
        with patch("protected_upgrade_inputs.version", side_effect=(162, 161)), self.assertRaises(ValueError):
            select_rollback_runs([protected, candidate], history, "candidate", 2, 1)

    def test_corrupt_or_expired_archives_cannot_supply_a_package(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            archive.writestr("debug/app-debug.apk", b"synthetic fixture")
        raw = data.getvalue()
        receipt = {"id": 17, "expired": False, "size_in_bytes": len(raw),
                   "digest": "sha256:" + hashlib.sha256(raw).hexdigest()}

        def download(command, *, stdout, **kwargs):
            stdout.write(raw)

        with tempfile.TemporaryDirectory() as tmp, patch("protected_upgrade_inputs.subprocess.run", side_effect=download) as invoked:
            work = Path(tmp)
            dest = work / "verified.apk"
            members = [("debug/app-debug.apk", dest, 64)]
            with self.assertRaises(ValueError):
                read_members(work, {**receipt, "expired": True}, members, 4096)
            invoked.assert_not_called()
            with self.assertRaises(ValueError):
                read_members(work, {**receipt, "digest": "sha256:" + "0" * 64}, members, 4096)
            with self.assertRaises(ValueError):
                read_members(work, receipt, [("absent", dest, 64)], 4096)
            with self.assertRaises(ValueError):
                read_members(work, receipt, [("debug/app-debug.apk", dest, 3)], 4096)
            self.assertFalse(dest.exists())
            read_members(work, receipt, members, 4096)
            self.assertEqual(dest.read_bytes(), b"synthetic fixture")

    def test_artifact_diagnostics_never_include_the_signed_address_and_refuse_permanent_errors(self):
        for raw, retry in [
            (b"gh: Bad Gateway (HTTP 502)", True),
            (b"gh: HTTP 504", True),
            (b"gh: unexpected EOF", True),
            (b"read tcp: connection reset by peer", True),
            (b"net/http: TLS handshake timeout", True),
            (b"gh: HTTP 401", False),
            (b"gh: Forbidden (HTTP 403)", False),
            (b"gh: HTTP 404", False),
            (b"gh: HTTP 429", False),
            (b"gh: HTTP 503\ngh: HTTP 403", False),
            (b"gh: HTTP 403: unexpected EOF", False),
            (b"gh: certificate signed by unknown authority", False),
            (b"unclassified", False),
        ]:
            message, actual = artifact_transport_failure(b"fixture-location: " + raw + b"\n")
            self.assertNotIn("fixture-location", message)
            self.assertEqual(retry, actual, raw)

    def test_transient_actions_failure_retries_only_the_same_artifact_and_preserves_its_digest(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            archive.writestr("debug/app-debug.apk", b"synthetic fixture")
        raw = data.getvalue()
        receipt = {"id": 17, "expired": False, "size_in_bytes": len(raw),
                   "digest": "sha256:" + hashlib.sha256(raw).hexdigest()}
        for statuses, succeed in (((503, 502, 200), True), ((403,), False), ((503, 503, 503), False),
                                  (("unexpected EOF", "connection reset by peer", 200), True)):
            responses = iter(statuses)
            def download(command, *, stdout, **kwargs):
                self.assertEqual(command, ["gh", "api", f"repos/{REPOSITORY}/actions/artifacts/17/zip"])
                status = next(responses)
                if status != 200:
                    stdout.write(b"partial previous download")
                    detail = "HTTP " + str(status) if isinstance(status, int) else status
                    raise subprocess.CalledProcessError(1, command, stderr=f"gh: {detail}\n".encode())
                stdout.write(raw)

            with self.subTest(statuses=statuses), tempfile.TemporaryDirectory() as tmp, \
                    patch("protected_upgrade_inputs.subprocess.run", side_effect=download) as invoked, \
                    patch("protected_upgrade_inputs.time.sleep") as pause:
                work = Path(tmp)
                destination = work / "verified.apk"
                members = [("debug/app-debug.apk", destination, 64)]
                if succeed:
                    read_members(work, receipt, members, 4096)
                    self.assertEqual(destination.read_bytes(), b"synthetic fixture")
                else:
                    with self.assertRaises(subprocess.CalledProcessError):
                        read_members(work, receipt, members, 4096)
                    self.assertFalse(destination.exists())
                self.assertEqual(invoked.call_count, len(statuses))
                self.assertEqual([p.args[0] for p in pause.call_args_list], [1, 2][:len(statuses)-1])

    def test_payload_never_retries_or_logs_a_failed_exchange(self):
        proxy = SimpleNamespace()
        for delivered, expected, failure in (
            (False, 'command=1, proxy received=False, HTTP status=absent',
             subprocess.CalledProcessError(1, 'hidden', output=b'private fixture error')),
            (True, 'command=1, proxy received=True, HTTP status=204',
             subprocess.CalledProcessError(1, 'hidden', output=b'HTTP/1.1 204 No Content\r\nprivate')),
            (True, 'command=timeout, proxy received=True, HTTP status=absent',
             subprocess.TimeoutExpired('hidden', 12, output=b'private bytes')),
        ):
            def broken(*args, **kwargs):
                if delivered:
                    proxy.payload_received.set()
                raise failure

            with self.subTest(expected=expected), patch('run_route_lifecycle.adb', side_effect=broken) as adb:
                with self.assertRaises(AssertionError) as raised:
                    exchange_through_proxy(proxy)
                self.assertEqual('Application payload: ' + expected, str(raised.exception))
                self.assertTrue(raised.exception.__suppress_context__)
                adb.assert_called_once()
                self.assertIsNone(proxy.payload_received)

    def test_payload_requires_both_its_own_fixture_event_and_http_response(self):
        for expected, seen, response, passes in (
            (204, True, b"HTTP/1.1 204 No Content", True),
            (204, False, b"HTTP/1.1 204 No Content", False),
            (204, True, b"HTTP/1.1 503 Unavailable", False),
            (204, True, b"", False),
            (503, True, b"HTTP/1.1 503 Unavailable", True),
            (503, False, b"HTTP/1.1 503 Unavailable", False),
            (503, True, b"HTTP/1.1 204 No Content", False),
            (503, True, b"", False),
        ):
            proxy = SimpleNamespace()
            def exchange(*args, **kwargs):
                self.assertIn("run-as io.syn443.android toybox nc", args[-1])
                self.assertIn(r"GET /syn443-payload HTTP/1.1\r\nHost:", args[-1])
                if seen:
                    proxy.payload_received.set()
                return response
            with self.subTest(seen=seen, response=response), patch("run_route_lifecycle.adb", side_effect=exchange):
                if passes:
                    exchange_through_proxy(proxy, expected_status=expected)
                else:
                    with self.assertRaises(AssertionError):
                        exchange_through_proxy(proxy, expected_status=expected)
                self.assertIsNone(proxy.payload_received)
