"""Exercise the actual Actions downloader and archive gates without a network or Go."""
from contextlib import chdir, redirect_stderr, redirect_stdout
import http.client
import io
import os
from pathlib import Path
import re
import socket
import ssl
import tarfile
import tempfile
import unittest
from unittest.mock import call, Mock, patch
import urllib.error
import urllib.request
import urllib.response


SCRIPT = Path(__file__).with_name("prepare-operation-wire-conformance.sh").read_text(encoding="utf-8")
PIN = re.search(r"^SYN443_OPERATION_SOURCE_SHA=([0-9a-f]{40})$", SCRIPT, re.M)[1]
URL = "https://codeload.github.com/nd4y/syn443-control-plane/tar.gz/" + PIN
PROGRAM = compile(SCRIPT.split("python3 - <<'PY'\n", 1)[1].split("\nPY\n", 1)[0], "<operation-wire>", "exec")
CONTRACTS = ("local-trial.schema.json", "local-trial-vectors.json", "control-openapi.json", "enrollment-openapi.json",
             "local-trial-bootstrap-witness-v2.json", "local-trial-delivery-device-openapi.json")
LIMIT = 16 * 1024 * 1024


def specimen(*, drift=None, prefix=PIN):
    files = {
        "cmd/layer-fixture/operations.go": b"fixture",
        "internal/policy/support_status_interop_test.go": b"fixture",
        "internal/enrollment/runtime_route_selection_test.go": b"fixture",
        "internal/policy/local_trial_interop_test.go": b"fixture",
        "internal/policy/subscription_expiry_interop_test.go": b"fixture",
        "go.mod": b"module github.com/nd4y/syn443-control-plane\n",
    }
    for name in CONTRACTS:
        files["contracts/v1/" + name] = b"different" if name == drift else b"{}"
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        for path, data in files.items():
            entry = tarfile.TarInfo("syn443-control-plane-" + prefix + "/" + path)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return output.getvalue()


def reply(body=b"", *, status=200, url=URL, length=None):
    headers = http.client.HTTPMessage()
    if length is not None:
        headers["Content-Length"] = str(length)
    if status == 302:
        headers["Location"] = "https://different.example/never-follow"
    response = urllib.response.addinfourl(io.BytesIO(body), headers, url, status)
    response.msg = "never-print-external-text"
    response.read = Mock(wraps=response.read)
    return response


class OperationWireDownload(unittest.TestCase):
    def check_download(self, *steps, failure=None, pin=PIN):
        calls = []
        steps_left = iter(steps)

        def send(handler, request):
            calls.append((request.full_url, request.get_method(), request.timeout, request.get_header("Accept")))
            value = next(steps_left)
            if isinstance(value, Exception):
                raise value
            return value

        with tempfile.TemporaryDirectory() as directory, chdir(directory):
            owned = Path(directory) / "syn443-operation-wire.test"
            owned.mkdir()
            Path("contracts/v1").mkdir(parents=True)
            for name in CONTRACTS:
                (Path("contracts/v1") / name).write_bytes(b"{}")
            env = {"SYN443_OPERATION_SOURCE_SHA": pin, "SYN443_OPERATION_OWNED": str(owned), "RUNNER_TEMP": directory}
            output = io.StringIO()
            with (patch.dict(os.environ, env, clear=True), patch("urllib.request.getproxies", return_value={}),
                  patch.object(urllib.request.HTTPSHandler, "https_open", send),
                  patch("socket.create_connection", side_effect=AssertionError("unexpected network")) as network,
                  patch("time.sleep") as sleep, redirect_stdout(output), redirect_stderr(output)):
                if failure is None:
                    exec(PROGRAM, {})
                    self.assertEqual((owned / "source/cmd/layer-fixture/operations.go").read_bytes(), b"fixture")
                else:
                    with self.assertRaises(SystemExit) as caught:
                        exec(PROGRAM, {})
                    self.assertEqual(caught.exception.code, "operation_conformance_" + failure)
            network.assert_not_called()
            self.assertEqual(output.getvalue(), "")
            self.assertEqual(calls, [(URL, "GET", 60, "application/gzip")] * len(steps))
            self.assertEqual(sleep.call_args_list, [call(1), call(2)][:max(0, len(steps) - 1)])
            if failure and not failure.startswith(("archive_", "contract_")):
                self.assertFalse((owned / "source").exists())

    def test_consumers_share_the_exact_producer_revision(self):
        root = Path(__file__).resolve().parents[1]
        kotlin = root / "core/identity/src/test/kotlin/io/syn443/identity/AdminOperationGoConformanceTest.kt"
        guide = root / "docs/operation-reconciliation-android.md"
        self.assertEqual([PIN], re.findall(r'const\s+val\s+SOURCE\s*=\s*"([0-9a-f]{40})"', kotlin.read_text(encoding="utf-8")))
        self.assertEqual([PIN], re.findall(r'if source != \'([0-9a-f]{40})\'', SCRIPT))
        self.assertEqual(1, guide.read_text(encoding="utf-8").count("`" + PIN + "`"))

    def test_gateway_timeouts_and_temporary_dns_retry_only_the_pinned_get(self):
        for fault in (reply(status=502), reply(status=503), reply(status=504), TimeoutError("never-print"),
                      urllib.error.URLError(TimeoutError("never-print")),
                      urllib.error.URLError(socket.gaierror(socket.EAI_AGAIN, "never-print"))):
            self.check_download(fault, reply(specimen()))

    def test_interrupted_reads_discard_partial_bytes_and_keep_the_original_limit(self):
        first = reply(b"partial", length=100)
        second = reply()
        second.read.side_effect = http.client.IncompleteRead(b"never-print")
        complete = specimen()
        last = reply(complete, length=len(complete))
        self.check_download(first, second, last)
        for response in (first, second, last):
            response.read.assert_called_once_with(LIMIT + 1)
            self.assertTrue(response.closed)

    def test_third_failure_stops_without_a_final_sleep(self):
        for reason, factory in (("gateway", lambda: reply(status=503)),
                                ("timeout", TimeoutError), ("interrupted", ConnectionResetError),
                                ("dns", lambda: socket.gaierror(socket.EAI_AGAIN, "never-print"))):
            self.check_download(factory(), factory(), factory(), failure="download_" + reason)

    def test_certificate_permanent_http_redirect_and_unknown_errors_stop_immediately(self):
        for status in (400, 401, 403, 404, 429, 500):
            self.check_download(reply(status=status), failure="download_http")
        certificate = ssl.SSLCertVerificationError("never-print")
        self.check_download(certificate, failure="download_tls")
        self.check_download(reply(status=503), urllib.error.URLError(certificate), failure="download_tls")
        self.check_download(urllib.error.URLError("never-print"), failure="download_failed")
        self.check_download(reply(status=302), failure="source_mismatch")
        self.check_download(reply(b"never-print", url=URL + "-different"), failure="source_mismatch")
        self.check_download(pin="invalid", failure="pin_mismatch")

    def test_rejected_size_or_archive_is_not_a_transport_failure(self):
        for length in (0, -1, LIMIT + 1, "invalid"):
            response = reply(length=length)
            self.check_download(response, failure="source_size")
            response.read.assert_not_called()
        self.check_download(reply(), failure="source_size")
        self.check_download(reply(b"x" * (LIMIT + 1)), failure="source_size")
        self.check_download(reply(b"never-print"), failure="archive_rejected")
        self.check_download(reply(specimen(prefix="different")), failure="archive_rejected")

    def test_trial_witness_or_delivery_drift_stops_before_producer_use(self):
        for name in ("local-trial-bootstrap-witness-v2.json", "local-trial-delivery-device-openapi.json"):
            with self.subTest(contract=name):
                self.check_download(reply(specimen(drift=name)), failure="contract_drift")

    def test_control_openapi_drift_is_not_retried(self):
        self.check_download(reply(specimen(drift="control-openapi.json")), failure="contract_drift")

    def test_enrollment_openapi_drift_is_not_retried(self):
        self.check_download(reply(specimen(drift="enrollment-openapi.json")), failure="contract_drift")
