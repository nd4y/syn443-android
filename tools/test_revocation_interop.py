"""Failure hints must not copy a fixture, its request or a compiler message into CI."""

import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import revocation_interop as wire


class MobileInteropFailureTest(unittest.TestCase):
    def test_only_matched_fixture_line_survives(self):
        for name, binding in wire.PACKAGES.items():
            package = "github.com/nd4y/syn443-control-plane/internal/" + binding[0]
            for phase in ("generate", "validate"):
                events = [
                    {"Action": "output", "Package": "another", "Output": f"mobile_{name}_interop_test.go:28: wrong"},
                    {"Action": "output", "Package": package, "Output": f"mobile_{name}_interop_test.go:74: private link"},
                ]
                output = b"\n".join(json.dumps(event).encode() for event in events)
                result = subprocess.CompletedProcess([], 1, output, b"private details")
                with patch.object(wire.subprocess, "run", return_value=result), self.assertRaises(SystemExit) as failure:
                    wire.run_fixture(Path("."), phase, name)
                self.assertEqual(f"revocation_interop_{name}_{phase}_test_failed_line_74", str(failure.exception))

    def test_build_failure_and_unknown_output_are_bounded(self):
        result = subprocess.CompletedProcess([], 1, b'{"Action":"build-fail"}', b'./mobile_invitation_interop_test.go:143:9: private')
        self.assertEqual("invitation_validate_build_failed_line_143", wire.fixture_failure(result, "invitation", "validate"))
        for raw in (b"secret", b"[]", b'{"Output":42}', b"mobile_invitation_interop_test.go:1000: text",
                    b"mobile_revocation_interop_test.go:78: private"):
            result = subprocess.CompletedProcess([], 2, raw, raw)
            self.assertEqual("invitation_generate_test_failed", wire.fixture_failure(result, "invitation", "generate"))
        self.assertEqual("go_failed", wire.fixture_failure(result, "other", "generate"))
        self.assertEqual("go_failed", wire.fixture_failure(result, "invitation", "other"))
