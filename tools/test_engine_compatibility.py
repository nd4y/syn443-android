import hashlib
import re
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from check_engine_compatibility import AIDL, COMPONENTS, HOST, MATRIX, aidl_hash, verify


START_TRIAL = (
    b"    oneway void startTrial(in ParcelFileDescriptor tun, in byte[] candidate, String candidateHash, "
    b"String token, String interfaceName, int interfaceIndex, long deadline, long initialGeneration, "
    b"long initialEpoch, IPlatform platform);"
)
RUNNING_TRIAL_CHECK = (
    b"    ITrialServiceCheck beginRunningTrialCheck(String token, IBinder owner, String target, "
    b"String candidateHash, long deadline, long latestStartMs);"
)


class PackagedCompatibilityTest(unittest.TestCase):
    def test_device_contract_checks_the_reviewed_engine_api(self):
        root = Path(__file__).resolve().parents[1]
        api = verify(root).split("/")[1]
        host = (root / AIDL / "io/syn443/android/vpn/IEngineHost.aidl").read_bytes()
        self.assertEqual(1, host.count(b"void startTrial("))
        self.assertEqual(1, host.count(b"beginRunningTrialCheck"))
        self.assertTrue(host.endswith(b"\n" + START_TRIAL + b"\n" + RUNNING_TRIAL_CHECK + b"\n}\n"))
        spec = (root / "app/src/androidTest/kotlin/io/syn443/android/EngineCompatibilityTest.kt").read_text(
            encoding="utf-8")
        self.assertEqual([api], re.findall(r"(?m)^\s*const val TESTED_API\s*=\s*(\d+)\s*$", spec))


class EngineCompatibilityTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = self.root = Path(tmp.name)
        self.aidl = root / AIDL / "IEngineHost.aidl"
        self.trial = root / AIDL / "ITrialServiceCheck.aidl"
        self.lock = root / "native/engine-lock.json"
        self.host = root / HOST
        for path in (self.aidl, self.lock, self.host):
            path.parent.mkdir(parents=True, exist_ok=True)
        self.aidl.write_bytes(b"interface IEngineHost { ITrialServiceCheck beginTrialServiceCheck();\n"
                              + START_TRIAL + b"\n" + RUNNING_TRIAL_CHECK + b"\n}\n")
        self.trial.write_bytes(b"interface ITrialServiceCheck { byte[] take(); oneway void cancel(); }")
        self.lock.write_bytes(b"{}")
        pin = hashlib.sha256(self.lock.read_bytes()).hexdigest()
        self.identity = "syn443/10/2/3/4/" + pin
        self.host.write_bytes(f'    private const val EXPECTED = "{self.identity}"\n'.encode())
        row = dict(zip(COMPONENTS, (10, 2, 3, 4)))
        row.update(aidlSha256=aidl_hash(root), engineLockSha256=pin)
        self.row = row
        self.write(row)

    def write(self, *rows):
        (self.root / MATRIX).write_text(json.dumps({"schemaVersion": 1, "supported": rows}), encoding="utf-8")

    def test_reviewed_pair_and_real_checkout(self):
        self.assertEqual(self.identity, verify(self.root))
        self.write(dict(self.row, orchestrator=1), self.row)
        self.assertEqual(self.identity, verify(self.root))
        self.assertTrue(verify(Path(__file__).resolve().parents[1]).startswith("syn443/10/1/1/3/"))

    def test_retired_engine_apis_cannot_reuse_the_current_binder_and_lock(self):
        current = self.host.read_bytes()
        for api in range(1, 10):
            with self.subTest(api=api):
                retired = dict(self.row, engineApi=api)
                self.write(self.row, retired)
                with self.assertRaisesRegex(ValueError, "Retired"):
                    verify(self.root)
                self.write(retired)
                self.host.write_bytes(current.replace(b"/10/", f"/{api}/".encode()))
                with self.assertRaisesRegex(ValueError, "Retired"):
                    verify(self.root)
                self.host.write_bytes(current)

    def test_cross_product_of_individually_known_versions_is_disallowed(self):
        for key in COMPONENTS:
            with self.subTest(key=key):
                other = next(k for k in COMPONENTS if k != key)
                self.write(dict(self.row, **{key: self.row[key] + 1}),
                           dict(self.row, **{other: self.row[other] + 1}))
                with self.assertRaisesRegex(ValueError, "Unsupported"):
                    verify(self.root)

    def test_stale_binder_renamed_source_and_lock(self):
        originals = {path: path.read_bytes() for path in (self.aidl, self.trial, self.lock, self.host)}
        for path, content in originals.items():
            path.write_bytes(content + b" ")
            if path == self.host:
                path.write_bytes(content.replace(b"/10/", b"/11/"))
            with self.assertRaises(ValueError):
                verify(self.root)
            path.write_bytes(content)
        for method in (START_TRIAL, RUNNING_TRIAL_CHECK):
            with self.subTest(removed=method):
                self.aidl.write_bytes(originals[self.aidl].replace(method + b"\n", b""))
                with self.assertRaisesRegex(ValueError, "Stale"):
                    verify(self.root)
        with_candidate = RUNNING_TRIAL_CHECK.replace(b");", b", in byte[] candidate);")
        self.aidl.write_bytes(originals[self.aidl].replace(RUNNING_TRIAL_CHECK, with_candidate))
        with self.assertRaisesRegex(ValueError, "Stale"):
            verify(self.root)
        self.aidl.write_bytes(originals[self.aidl])
        self.aidl.rename(self.aidl.with_name("Different.aidl"))
        with self.assertRaisesRegex(ValueError, "Stale"):
            verify(self.root)

    def test_malformed_or_ambiguous_rows_are_rejected_even_after_a_valid_row(self):
        for patch in ({"extra": 1}, {"engineApi": True}, {"orchestrator": 0},
                      {"proxyAdapter": 65536}, {"netBirdAdapter": "1"},
                      {"engineLockSha256": "bad"}, {"aidlSha256": "a" * 64}, {}):
            self.write(self.row, dict(self.row, **patch))
            with self.assertRaises(ValueError):
                verify(self.root)
        row = dict(self.row)
        del row["netBirdAdapter"]
        self.write(self.row, row)
        with self.assertRaises(ValueError):
            verify(self.root)

    def test_missing_row_duplicate_key_and_missing_input_are_rejected(self):
        self.write()
        with self.assertRaises(ValueError):
            verify(self.root)
        (self.root / MATRIX).write_bytes(b'{"schemaVersion":1,"schemaVersion":1,"supported":[]}')
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            verify(self.root)
        self.write(self.row)
        self.lock.unlink()
        with self.assertRaisesRegex(ValueError, "regular input"):
            verify(self.root)
