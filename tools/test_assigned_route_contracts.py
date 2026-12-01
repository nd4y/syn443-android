import hashlib
import json
from pathlib import Path
import re
import tempfile
import tomllib
import unittest

from assigned_route_contracts import API, SCHEMA, SOURCES, verify


class AssignedRouteContractsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        original = Path(__file__).resolve().parents[1]
        for name in ("contracts/lock.json", "contracts/v1/" + API, "contracts/v1/" + SCHEMA,
                     ".gitleaks.toml", *SOURCES):
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((original / name).read_bytes())

    def replace(self, name, before, after):
        path = self.root / name
        source = path.read_text(encoding="utf-8")
        self.assertIn(before, source)
        path.write_text(source.replace(before, after), encoding="utf-8")

    def change_api(self, mutate):
        path = self.root / "contracts/v1" / API
        document = json.loads(path.read_bytes())
        mutate(document)
        raw = (json.dumps(document) + "\n").encode()
        path.write_bytes(raw)
        lock_path = self.root / "contracts/lock.json"
        lock = json.loads(lock_path.read_bytes())
        lock["files"][API] = hashlib.sha256(raw).hexdigest()
        lock_path.write_text(json.dumps(lock), encoding="utf-8")

    def test_exact_pins_and_android_static_parity(self):
        verify(self.root)

    def test_wrong_hash_or_missing_exact_lock_field_fails(self):
        path = self.root / "contracts/lock.json"
        original = path.read_bytes()
        for name in (API, SCHEMA):
            for remove in (False, True):
                with self.subTest(name=name, remove=remove):
                    lock = json.loads(original)
                    if remove:
                        lock["files"]["wrong-" + name] = lock["files"].pop(name)
                    else:
                        lock["files"][name] = "0" * 64
                    path.write_text(json.dumps(lock), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        verify(self.root)

    def test_changed_android_path_field_or_bound_fails(self):
        changes = ((SOURCES[0], '"/v1/device/support-route-diagnostic/offer"', '"/v1/device/other/offer"'),
                   (SOURCES[0], 'put("permitHash",', 'put("otherHash",'),
                   (SOURCES[0], "MAX_DOCUMENT_BYTES = 1024", "MAX_DOCUMENT_BYTES = 1025"),
                   (SOURCES[0], "MAX_OFFER_BYTES = 4096", "MAX_OFFER_BYTES = 4097"),
                   (SOURCES[0], "signedCheckCount in 1..4", "signedCheckCount in 1..5"),
                   (SOURCES[2], "MAX_JWS_BYTES = 2048", "MAX_JWS_BYTES = 2049"))
        for name, before, after in changes:
            path = self.root / name
            original = path.read_bytes()
            with self.subTest(name=name, before=before):
                self.replace(name, before, after)
                with self.assertRaises(ValueError):
                    verify(self.root)
            path.write_bytes(original)

    def test_changed_contract_path_with_recomputed_hash_still_fails(self):
        self.change_api(lambda api: api["paths"].update({"/v1/device/other/offer": api["paths"].pop(
            "/v1/device/support-route-diagnostic/offer")}))
        with self.assertRaises(ValueError):
            verify(self.root)

    def test_changed_contract_field_with_recomputed_hash_still_fails(self):
        def rename(api):
            result = api["components"]["schemas"]["DeviceResult"]
            result["required"][result["required"].index("permitHash")] = "otherHash"
            result["properties"]["otherHash"] = result["properties"].pop("permitHash")
        self.change_api(rename)
        with self.assertRaises(ValueError):
            verify(self.root)

    def test_digest_exception_is_only_the_exact_lock_path_field_and_value(self):
        config = tomllib.loads((self.root / ".gitleaks.toml").read_text(encoding="utf-8"))
        rule, = [rule for rule in config["rules"] if rule["id"] == "generic-api-key"]
        allow, = [item for item in rule["allowlists"] if item["description"] ==
                  "Verified SHA-256 of the public assigned route diagnostic device transport contract"]
        self.assertEqual(allow["condition"], "AND")
        self.assertEqual(allow["regexTarget"], "line")
        self.assertEqual(allow["paths"], [r"^contracts/lock[.]json$"])
        self.assertEqual(len(allow["regexes"]), 1)
        digest = json.loads((self.root / "contracts/lock.json").read_bytes())["files"][API]
        line = f'    "{API}": "{digest}",'
        matches = lambda path, value: bool(re.search(allow["paths"][0], path) and
                                           re.search(allow["regexes"][0], value))
        self.assertTrue(matches("contracts/lock.json", line))
        wrong_digest = ("0" if digest[0] != "0" else "1") + digest[1:]
        for path, value in (("docs/lock.json", line), ("other/contracts/lock.json", line),
                            ("contracts/lock.json", line.replace(API, "other-openapi.json")),
                            ("contracts/lock.json", line.replace(digest, wrong_digest)),
                            ("contracts/lock.json", line + " extra")):
            with self.subTest(path=path, value=value):
                self.assertFalse(matches(path, value))
