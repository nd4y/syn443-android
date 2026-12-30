"""Admit an exact, reviewed Android host and embedded adapter combination."""
import hashlib
import json
from pathlib import Path
import re


COMPONENTS = ("engineApi", "orchestrator", "proxyAdapter", "netBirdAdapter")
# API 9 adds a separate deadline-bound trial start after the private service check.
MIN_ENGINE_API = 9
MATRIX = Path("native/engine-compatibility.json")
HOST = Path("app/src/main/kotlin/io/syn443/android/vpn/EngineCompatibility.kt")
AIDL = Path("app/src/main/aidl")


def read_file(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Missing regular input for engine compatibility")
    return path.read_bytes()


def aidl_hash(root):
    digest = hashlib.sha256()
    directory = root / AIDL
    sources = sorted(directory.rglob("*.aidl"), key=lambda p: p.relative_to(directory).as_posix())
    if not sources:
        raise ValueError("Missing Binder contract")
    for source in sources:
        digest.update(source.relative_to(directory).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(read_file(source))
        digest.update(b"\0")
    return digest.hexdigest()


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate engine compatibility field")
    return obj


def verify(root):
    doc = json.loads(read_file(root / MATRIX), object_pairs_hook=unique)
    if (not isinstance(doc, dict) or set(doc) != {"schemaVersion", "supported"}
            or type(doc["schemaVersion"]) is not int or doc["schemaVersion"] != 1
            or not isinstance(doc["supported"], list) or not 1 <= len(doc["supported"]) <= 64):
        raise ValueError("Invalid engine compatibility matrix")
    binder = aidl_hash(root)
    lock = hashlib.sha256(read_file(root / "native/engine-lock.json")).hexdigest()
    host = read_file(root / HOST).decode("utf-8")
    declared = re.findall(r'^    private const val EXPECTED = "([^"\n]+)"$', host, re.MULTILINE)
    if len(declared) != 1:
        raise ValueError("Missing or ambiguous host identity")
    unique_tuples = set()
    for row in doc["supported"]:
        fields = {*COMPONENTS, "aidlSha256", "engineLockSha256"}
        if (not isinstance(row, dict) or set(row) != fields
                or any(type(row[k]) is not int or not 1 <= row[k] <= 65535 for k in COMPONENTS)
                or any(not isinstance(row[k], str) or not re.fullmatch("[0-9a-f]{64}", row[k])
                       for k in ("aidlSha256", "engineLockSha256"))):
            raise ValueError("Malformed engine compatibility row")
        if row["engineApi"] < MIN_ENGINE_API:
            raise ValueError("Retired engine API in compatibility matrix")
        identity = "/".join(["syn443", *(str(row[k]) for k in COMPONENTS), row["engineLockSha256"]])
        # The JNI response does not expose an AIDL hash. Never allow two
        # distinct Binder surfaces to use the same runtime identity.
        if identity in unique_tuples:
            raise ValueError("Duplicate engine compatibility identity")
        unique_tuples.add(identity)
        if identity == declared[0] and (row["aidlSha256"] != binder or row["engineLockSha256"] != lock):
            raise ValueError("Stale Binder or native lock for host identity")
    if declared[0] not in unique_tuples:
        raise ValueError("Unsupported host and engine combination")
    return declared[0]


if __name__ == "__main__":
    verify(Path(__file__).resolve().parents[1])
    print("Android host, Binder surface and embedded engine matrix match")
