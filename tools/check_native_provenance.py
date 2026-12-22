"""Bind the native job's two CycloneDX inventories to the packaged JNI libraries."""
import argparse
import json
import os
from pathlib import Path
import re

from build_manifest import AAR, ABIS, describe
from check_native import BRIDGE, LOCAL_MODULES
from check_local_engine_sources import tracked_digest
from engine_notices import notice_attributes


def unique(pairs):
    items = list(pairs)
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Ambiguous native provenance")
    return result


def load(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def properties(value):
    return unique((item["name"], item["value"]) for item in value["properties"])


def verify(native, directory, manifest, source, run, attempt, release=None):
    inputs = manifest["sourceInputs"]
    lock_path = native / "engine-lock.json"
    if (manifest["schemaVersion"] != 1 or manifest["sourceCommit"] != source
            or manifest["actionsRun"] != run or manifest["actionsAttempt"] != attempt
            or inputs["native/engine-lock.json"] != describe(lock_path)):
        raise ValueError("Build manifest does not match this checkout and attempt")
    lock = load(lock_path)
    notices = {"syn443:" + key: value for key, value in notice_attributes(native.parent).items()}
    local_digests = {module: tracked_digest(native, module) for module in ("bridge", "engine-netbird", "routegraph")}
    if local_digests.keys() & lock["sources"].keys():
        raise ValueError("Local module cannot be a pinned upstream")
    aar = manifest["artifacts"][AAR.as_posix()]
    libraries = manifest["nativeLibraries"]["engineAar"]
    if (aar != describe(native / "build/engine.aar") or set(libraries) != set(ABIS)
            or manifest["nativeLibraries"]["debugApk"] != libraries):
        raise ValueError("Packaged engine differs from the native input")
    if release is not None and (release["kind"] != "unsigned-release-input" or release["schemaVersion"] != 1
            or release["sourceCommit"] != source or release["nativeLibraries"] != libraries
            or release["engineLock"] != inputs["native/engine-lock.json"]):
        raise ValueError("Unsigned release does not match the build manifest")
    if {p.name for p in directory.iterdir()} != {abi + ".cdx.json" for abi in ABIS}:
        raise ValueError("Expected exactly one SBOM per ABI")
    versions = {}
    for abi in ABIS:
        doc = load(directory / (abi + ".cdx.json"))
        metadata = doc["metadata"]
        bridge = metadata["component"]
        if (doc["bomFormat"] != "CycloneDX" or doc["specVersion"] != "1.6" or doc["version"] != 1
                or properties(metadata) != {"syn443:source": source, "syn443:abi": abi,
                                            "syn443:aarSha256": aar["sha256"], "syn443:go": lock["go"], **notices}
                or bridge["bom-ref"] != BRIDGE
                or bridge["hashes"] != [{"alg": "SHA-256", "content": libraries[abi]}]):
            raise ValueError("SBOM does not identify the packaged JNI library")
        # Remote dependencies can vary by architecture. Only the reviewed local
        # sources and the bridge have one version across both packaged ABIs.
        modules = unique((row["bom-ref"], row) for row in [bridge, *doc["components"]])
        for name, module in {BRIDGE: "bridge", **LOCAL_MODULES}.items():
            row = modules[name]
            attrs = properties(row)
            version = row["version"]
            if (row["name"] != name or row["type"] != "library" or attrs["syn443:moduleId"] != module
                    or not re.fullmatch("src-[0-9a-f]{64}", version)
                    or versions.setdefault(name, version) != version):
                raise ValueError("Inconsistent native module identity")
            if module in local_digests:
                if attrs.get("syn443:trackedSourceSha256") != local_digests[module]:
                    raise ValueError("Local module does not match reviewed source")
            elif module in lock["sources"]:
                pin = lock["sources"][module]
                for key, field in (("base", "base"), ("declaredRevision", "revision"),
                                   ("patch", "patchSha256"), ("licenseNotice", "license")):
                    if attrs["syn443:" + key] != pin[field]:
                        raise ValueError("SBOM differs from the engine lock")
                if module == "sing-box" and attrs["syn443:http2-compat"] != lock["compatibilityPatchSha256"]:
                    raise ValueError("Unexpected compatibility patch")
            else:
                raise ValueError("Missing module lock")
        bridge_inputs = properties(bridge)
        for file in ("go.mod", "go.sum"):
            for prefix in ("tracked-", "working-"):
                if bridge_inputs["syn443:" + prefix + file] != inputs["native/bridge/" + file]["sha256"]:
                    raise ValueError("Unreviewed bridge dependencies")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("release", type=Path, nargs="?")
    args = parser.parse_args()
    verify(Path(__file__).resolve().parents[1] / "native", args.directory, load(args.manifest),
           os.environ["SOURCE_COMMIT"], int(os.environ["GITHUB_RUN_ID"]), int(os.environ["GITHUB_RUN_ATTEMPT"]),
           load(args.release) if args.release else None)
    print("Both linked engine SBOMs match the build manifest" + (" and unsigned release" if args.release else ""))
