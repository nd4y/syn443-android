"""Describe the Go modules actually linked into each JNI library, not the module cache."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

from check_native import BRIDGE, GO_ARCH, LOCAL_MODULES, check_local_modules
from check_native_workspace import check_sing_source
from check_local_engine_sources import tracked_digest, verify as verify_local_sources
from engine_notices import notice_attributes


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fingerprint(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def properties(values):
    return [{"name": "syn443:" + key, "value": value} for key, value in sorted(values.items())]


def source_versions(native, lock):
    """Version each embedded module by its own inputs, independently of the APK version."""
    check_sing_source(lock["sources"].get("sing"), native / "bridge/go.mod")
    if {"bridge", "engine-netbird", "routegraph"}.intersection(lock["sources"]):
        raise ValueError("Local engine module cannot be replaced by an upstream pin")
    versions = {}
    for directory in ["bridge", *LOCAL_MODULES.values()]:
        work = native / "build" / directory
        if directory in lock["sources"]:
            source = lock["sources"][directory]
            inputs = {"base": source["base"], "patch": source["patchSha256"]}
            if directory == "sing-box":
                inputs["http2-compat"] = lock["compatibilityPatchSha256"]
            details = {"declaredRevision": source["revision"], "licenseNotice": source["license"]}
            for patch in ("patch", "http2-compat"):
                if patch in inputs:
                    name = directory if patch == "patch" else patch
                    if digest(native / "patches" / (name + ".patch")) != inputs[patch]:
                        raise ValueError("Unexpected engine patch")
            if not (work / "go.mod").is_file():
                raise ValueError("Missing patched module")
        else:
            if directory not in ("bridge", "engine-netbird", "routegraph"):
                raise ValueError("Unpinned upstream source")
            files = [p for p in work.glob("*.go") if not p.name.endswith("_test.go")]
            if not files:
                raise ValueError("Missing engine sources")
            inputs = {p.name: digest(p) for p in files}
            inputs["go.mod"] = digest(work / "go.mod")
            if (work / "go.sum").is_file():
                inputs["go.sum"] = digest(work / "go.sum")
            details = {"working-" + n: inputs[n] for n in ("go.mod", "go.sum") if n in inputs}
            for n in ("go.mod", "go.sum"):
                tracked = native / directory / n
                if tracked.is_file():
                    details["tracked-" + n] = digest(tracked)
            details["trackedSourceSha256"] = tracked_digest(native, directory)
            if directory == "bridge":
                for name in ("go.mod", "go.sum"):
                    if name not in inputs or inputs[name] != details.get("tracked-" + name):
                        raise ValueError("Bridge dependencies differ from the reviewed source")
        attrs = {k: v for k, v in inputs.items() if k in ("base", "patch", "http2-compat")}
        versions[directory] = {"version": "src-" + fingerprint(inputs), "attributes": {**attrs, **details}}
    return versions


def component(module, row, sources):
    # A remote replacement has its own name and version. Keep the requested
    # identity separately so consumers can see which dependency it replaced.
    actual = row.get("replacement", row)
    name = actual.get("name", module)
    version = actual["version"]
    attrs = {}
    if "replacement" in row:
        attrs = {"requestedModule": module, "requestedVersion": row["version"]}
    if "local" in row:
        directory = row["local"]
        item = sources[directory]
        attrs = {"moduleId": directory, "requestedVersion": version, **item["attributes"]}
        version = item["version"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./~-]*", name) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+~-]*", version):
        raise ValueError("Unexpected module identity")
    return {"type": "library", "bom-ref": module, "name": name, "version": version,
            **({"properties": properties(attrs)} if attrs else {})}


def documents(inventory, sources, commit, aar_hash, go_version, notices):
    if set(inventory) != set(GO_ARCH) or not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("Incomplete engine provenance")
    for abi, record in sorted(inventory.items()):
        modules = record["modules"]
        check_local_modules(modules)
        components = [component(name, row, sources) for name, row in sorted(modules.items())]
        bridge = component(BRIDGE, {"local": "bridge", "version": "(devel)"}, sources)
        bridge["hashes"] = [{"alg": "SHA-256", "content": record["sha256"]}]
        yield abi, {
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": bridge, "properties": properties({
                "source": commit, "abi": abi, "aarSha256": aar_hash, "go": go_version,
                **notices,
            })},
            "components": components,
        }


def write_sbom(root: Path, aar: Path, inventory: dict, destination: Path):
    native = root / "native"
    lock = json.loads((native / "engine-lock.json").read_bytes())
    commit = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    verify_local_sources(root)
    notices = notice_attributes(root)
    sources = source_versions(native, lock)
    destination.mkdir(parents=True, exist_ok=False)
    for abi, doc in documents(inventory, sources, commit, digest(aar), lock["go"], notices):
        with (destination / (abi + ".cdx.json")).open("x", encoding="utf-8") as stream:
            json.dump(doc, stream, sort_keys=True, indent=2)
            stream.write("\n")
        print("Embedded JNI SBOM", abi, len(doc["components"]), "linked dependencies")
