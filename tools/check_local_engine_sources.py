"""Compare the local Go module copies to the reviewed, formatted inputs."""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


MODULES = ("bridge", "engine-netbird", "routegraph")
VECTORS = (
    "core/policy/src/test/resources/portable-probe-targets.json",
    "contracts/v1/route-check-profile-v2-vectors.json",
    "contracts/v1/https-status-check-vectors.json",
)


def _read(path):
    if path.is_symlink() or not path.is_file() or path.resolve() != path or path.stat().st_nlink != 1:
        raise ValueError(f"Expected independent regular source: {path.name}")
    return path.read_bytes()


def _files(native, module, *, working=False):
    if module not in MODULES:
        raise ValueError("Unknown local engine module")
    directory = native.absolute() / module
    if not directory.is_dir() or directory.resolve() != directory:
        raise ValueError(f"Missing or redirected module: {module}")
    files = {}
    for path in directory.iterdir():
        name = path.name
        if working and module == "bridge" and name == "testdata":
            if not path.is_dir() or path.is_symlink():
                raise ValueError("Invalid bridge testdata directory")
            for vector in path.iterdir():
                files["testdata/" + vector.name] = _read(vector)
        elif (name in ("go.mod", "go.sum") or re.fullmatch(r"[a-zA-Z0-9][\w.-]*\.go", name, re.ASCII)
              or module == "engine-netbird" and name == "UPSTREAM.md"):
            files[name] = _read(path)
        else:
            raise ValueError(f"Unexpected local module input: {module}/{name}")
    if "go.mod" not in files or not any(_production_go(name) for name in files):
        raise ValueError(f"Incomplete local module: {module}")
    return files


def _production_go(name):
    return name.endswith(".go") and not name.endswith("_test.go")


def tracked_digest(native: Path, module: str) -> str:
    """Source-only digest reproducible in the JVM job without Git, Go or native/build."""
    hashes = {name: hashlib.sha256(data).hexdigest()
              for name, data in _files(native, module).items()
              if _production_go(name) or name in ("go.mod", "go.sum")}
    return hashlib.sha256(json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _check_head(root, files):
    # Compare the complete file set and actual blob contents. A clean index
    # alone would miss ignored files, staged substitutions or assume-unchanged.
    git = ["git", "--no-replace-objects", "-C", str(root)]
    paths = ["native/" + name for name in MODULES] + ["native/engine-lock.json", *VECTORS]
    listing = subprocess.check_output([*git, "ls-tree", "-rz", "--full-tree", "HEAD", "--", *paths])
    objects = {}
    for row in listing.removesuffix(b"\0").split(b"\0"):
        match = re.fullmatch(rb"100644 blob ([0-9a-f]{40}(?:[0-9a-f]{24})?)\t([^\t\r\n]+)", row)
        if not match or match[2].decode() in objects:
            raise ValueError("Invalid tracked engine input")
        objects[match[2].decode()] = match[1]
    if objects.keys() != files.keys():
        raise ValueError("Local engine inventory differs from HEAD")
    batch = b"".join(oid + b"\n" for oid in objects.values())
    blobs = io.BytesIO(subprocess.check_output([*git, "cat-file", "--batch"], input=batch))
    for name, oid in objects.items():
        data = files[name]
        if (blobs.readline() != oid + b" blob %d\n" % len(data)
                or blobs.read(len(data)) != data or blobs.read(1) != b"\n"):
            raise ValueError(f"Local engine input differs from HEAD: {name}")
    if blobs.read(1):
        raise ValueError("Unexpected Git batch output")


def _format_expected(sources, version):
    # build_engine.sh formats only top-level Go files in these two modules.
    # Never format the observed build: even a whitespace-only edit must fail.
    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOPROXY="off")
    installed, goroot = subprocess.check_output(
        ["go", "env", "GOVERSION", "GOROOT"], text=True, env=env).splitlines()
    if installed != "go" + version or not Path(goroot).is_absolute():
        raise ValueError("Unexpected native formatting toolchain")
    with tempfile.TemporaryDirectory(prefix="syn443-gofmt-") as temporary:
        copies = {}
        for module in ("bridge", "engine-netbird"):
            directory = Path(temporary) / module
            directory.mkdir()
            for name, data in sources[module].items():
                if name.endswith(".go"):
                    copy = directory / name
                    copy.write_bytes(data)
                    copies[copy] = module, name
        subprocess.run([str(Path(goroot) / "bin/gofmt"), "-w", *map(str, copies)], check=True, env=env)
        for copy, (module, name) in copies.items():
            sources[module][name] = copy.read_bytes()


def verify(root: Path) -> None:
    root = root.absolute()
    native = root / "native"
    sources = {module: _files(native, module) for module in MODULES}
    inputs = {f"native/{module}/{name}": data for module, files in sources.items() for name, data in files.items()}
    for name in ("native/engine-lock.json", *VECTORS):
        inputs[name] = _read(root / name)
    _check_head(root, inputs)
    lock = json.loads(inputs["native/engine-lock.json"])
    if not isinstance(lock["sources"], dict) or set(MODULES).intersection(lock["sources"]):
        raise ValueError("Local engine module declared as upstream")
    _format_expected(sources, lock["go"])
    for vector in VECTORS:
        sources["bridge"]["testdata/" + Path(vector).name] = inputs[vector]
    for module in MODULES:
        if _files(native / "build", module, working=True) != sources[module]:
            raise ValueError(f"Working module differs from reviewed inputs: {module}")


if __name__ == "__main__":
    verify(Path(__file__).resolve().parents[1])
    print("Local bridge, engine-netbird and routegraph inputs match HEAD and the pinned formatter")
