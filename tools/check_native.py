"""Check the actual Go modules linked into both packaged engine ABIs."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

from check_apk import PRIMARY_ABIS, check_elf, native_inventory
from check_native_workspace import SING_MODULE, SING_VERSION


BRIDGE = "io.syn443/bridge"
LOCAL_MODULES = {
    SING_MODULE: "sing",
    "github.com/sagernet/sing-box": "sing-box",
    "github.com/netbirdio/netbird": "netbird",
    "io.syn443/engine-netbird": "engine-netbird",
    "io.syn443/routegraph": "routegraph",
    "github.com/metacubex/utls": "utls",
    "golang.org/x/net": "net",
}
GO_ARCH = {"arm64-v8a": "arm64", "x86_64": "amd64"}
# Match engine module identities, not entire organizations. WireGuard, hujson
# and management clients can be shared by unrelated providers.
RESERVED_ENGINES = {
    "tailscale.com", "github.com/tailscale/tailscale", "github.com/sagernet/tailscale",
    "github.com/tailscale/libtailscale", "github.com/sagernet/sing-tailscale",
    "github.com/zerotier/zerotierone", "github.com/zerotier/libzt",
    "io.syn443/engine-tailscale", "io.syn443/engine-zerotier",
}
RESERVED_DIRECTORIES = {name.rsplit("/", 1)[-1] for name in RESERVED_ENGINES} | {"zerotier"}


def check_local_modules(dependencies: dict) -> None:
    for module, directory in LOCAL_MODULES.items():
        row = dependencies.get(module, {})
        if row.get("local") != directory or "replacement" in row:
            raise ValueError("Missing linked local source for " + module)
    if dependencies[SING_MODULE].get("version") != SING_VERSION:
        raise ValueError("Unexpected linked sing version")


def check_go_modules(metadata: str, expected: str, abi: str | None = None) -> dict:
    """Read go version -m without exposing the build host or its paths."""
    lines = metadata.splitlines()
    if not lines or lines[0].rsplit(": ", 1)[-1] != expected:
        raise ValueError("Embedded runtime differs from patched engine lock")
    paths, roots = [], []
    dependencies = {}
    previous = None
    for line in lines[1:]:
        # The tab-separated path of a local replacement can contain spaces.
        row = line.strip()
        fields = row.split("\t") if "\t" in row else row.split()
        if fields and fields[0] == "path":
            paths.append(fields[1:])
        if not fields or fields[0] not in {"dep", "mod", "=>"}:
            previous = None
            continue
        if len(fields) < 3 or not fields[1] or not fields[2]:
            raise ValueError("Incomplete linked Go module record")
        kind, module, version = fields[:3]
        # Go prints local and remote replacements as separate => records.
        # A dependency can have an innocuous name but link a different module.
        identity = re.sub(r"/v[0-9]+$", "", module.lower().replace("\\", "/").rstrip("/"))
        local = kind == "=>" and version == "(devel)"
        directory = identity.rsplit("/", 1)[-1]
        if identity in RESERVED_ENGINES or (local and directory in RESERVED_DIRECTORIES):
            raise ValueError("Unreleased overlay engine in Go build information")
        if kind == "mod":
            roots.append((module, version))
            previous = None
        elif kind == "dep":
            if module in dependencies or version == "(devel)":
                raise ValueError("Duplicate or unversioned linked Go module")
            dependencies[module] = {"version": version}
            previous = module
        else:
            if not previous:
                raise ValueError("Orphan or repeated module replacement")
            if local:
                if previous not in LOCAL_MODULES or module != "../" + LOCAL_MODULES[previous]:
                    raise ValueError("Unexpected local module replacement")
                dependencies[previous]["local"] = LOCAL_MODULES[previous]
            else:
                if previous in LOCAL_MODULES:
                    raise ValueError("Embedded engine must use its local source")
                dependencies[previous]["replacement"] = {"name": module, "version": version}
            previous = None
    if roots != [(BRIDGE, "(devel)")] or BRIDGE in dependencies:
        raise ValueError("Missing or ambiguous Android bridge")
    if abi is not None and paths != [[f"{BRIDGE}/build/{GO_ARCH[abi]}/libgojni"]]:
        raise ValueError("Bridge build target does not match JNI architecture")
    check_local_modules(dependencies)
    return dependencies


def check_native(path: Path, expected: str) -> dict:
    components = {}
    with zipfile.ZipFile(path) as archive:
        members = native_inventory(archive, aar=True)
        if archive.namelist().count("classes.jar") != 1:
            raise ValueError("Missing or duplicate engine classes")
        for abi in PRIMARY_ABIS:
            payload = archive.read(members[f"jni/{abi}/libgojni.so"])
            check_elf(payload, abi)
            with tempfile.TemporaryDirectory() as directory:
                library = Path(directory) / "libgojni.so"
                library.write_bytes(payload)
                metadata = subprocess.check_output(["go", "version", "-m", str(library)], text=True)
                modules = check_go_modules(metadata, expected, abi)
                components[abi] = {"sha256": hashlib.sha256(payload).hexdigest(), "modules": modules}
    return components


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    version = json.loads((root / "native/engine-lock.json").read_bytes())["go"]
    inventory = check_native(Path(sys.argv[1]), "go" + version)
    if len(sys.argv) == 3:
        from native_sbom import write_sbom
        write_sbom(root, Path(sys.argv[1]), inventory, Path(sys.argv[2]))
    print("Embedded Go engine: both primary ABIs, linked components and ELF16KiB alignment valid")
