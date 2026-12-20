"""Check the actual Go modules linked into both packaged engine ABIs."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

from check_apk import PRIMARY_ABIS, check_elf, native_inventory


REQUIRED_OVERLAY = {"github.com/netbirdio/netbird", "io.syn443/engine-netbird"}
# Match engine module identities, not entire organizations. WireGuard, hujson
# and management clients can be shared by unrelated providers.
RESERVED_ENGINES = {
    "tailscale.com", "github.com/tailscale/tailscale", "github.com/sagernet/tailscale",
    "github.com/tailscale/libtailscale", "github.com/sagernet/sing-tailscale",
    "github.com/zerotier/zerotierone", "github.com/zerotier/libzt",
    "io.syn443/engine-tailscale", "io.syn443/engine-zerotier",
}
RESERVED_DIRECTORIES = {name.rsplit("/", 1)[-1] for name in RESERVED_ENGINES} | {"zerotier"}


def check_go_modules(metadata: str, expected: str) -> None:
    lines = metadata.splitlines()
    if not lines or lines[0].rsplit(": ", 1)[-1] != expected:
        raise ValueError("Embedded runtime differs from patched engine lock")
    dependencies = set()
    previous = None
    for line in lines[1:]:
        # The tab-separated path of a local replacement can contain spaces.
        row = line.strip()
        fields = row.split("\t") if "\t" in row else row.split()
        if not fields or fields[0] not in {"dep", "mod", "=>"}:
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
        if kind == "=>" and previous in REQUIRED_OVERLAY:
            if module != previous and not (local and directory == previous.rsplit("/", 1)[-1]):
                raise ValueError("Unexpected NetBird module replacement")
        if kind == "dep":
            if module in dependencies:
                raise ValueError("Duplicate linked Go module")
            dependencies.add(module)
        previous = module
    if not REQUIRED_OVERLAY.issubset(dependencies):
        raise ValueError("Missing linked NetBird adapter or SDK")


def check_native(path: Path, expected: str) -> None:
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
                check_go_modules(metadata, expected)


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    version = json.loads((root / "native/engine-lock.json").read_bytes())["go"]
    check_native(Path(sys.argv[1]), "go" + version)
    print("Embedded Go engine: both primary ABIs, NetBird inventory and ELF16KiB alignment valid")
