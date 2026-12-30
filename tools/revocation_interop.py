"""Verify the synthetic mobile revocation exchange in the Actions-owned Go tree."""

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


PACKAGE = "github.com/nd4y/syn443-control-plane/internal/chatweb"
TEST = "TestMobileRevocationInterop"
FIXTURE = "mobile_revocation_interop_test.go"


def require(condition, reason):
    if not condition:
        raise SystemExit("revocation_interop_" + reason)


def specimen(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_uid == os.getuid() and info.st_nlink == 1
            and 0 < info.st_size <= limit, "invalid_specimen")
    with path.open("rb") as stream:
        require(os.path.samestat(info, os.fstat(stream.fileno())), "changed_file")
        raw = stream.read(limit + 1)
    require(len(raw) == info.st_size, "changed_size")
    return raw


def run_fixture(source, phase):
    env = os.environ.copy()
    env.update(GOTOOLCHAIN="local", GOWORK="off", GOFLAGS="", GOPROXY="off",
               GONOPROXY="none", SYN443_MOBILE_REVOCATION_PHASE=phase)
    result = subprocess.run(
        ["go", "test", "-mod=readonly", "-count=1", "-json", "-run", "^" + TEST + "$",
         "./internal/chatweb"],
        cwd=source, env=env, capture_output=True, timeout=180, check=False)
    require(result.returncode == 0, "go_failed")
    # Successful go test exit alone also allows an absent or skipped case.
    cases = {}
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if event.get("Package") == PACKAGE and event.get("Test") and event["Action"] != "output":
            cases.setdefault(event["Test"], []).append(event["Action"])
    children = ["generate"] if phase == "generate" else ["accept", "reject_other_confirmation"]
    expected = [TEST] + [TEST + "/" + name for name in children]
    require(cases == {name: ["run", "pass"] for name in expected}, "missing_case_outcome")


def main():
    require(os.environ.get("GITHUB_ACTIONS") == "true" and len(sys.argv) == 2, "admission")
    phase = sys.argv[1]
    require(phase in ("generate", "validate"), "phase")
    runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    owned = Path(os.environ["SYN443_OPERATION_OWNED"])
    source = owned / "source"
    package = source / "internal" / "chatweb"
    require(owned.parent == runner and re.fullmatch(r"syn443-operation-wire\.[A-Za-z0-9]{8}", owned.name)
            and package.resolve(strict=True) == package, "foreign_tree")
    for folder in (owned, source, source / "internal", package):
        info = folder.lstat()
        require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
                and info.st_uid == os.getuid(), "foreign_directory")

    template = Path(__file__).resolve().parent / "fixtures" / (FIXTURE + ".txt")
    require(stat.S_ISREG(template.lstat().st_mode) and 0 < template.stat().st_size <= 16384, "template")
    content = template.read_bytes()
    installed = package / FIXTURE
    vector = owned / "mobile-revocation-go.json"
    request = owned / "mobile-revocation-kotlin.json"
    if phase == "generate":
        require(not os.path.lexists(vector) and not os.path.lexists(request), "stale_specimen")
        # No replacement of any upstream file. The wrapper owns cleanup of the whole scratch tree.
        with installed.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(content)
    else:
        specimen(vector, 4096)
        specimen(request, 1024)
    require(specimen(installed, 16384) == content, "fixture_mismatch")
    run_fixture(source, phase)
    if phase == "generate":
        specimen(vector, 4096)
        require(not os.path.lexists(request), "premature_reply")
    else:
        print("Mobile revocation v1 verified in both directions, including rejected confirmation")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        raise SystemExit("revocation_interop_failed") from None
