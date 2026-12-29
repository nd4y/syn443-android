"""Round-trip synthetic reports in the temporary tree owned by the Actions wrapper."""

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


PACKAGE = "github.com/nd4y/syn443-control-plane/internal/enrollment"
TEST = "TestRuntimeRouteSelectionInteropFixture"
OUTPUT = "SYN443_RUNTIME_SELECTOR_INTEROP_OUTPUT"
VALIDATE = "SYN443_RUNTIME_SELECTOR_INTEROP_VALIDATE"


def require(condition, reason):
    if not condition:
        raise SystemExit("runtime_selector_interop_" + reason)


def specimen(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_uid == os.getuid() and info.st_nlink == 1
            and 0 < info.st_size <= limit, "invalid_specimen")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) == info.st_size, "changed_specimen")
    return raw


def go_fixture(source, mode, path, *, reject=False):
    env = os.environ.copy()
    env.pop(OUTPUT, None)
    env.pop(VALIDATE, None)
    env.update(GOTOOLCHAIN="local", GOWORK="off", GOFLAGS="")
    env[mode] = str(path)
    result = subprocess.run(
        ["go", "test", "-mod=readonly", "-count=1", "-json", "-run", "^" + TEST + "$",
         "./internal/enrollment"],
        cwd=source, env=env, capture_output=True, timeout=180, check=False)
    # go test can exit successfully with no matching test or with a skipped case.
    outcome = "fail" if reject else "pass"
    require(result.returncode == (1 if reject else 0), "unexpected_exit")
    events = [json.loads(line) for line in result.stdout.splitlines()]
    case = [e for e in events if e.get("Package") == PACKAGE and e.get("Test") == TEST]
    require([e["Action"] for e in case if e["Action"] != "output"] == ["run", outcome],
            "missing_case_outcome")
    if reject:
        # The altered tuple is valid JSON and uses another real member. Only
        # the pinned fixture's exact comparison can produce this nil-error failure.
        diagnostics = [e["Output"].strip() for e in case if e["Action"] == "output"]
        require(sum(bool(re.fullmatch(
            r"runtime_route_selection_test\.go:\d+: Kotlin does not emit the exact supported Go observation <nil>",
            line)) for line in diagnostics) == 1, "wrong_rejection")


def main():
    require(os.environ.get("GITHUB_ACTIONS") == "true" and len(sys.argv) == 2, "admission")
    runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    owned = Path(os.environ["SYN443_OPERATION_OWNED"])
    source = owned / "source"
    require(owned.parent == runner and re.fullmatch(r"syn443-operation-wire\.[A-Za-z0-9]{8}", owned.name)
            and source.resolve(strict=True) == source and source.is_dir(), "foreign_tree")
    vector = owned / "runtime-selector.json"
    reply = owned / "runtime-kotlin.json"
    if sys.argv[1] == "generate":
        go_fixture(source, OUTPUT, vector)
        specimen(vector, 65536)
        return
    require(sys.argv[1] == "validate", "phase")
    body = specimen(reply, 1024)
    require(body.count(b'"memberIndex":0') == 1, "unexpected_member")
    changed = owned / "runtime-changed.json"
    with changed.open("xb") as stream:
        stream.write(body.replace(b'"memberIndex":0', b'"memberIndex":1'))
    go_fixture(source, VALIDATE, changed, reject=True)
    go_fixture(source, VALIDATE, reply)
    print("Runtime selector v2 verified: Go projection, Kotlin request, Go rejection and acceptance")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        raise SystemExit("runtime_selector_interop_failed") from None
