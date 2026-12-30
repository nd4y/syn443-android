"""Verify synthetic mobile administrative exchanges in the Actions-owned Go tree."""

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


PACKAGES = {
    "revocation": ("chatweb", "TestMobileRevocationInterop", 4096, 1024,
                   ["generate"], ["accept", "reject_other_confirmation"]),
    "invitation": ("catalog", "TestMobileInvitationInterop", 32768, 8192,
                   ["signed_link_and_states"],
                   ["recipient", "issue", "pending", "approve", "failed", "ready", "revoke",
                    "reject_recipient_grant", "reject_zero_read_version"]),
}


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


def fixture_failure(result, name, phase):
    # Go diagnostics can contain the entire request, link or signed descriptor.
    # Return only a known operation, stage, class and a bounded source location.
    if name not in PACKAGES or phase not in ("generate", "validate"):
        return "go_failed"
    folder = PACKAGES[name][0]
    source = "mobile_" + name + "_interop_test.go"
    where = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(source) + r":([1-9][0-9]{0,2}):")
    location = None
    kind = "test"
    for line in result.stdout.splitlines():
        try:
            event = json.loads(line)
        except (ValueError, TypeError):
            continue
        if not isinstance(event, dict):
            continue
        if event.get("Action") == "build-fail":
            kind = "build"
        if (event.get("Package") != "github.com/nd4y/syn443-control-plane/internal/" + folder and
                event.get("Action") != "build-output"):
            continue
        output = event.get("Output")
        if isinstance(output, str) and location is None:
            location = where.search(output)
    if location is None:
        location = where.search(result.stderr[:8192].decode("utf-8", errors="replace"))
    suffix = "_line_" + location[1] if location else ""
    return name + "_" + phase + "_" + kind + "_failed" + suffix


def run_fixture(source, phase, name):
    folder, test, _, _, generate, validate = PACKAGES[name]
    package = "github.com/nd4y/syn443-control-plane/internal/" + folder
    env = os.environ.copy()
    env.update(GOTOOLCHAIN="local", GOWORK="off", GOFLAGS="", GOPROXY="off",
               GONOPROXY="none")
    env["SYN443_MOBILE_" + name.upper() + "_PHASE"] = phase
    result = subprocess.run(
        ["go", "test", "-mod=readonly", "-count=1", "-json", "-run", "^" + test + "$",
         "./internal/" + folder],
        cwd=source, env=env, capture_output=True, timeout=180, check=False)
    if result.returncode != 0:
        require(False, fixture_failure(result, name, phase))
    # Successful go test exit alone also allows an absent or skipped case.
    cases = {}
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if event.get("Package") == package and event.get("Test") and event["Action"] != "output":
            cases.setdefault(event["Test"], []).append(event["Action"])
    children = generate if phase == "generate" else validate
    expected = [test] + [test + "/" + child for child in children]
    require(cases == {name: ["run", "pass"] for name in expected}, "missing_case_outcome")


def main():
    require(os.environ.get("GITHUB_ACTIONS") == "true" and len(sys.argv) == 2, "admission")
    phase = sys.argv[1]
    require(phase in ("generate", "validate"), "phase")
    runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    owned = Path(os.environ["SYN443_OPERATION_OWNED"])
    source = owned / "source"
    for name in PACKAGES:
        exchange(phase, runner, owned, source, name)


def exchange(phase, runner, owned, source, name):
    module, _, input_limit, output_limit, _, _ = PACKAGES[name]
    package = source / "internal" / module
    fixture = "mobile_" + name + "_interop_test.go"
    require(owned.parent == runner and re.fullmatch(r"syn443-operation-wire\.[A-Za-z0-9]{8}", owned.name)
            and package.resolve(strict=True) == package, "foreign_tree")
    for folder in (owned, source, source / "internal", package):
        info = folder.lstat()
        require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
                and info.st_uid == os.getuid(), "foreign_directory")

    template = Path(__file__).resolve().parent / "fixtures" / (fixture + ".txt")
    require(stat.S_ISREG(template.lstat().st_mode) and 0 < template.stat().st_size <= 16384, "template")
    content = template.read_bytes()
    installed = package / fixture
    vector = owned / ("mobile-" + name + "-go.json")
    request = owned / ("mobile-" + name + "-kotlin.json")
    if phase == "generate":
        require(not os.path.lexists(vector) and not os.path.lexists(request), "stale_specimen")
        # No replacement of any upstream file. The wrapper owns cleanup of the whole scratch tree.
        with installed.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(content)
    else:
        specimen(vector, input_limit)
        specimen(request, output_limit)
    require(specimen(installed, 16384) == content, "fixture_mismatch")
    run_fixture(source, phase, name)
    if phase == "generate":
        specimen(vector, input_limit)
        require(not os.path.lexists(request), "premature_reply")
    elif name == "invitation":
        print("Mobile invitation v1 verified in both directions, including signed link and rejected zero version")
    else:
        print("Mobile revocation v1 verified in both directions, including rejected confirmation")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        raise SystemExit("revocation_interop_failed") from None
