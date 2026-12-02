"""One fixed class-scoped hosted reproduction; never substitutes for the original CI gate."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

REPOSITORY = "nd4y/syn443-android"
BRANCH = "refs/heads/codex/a295-compose-class-diagnostic-20261202"
SOURCE = "0f44182849193beef5d5db57fb86a976c02b59a3"
RUN = 46815120541
ATTEMPT = 1
PRODUCER = 143242092603
APK = (15574955499, "syn443-prototype-debug-apks",
       "42c69a888627dd7085f1fa59a927b9ab3c027a0e28752252bd875e7c32e301b3")
MANIFEST = (15574054370, "syn443-build-manifest",
            "9850eeb202b7a44ec5ab9fa526ee304253db4b56cc23badd121322587ac2d2ce")
CLASS = "io.syn443.android.DiagnosticBundleUiTest"
# Exact original API29/37 XML order, artifacts15579341857/15579504875.
# API35 observed only the first four finishes and the fifth start.
METHODS = (
    "routeCancellationRemainsResponsiveWhilePollingAndRejectsLateReadyReply",
    "malformedUnknownOrInconsistentManifestNeverEnablesExportOrEchoesValues",
    "busyCollectionCannotOverlapOrExportAndCancellationIsExplicit",
    "readyPartialArchiveShowsCompositionSizeAndSeparateExportAction",
    "delayedDocumentResultAfterRestorationUsesReviewedArtifactAndCancelledPickerNeverReplaysCollection",
    "idlePresentationDoesNotCollectOrExportUntilAnExplicitClick",
)
OUTCOMES = {"prepared", "pass", "setup_failed", "deadline", "process_crashed", "invalid_result", "unsuccessful"}
MIB = 1024 * 1024
ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = ROOT / "original"


def checked(command, timeout=60, limit=MIB):
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if result.returncode or len(result.stdout) > limit or len(result.stderr) > limit:
        raise ValueError("Closed diagnostic command failed")
    return result.stdout


def hosted_scope(environment):
    if (environment.get("GITHUB_ACTIONS") != "true" or environment.get("GITHUB_REPOSITORY") != REPOSITORY
            or environment.get("GITHUB_EVENT_NAME") != "push" or environment.get("GITHUB_REF") != BRANCH
            or environment.get("GITHUB_RUN_ATTEMPT") != "1"
            or not re.fullmatch(r"[0-9a-f]{40}", environment.get("GITHUB_SHA", ""))):
        raise ValueError("Fixed disposable diagnostic only")


def original_modules():
    actual = checked(["git", "-C", str(ORIGINAL), "rev-parse", "HEAD"]).decode().strip()
    if actual != SOURCE or checked(["git", "-C", str(ORIGINAL), "diff", "--name-only", "HEAD"]):
        raise ValueError("Original source changed")
    # Import the original, reviewed verifier/parser, not replacements from this branch.
    sys.path.insert(0, str(ORIGINAL / "tools"))
    loaded = []
    for name in ("ci_input_artifacts", "protected_upgrade_inputs", "run_packaged_instrumentation"):
        spec = importlib.util.spec_from_file_location("original_" + name, ORIGINAL / "tools" / (name + ".py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        loaded.append(module)
    return loaded


def validate_producer(run, job):
    if (run.get("id") != RUN or run.get("head_sha") != SOURCE or run.get("run_attempt") != ATTEMPT
            or run.get("path") != ".github/workflows/ci.yml" or run.get("event") != "pull_request"
            or run.get("head_repository", {}).get("full_name") != REPOSITORY
            or job.get("id") != PRODUCER or job.get("run_id") != RUN or job.get("head_sha") != SOURCE
            or job.get("name") != "jvm-and-apk" or job.get("status") != "completed"
            or job.get("conclusion") != "success"
            or not job.get("started_at") or not job.get("completed_at")):
        raise ValueError("Different or unsuccessful producer")


def validate_input(artifact, expected, job, validator):
    number, name, digest = expected
    validator(artifact, number, name, RUN, SOURCE)
    if (artifact.get("digest") != "sha256:" + digest
            or not job["started_at"] <= artifact.get("created_at", "") <= job["completed_at"]):
        raise ValueError("Different producer bytes or attempt")


def verify_payload(runner):
    manifest = json.loads((Path(os.environ["RUNNER_TEMP"]) / "a295-manifest.json").read_bytes())
    if manifest.get("actionsAttempt") != ATTEMPT:
        raise ValueError("Different producer attempt")
    runner.verify_apks(ORIGINAL, manifest, SOURCE, RUN, ATTEMPT)
    # Both existing signatures must verify; exact APK hashes already bind their certificates.
    signer = Path(os.environ["ANDROID_HOME"]) / "build-tools/36.0.0/apksigner"
    for relative, _ in runner.APKS:
        checked([str(signer), "verify", str(ORIGINAL / relative)], timeout=120)


def prepare():
    inputs, transport, runner = original_modules()
    run = transport.api(f"actions/runs/{RUN}", REPOSITORY)
    job = transport.api(f"actions/jobs/{PRODUCER}", REPOSITORY)
    validate_producer(run, job)
    temp = Path(os.environ["RUNNER_TEMP"])
    members = [("build-manifest.json", temp / "a295-manifest.json", 65536)]
    apks = [(p.relative_to(inputs.APK_ROOT).as_posix(), ORIGINAL / p, 256 * MIB) for p, _ in runner.APKS]
    apks += [(p.with_name("output-metadata.json").relative_to(inputs.APK_ROOT).as_posix(),
              ORIGINAL / p.with_name("output-metadata.json"), MIB) for p, _ in runner.APKS]
    for expected, selected, limit in ((MANIFEST, members, MIB), (APK, apks, 512 * MIB)):
        artifact = transport.api(f"actions/artifacts/{expected[0]}", REPOSITORY)
        validate_input(artifact, expected, job, inputs.validate_artifact)
        for _, destination, _ in selected:
            destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temp) as scratch:
            # Existing exact-length, SHA256, closed-name/size and ZIP CRC reader.
            transport.read_members(Path(scratch), artifact, selected, limit, REPOSITORY)
    verify_payload(runner)


def execution_command():
    return ["adb", "-e", "shell", "am", "instrument", "-w", "-r", "-e", "listener",
            "io.syn443.android.DiagnosticBundleTestProgress", "-e", "class", CLASS,
            "io.syn443.android.test/io.syn443.android.EnrollmentDriver"]


def reserve_execution(path):
    # Even a failed install/execution cannot silently retry within this diagnostic job.
    with path.open("xb") as marker:
        marker.write(b"one fixed execution\n")


def validate_case(suite):
    cases = suite.findall("testcase")
    if (suite.tag != "testsuite" or suite.get("tests") != str(len(METHODS))
            or len(cases) != len(METHODS) or len(suite) != len(METHODS)
            or [(case.get("classname"), case.get("name")) for case in cases]
            != [(CLASS, method) for method in METHODS]):
        raise ValueError("Different, missing or misordered diagnostic cases")
    if any(case.find(tag) is not None for case in cases for tag in ("failure", "error", "skipped")):
        return "unsuccessful"
    return "pass"


def closed_crash():
    try:
        raw = checked(["adb", "-e", "logcat", "-b", "crash", "-d", "-t", "150"], timeout=15, limit=256 * 1024)
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"readable": False, "observed": False, "slotGapDuringActivityDestroy": False}
    return {"readable": True, "observed": bool(raw.strip()), "slotGapDuringActivityDestroy": all(token in raw for token in (
        b"java.lang.ArrayIndexOutOfBoundsException", b"androidx.compose.runtime.composer.gapbuffer.SlotWriter.moveSlotGapTo",
        b"android.app.ActivityThread.performDestroyActivity"))}


def run_once():
    _, _, runner = original_modules()
    verify_payload(runner)
    if (os.environ.get("SYN443_CI_AVD") != "syn443-ci"
            or not re.fullmatch(rb"emulator-[0-9]+", checked(["adb", "-e", "get-serialno"]).strip())
            or checked(["adb", "-e", "emu", "avd", "name"]).splitlines() != [b"syn443-ci", b"OK"]
            or checked(["adb", "-e", "shell", "getprop", "ro.build.version.sdk"]).strip() != b"35"):
        raise ValueError("Exact API35 disposable emulator required")
    reserve_execution(Path(os.environ["RUNNER_TEMP"]) / "a295-class-execution-once")
    for relative, _ in runner.APKS:
        checked(["adb", "-e", "install", "-r", str(ORIGINAL / relative)], timeout=180)
    checked(["adb", "-e", "logcat", "-b", "crash", "-c"])
    try:
        raw = checked(execution_command(), timeout=1200, limit=8 * MIB)
    except subprocess.TimeoutExpired:
        return "deadline", closed_crash()
    except ValueError:
        crash = closed_crash()
        return ("process_crashed" if crash["readable"] and crash["observed"] else "invalid_result"), crash
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            suite = runner.parse_run(raw.decode("utf-8", errors="replace"))
    except runner.InstrumentationInterrupted as error:
        # Do not publish exception text, arbitrary runner status, logcat or stack traces.
        outcome = "process_crashed" if str(error).startswith("Android instrumentation process_crashed;") else "invalid_result"
        return outcome, closed_crash()
    except ValueError:
        return "invalid_result", closed_crash()
    try:
        outcome = validate_case(suite)
    except ValueError:
        return "invalid_result", closed_crash()
    crash = closed_crash()
    if not crash["readable"]:
        return "invalid_result", crash
    return ("process_crashed" if crash["observed"] else outcome), crash


def report(outcome, crash=None):
    if outcome not in OUTCOMES:
        raise ValueError("Unknown closed outcome")
    if crash is not None and (set(crash) != {"readable", "observed", "slotGapDuringActivityDestroy"}
                              or any(type(value) is not bool for value in crash.values())):
        raise ValueError("Unknown crash projection")
    return {"schemaVersion": 2, "diagnosticOnly": True, "originalGate": "unchanged-failure",
            "sourceCommit": SOURCE, "producerRun": RUN, "producerAttempt": ATTEMPT, "producerJob": PRODUCER,
            "apkArtifact": APK[0], "apkArchiveSha256": APK[2], "manifestArtifact": MANIFEST[0],
            "manifestArchiveSha256": MANIFEST[2], "api": 35, "class": CLASS, "scope": "whole-class", "methods": list(METHODS),
            "outcome": outcome, "expectedTests": len(METHODS), "passedTests": len(METHODS) if outcome == "pass" else 0,
            "crash": crash or {"readable": False, "observed": False, "slotGapDuringActivityDestroy": False}}


def main(step):
    hosted_scope(os.environ)
    outcome, crash = "setup_failed", None
    try:
        if step == "prepare":
            prepare()
            outcome = "prepared"
        elif step == "run":
            outcome, crash = run_once()
        else:
            raise ValueError("Closed diagnostic step only")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        pass
    result = report(outcome, crash)
    result["diagnosticCommit"] = os.environ["GITHUB_SHA"]
    destination = ROOT / "diagnostic-evidence/outcome.json"
    destination.parent.mkdir(exist_ok=True)
    destination.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print("Fixed API35 class diagnostic: " + outcome)
    return 0 if outcome in {"prepared", "pass"} else 1


if __name__ == "__main__":
    try:
        code = main(sys.argv[1] if len(sys.argv) == 2 else "invalid")
    except Exception:
        print("Fixed API35 class diagnostic: setup_failed")
        code = 1
    raise SystemExit(code)
