#!/usr/bin/env bash
# Actions-only lifetime owner for generated, unpublished Go wire specimens.
set -euo pipefail
if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_TEMP:-}" != /* || "${RUNNER_TEMP:-}" == / || ! -d "$RUNNER_TEMP" || -L "$RUNNER_TEMP" || "$#" -lt 1 || "$1" != ./gradlew ]]; then
  echo 'operation_conformance_admission_failed' >&2
  exit 1
fi
case " $* " in
  *' :core:identity:check '*|*' :core:identity:test '*) ;;
  *) echo 'operation_conformance_identity_command_required' >&2; exit 1 ;;
esac
case " $* " in
  *' :core:policy:measurementScopeInteropTest '*) ;;
  *) echo 'measurement_scope_interop_command_required' >&2; exit 1 ;;
esac
case " $* " in
  *' :core:identity:runtimeSelectorInteropTest '*) ;;
  *) echo 'runtime_selector_interop_command_required' >&2; exit 1 ;;
esac
umask 077
SYN443_OPERATION_SOURCE_SHA=2dc3dd7c4324c63eed0f453d9eff2c8bcedb0f7f
SYN443_OPERATION_OWNED="$(mktemp -d "${RUNNER_TEMP}/syn443-operation-wire.XXXXXXXX")"
SYN443_OPERATION_FIXTURE="$SYN443_OPERATION_OWNED/operations.json"
SYN443_MEASUREMENT_INTEROP_OUTPUT="$SYN443_OPERATION_OWNED/measurement-scope.json"
SYN443_RUNTIME_SELECTOR_INTEROP_OUTPUT="$SYN443_OPERATION_OWNED/runtime-selector.json"
SYN443_RUNTIME_SELECTOR_INTEROP_VALIDATE="$SYN443_OPERATION_OWNED/android-runtime-selector.json"
export SYN443_OPERATION_SOURCE_SHA SYN443_OPERATION_OWNED SYN443_OPERATION_FIXTURE SYN443_MEASUREMENT_INTEROP_OUTPUT
readonly SYN443_OPERATION_SOURCE_SHA SYN443_OPERATION_OWNED SYN443_OPERATION_FIXTURE SYN443_MEASUREMENT_INTEROP_OUTPUT
export SYN443_RUNTIME_SELECTOR_INTEROP_OUTPUT SYN443_RUNTIME_SELECTOR_INTEROP_VALIDATE
readonly SYN443_RUNTIME_SELECTOR_INTEROP_OUTPUT SYN443_RUNTIME_SELECTOR_INTEROP_VALIDATE
cleanup_operation_conformance() {
  local status=$?
  trap - EXIT
  if ! rm -rf -- "$SYN443_OPERATION_OWNED"; then
    if [[ "$status" -eq 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup_operation_conformance EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
python3 - <<'PY'
import io
import os
from pathlib import Path, PurePosixPath
import tarfile
import urllib.request

source = os.environ['SYN443_OPERATION_SOURCE_SHA']
assert source == '2dc3dd7c4324c63eed0f453d9eff2c8bcedb0f7f'
owned = Path(os.environ['SYN443_OPERATION_OWNED'])
runner = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
assert owned.is_dir() and not owned.is_symlink() and owned.parent.resolve(strict=True) == runner
assert owned.name.startswith('syn443-operation-wire.')
url = 'https://codeload.github.com/nd4y/syn443-control-plane/tar.gz/' + source
request = urllib.request.Request(url, headers={'Accept': 'application/gzip', 'User-Agent': 'syn443-operation-conformance'})
try:
    with urllib.request.urlopen(request, timeout=60) as response:
        assert response.geturl() == url and response.status == 200
        archive = response.read(16 * 1024 * 1024 + 1)
    assert 0 < len(archive) <= 16 * 1024 * 1024
    prefix = 'syn443-control-plane-' + source
    destination = owned / 'source'
    destination.mkdir(mode=0o700)
    files = set()
    total = 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as bundle:
        for index, member in enumerate(bundle):
            assert index < 10000 and (member.isdir() or member.isfile())
            name = PurePosixPath(member.name)
            assert not name.is_absolute() and name.parts and name.parts[0] == prefix
            assert all(part not in ('', '.', '..') and '\\' not in part for part in name.parts)
            relative = name.parts[1:]
            if not relative:
                assert member.isdir()
                continue
            path = destination.joinpath(*relative)
            if member.isdir():
                path.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            assert 0 <= member.size <= 4 * 1024 * 1024 and member.name not in files
            total += member.size
            assert total <= 64 * 1024 * 1024
            files.add(member.name)
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            stream = bundle.extractfile(member)
            assert stream is not None
            with stream, path.open('xb') as output:
                value = stream.read(member.size + 1)
                assert len(value) == member.size
                output.write(value)
    assert (destination / 'cmd/layer-fixture/operations.go').is_file()
    assert (destination / 'go.mod').read_text(encoding='utf-8').splitlines()[0] == 'module github.com/nd4y/syn443-control-plane'
except Exception:
    raise SystemExit('operation_conformance_source_unavailable')
PY
if [[ "$(go env GOVERSION)" != go1.27.4 ]]; then
  echo 'operation_conformance_go_version_mismatch' >&2
  exit 1
fi
(
  cd "$SYN443_OPERATION_OWNED/source"
  GOTOOLCHAIN=local GOWORK=off go run -mod=readonly ./cmd/layer-fixture --operations > "$SYN443_OPERATION_FIXTURE"
  GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=readonly bash tools/test_enrollment.sh --measurement-scope
)
runtime_selector_fixture() {
  local mode=$1
  local omitted
  case "$mode" in
    generate) omitted=SYN443_RUNTIME_SELECTOR_INTEROP_VALIDATE ;;
    validate) omitted=SYN443_RUNTIME_SELECTOR_INTEROP_OUTPUT ;;
    *) return 1 ;;
  esac
  local record="$SYN443_OPERATION_OWNED/runtime-selector-$mode.go.jsonl"
  (
    cd "$SYN443_OPERATION_OWNED/source"
    env -u "$omitted" GOTOOLCHAIN=local GOWORK=off go test -mod=readonly -count=1 -json \
      -run '^TestRuntimeRouteSelectionInteropFixture$' ./internal/enrollment
  ) > "$record"
  python3 - "$record" "$mode" <<'PY'
import json
from pathlib import Path
import sys
path = Path(sys.argv[1])
assert 0 < path.stat().st_size <= 1_048_576
expected = 'TestRuntimeRouteSelectionInteropFixture'
entries = [json.loads(line) for line in path.read_text().splitlines()]
terminal = [item for item in entries if item.get('Test') == expected and item.get('Action') in ('pass', 'fail', 'skip')]
assert len(terminal) == 1 and terminal[0].get('Action') == 'pass'
assert terminal[0].get('Package') == 'github.com/nd4y/syn443-control-plane/internal/enrollment'
print(expected + ' passed (' + sys.argv[2] + ')')
PY
}
runtime_selector_fixture generate
python3 - <<'PY'
import os
from pathlib import Path
path = Path(os.environ['SYN443_OPERATION_FIXTURE'])
assert path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 65536, 'operation_conformance_fixture_missing_or_unbounded'
scope = Path(os.environ['SYN443_MEASUREMENT_INTEROP_OUTPUT'])
assert scope.parent == path.parent and scope.is_file() and not scope.is_symlink() and 0 < scope.stat().st_size <= 65536, 'measurement_scope_fixture_missing_or_unbounded'
selector = Path(os.environ['SYN443_RUNTIME_SELECTOR_INTEROP_OUTPUT'])
assert selector.parent == path.parent and selector.is_file() and not selector.is_symlink() and 0 < selector.stat().st_size <= 65536, 'runtime_selector_fixture_missing_or_unbounded'
PY
# Preserve the original Gradle command/status. Do not exec: EXIT owns cleanup.
set +e
"$@"
status=$?
set -e
if [[ "$status" -ne 0 ]]; then exit "$status"; fi
runtime_selector_fixture validate
python3 - <<'PY'
import json
import os
from pathlib import Path
result = Path('core/identity/build/reports/runtime-selector-conformance.json')
result.parent.mkdir(parents=True, exist_ok=True)
with result.open('x', encoding='utf-8') as output:
    json.dump({
        'schemaVersion': 1,
        'controlPlaneSource': os.environ['SYN443_OPERATION_SOURCE_SHA'],
        'goTest': 'TestRuntimeRouteSelectionInteropFixture',
        'generate': 'PASS',
        'validate': 'PASS',
    }, output, sort_keys=True)
    output.write('\n')
PY
