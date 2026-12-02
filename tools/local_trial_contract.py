"""Exact public CP trial inputs and hosted-only synthetic interop wiring."""
import base64
import hashlib
import json
from pathlib import Path
import re

SOURCE = '515931e8da6486bcd6bc55c50066b7456bd55ef0'
ORIGINAL_SOURCE = '70d64d9fa91885af776a829f18c6826bc4f59f43'
LOCKED = {
    'local-trial.schema.json': '87ceefb0155ddd78647e6a4ca4b75a6015632bef5f4c59d0aaa5462c826a1211',
    'local-trial-vectors.json': 'f7067b3382d74bacedb528e8bfb9b1386b93c7460ac5aa3127cbf222f32fef0e',
}


def verify_contract(root):
    lock = json.loads((root / 'contracts/lock.json').read_text(encoding='utf-8'))['files']
    for name, digest in LOCKED.items():
        raw = (root / 'contracts/v1' / name).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == digest == lock[name], 'Local trial CP byte parity failed'
    schema = json.loads((root / 'contracts/v1/local-trial.schema.json').read_text(encoding='utf-8'))
    vectors = json.loads((root / 'contracts/v1/local-trial-vectors.json').read_text(encoding='utf-8'))
    assert schema['$defs']['contentHash']['pattern'] == '^[0-9a-f]{64}$'
    for shape in ('trial', 'permit'):
        value = schema['$defs'][shape]
        assert value['additionalProperties'] is False and set(value['required']) == set(value['properties'])
    assert len(vectors['cases']) == len({row['name'] for row in vectors['cases']}) == 36
    trial = vectors['documents']['trial']
    raw = json.dumps(trial, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
    digest = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')
    assert digest == vectors['hashes']['trial'] == vectors['documents']['permit']['trialHash']
    assert hashlib.sha256(vectors['compiledCandidate'].encode()).hexdigest() == trial['candidateContentHash']
    return 36


def verify_interop(root):
    script = (root / 'tools/prepare-operation-wire-conformance.sh').read_text(encoding='utf-8')
    producer = (root / 'tools/local-trial-go-fixture.go.txt').read_text(encoding='utf-8')
    gradle = (root / 'core/policy/build.gradle.kts').read_text(encoding='utf-8')
    workflow = (root / '.github/workflows/ci.yml').read_text(encoding='utf-8')
    consumer = (root / 'core/policy/src/test/kotlin/io/syn443/policy/LocalTrialGoInteropTest.kt').read_text(encoding='utf-8')
    assert script.count(SOURCE) == 2 and SOURCE in producer and SOURCE in consumer, 'Local trial producer pin drift'
    assert script.count(ORIGINAL_SOURCE) == 2 and 'SYN443_OPERATION_SOURCE_SHA=' + ORIGINAL_SOURCE in script, 'Original producer pin drift'
    for token in ('GITHUB_ACTIONS', 'RUNNER_TEMP', "trap cleanup_operation_conformance EXIT", 'rm -rf -- "$SYN443_OPERATION_OWNED"',
                  ':core:identity:check', ':core:policy:measurementScopeInteropTest', ':core:policy:supportStatusInteropTest',
                  ':core:policy:localTrialInteropTest', 'local_trial_interop_command_required',
                  'SYN443_LOCAL_TRIAL_INTEROP_OUTPUT="$SYN443_OPERATION_OWNED/local-trial.json"',
                  'export SYN443_LOCAL_TRIAL_INTEROP_OUTPUT', 'readonly SYN443_LOCAL_TRIAL_INTEROP_OUTPUT',
                  "go run -mod=readonly ./cmd/layer-fixture --operations", 'bash tools/test_enrollment.sh --measurement-scope',
                  "-run '^TestSupportStatusGoInteropSpecimen$'", "-run '^TestLocalTrialGoInteropSpecimen$'",
                  'cp -- tools/local-trial-go-fixture.go.txt', 'local_trial_fixture_missing_or_unbounded',
                  "extract_pinned_source(source, destination)", "extract_pinned_source(trial_source, trial_destination)",
                  "(trial_destination / 'contracts/v1' / name).read_bytes() == (Path('contracts/v1') / name).read_bytes()"):
        assert token in script, 'Missing hosted local trial producer or preservation fence'
    assert script.count('cp -- tools/local-trial-go-fixture.go.txt') == 1
    original_commands = '''(
  cd "$SYN443_OPERATION_OWNED/source"
  GOTOOLCHAIN=local GOWORK=off go run -mod=readonly ./cmd/layer-fixture --operations > "$SYN443_OPERATION_FIXTURE"
  GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=readonly bash tools/test_enrollment.sh --measurement-scope
  GOTOOLCHAIN=local GOWORK=off go test -mod=readonly -count=1 -run '^TestSupportStatusGoInteropSpecimen$' ./internal/policy
)
'''
    assert original_commands in script, 'Original producer checkout or commands changed'
    assert '''(
  cd "$SYN443_OPERATION_OWNED/trial-source"
  GOTOOLCHAIN=local GOWORK=off go test -mod=readonly -count=1 -run '^TestLocalTrialGoInteropSpecimen$' ./internal/policy
)
''' in script, 'Local trial did not use its separate checkout'
    assert 'cp -- tools/local-trial-go-fixture.go.txt "$SYN443_OPERATION_OWNED/trial-source/internal/policy/android_local_trial_interop_test.go"' in script
    assert 'O_WRONLY|os.O_CREATE|os.O_EXCL, 0600' in producer
    assert 'localTrialFixture(t)' in producer and 'localTrialToken(t,' in producer and 'VerifyLocalTrialPermit(' in producer
    assert 'x509.MarshalPKIXPublicKey(&key.PublicKey)' in producer
    fields = re.findall(r'`json:"([A-Za-z]+)"`', producer)
    assert len(fields) == len(set(fields)) == 9 and set(fields) == {'schemaVersion', 'producerCommit', 'trial', 'permit', 'policyPublic', 'trialHash', 'permitHash', 'lowerMs', 'upperMs'}
    assert 'MarshalECPrivateKey' not in producer
    assert 'MarshalPKCS8PrivateKey' not in producer
    assert 'key.D' not in producer
    assert 't.Log' not in producer and 'fmt.Print' not in producer
    assert 'exclude("**/LocalTrialGoInteropTest.class")' in gradle and 'tasks.register<Test>("localTrialInteropTest")' in gradle
    assert 'filter.setFailOnNoMatchingTests(true)' in gradle and 'SYN443_LOCAL_TRIAL_INTEROP_OUTPUT' in gradle
    assert ':core:policy:localTrialInteropTest ' in workflow and 'GoInteropTest")' in gradle
    assert 'Files.isRegularFile(path,LinkOption.NOFOLLOW_LINKS)' in consumer and 'local_trial_go_interop_failed' in consumer


if __name__ == '__main__':
    root = Path(__file__).resolve().parent.parent
    verify_contract(root)
    verify_interop(root)
    print('Local trial: exact CP contract bytes and hosted Go/Kotlin producer wiring verified; no execution claimed')
