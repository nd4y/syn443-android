"""Exercise the real pinned scanner without printing any synthetic secret values."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

root = Path(__file__).resolve().parent.parent
scanner = str(Path(sys.argv[1]).resolve())
config = root / '.gitleaks.toml'
digest = json.loads((root / 'contracts/lock.json').read_text())['files']['openapi.json']
with tempfile.TemporaryDirectory() as directory:
    work = Path(directory)
    subprocess.run(['git', 'init', '-q', str(work)], check=True)
    (work / 'contracts').mkdir()
    target = work / 'contracts/lock.json'
    def scan(expected):
        subprocess.run(['git', '-C', str(work), 'add', '.'], check=True)
        result = subprocess.run([scanner, 'git', '.', '--pre-commit', '--staged',
                                 '--config', str(config), '--redact=100', '--no-banner'],
                                cwd=work, capture_output=True)
        assert result.returncode == expected, 'Secret gate test outcome mismatch'
    target.write_text(json.dumps({'openapi.json': digest}, indent=2))
    scan(0)
    # Changing one byte must remove the narrowly reviewed exemption.
    target.write_text(json.dumps({'openapi.json': ('0' if digest[0] != '0' else '1') + digest[1:]}, indent=2))
    scan(1)
    target.unlink()
    (work / 'unreviewed.json').write_text(json.dumps({'openapi.json': digest}, indent=2))
    scan(1)
    policy_digest = json.loads((root / 'contracts/lock.json').read_text())['files']['policy-openapi.json']
    (work / 'unreviewed.json').unlink()
    target.write_text(json.dumps({'policy-openapi.json': policy_digest}, indent=2))
    scan(0)
    target.write_text(json.dumps({'policy-openapi.json': ('0' if policy_digest[0] != '0' else '1') + policy_digest[1:]}, indent=2))
    scan(1)
    target.unlink()
    (work / 'unreviewed.json').write_text(json.dumps({'policy-openapi.json': policy_digest}, indent=2))
    scan(1)
    enrollment_digest = json.loads((root / 'contracts/lock.json').read_text())['files']['enrollment-openapi.json']
    (work / 'unreviewed.json').unlink()
    target.write_text(json.dumps({'enrollment-openapi.json': enrollment_digest}, indent=2))
    scan(0)
    target.write_text(json.dumps({'other-enrollment-openapi.json': enrollment_digest}, indent=2))
    scan(1)
    target.write_text(json.dumps({'enrollment-openapi.json': ('0' if enrollment_digest[0] != '0' else '1') + enrollment_digest[1:]}, indent=2))
    scan(1)
    target.unlink()
    (work / 'unreviewed.json').write_text(json.dumps({'enrollment-openapi.json': enrollment_digest}, indent=2))
    scan(1)
    (work / 'unreviewed.json').unlink()
    # The full history includes the reviewed contracts on other branches.
    # Require the same exact-field and path regression probes before and after adoption.
    reviewed_controls = {
        "996406cf487465f9245ef7d218f807403633c8522131afe5822482273ede5d56",
        "51fc672a492c428e5c1af996a92f9a3ddcc8af8611cd08362623117d32181fcd",
    }
    reviewed_controls.add(json.loads((root / 'contracts/lock.json').read_text())['files']['control-openapi.json'])
    for control_digest in sorted(reviewed_controls):
        target.write_text(json.dumps({'control-openapi.json': control_digest}, indent=2))
        scan(0)
        target.write_text(json.dumps({'control-openapi.json': ('0' if control_digest[0] != '0' else '1') + control_digest[1:]}, indent=2))
        scan(1)
        target.unlink()
        (work / 'unreviewed.json').write_text(json.dumps({'control-openapi.json': control_digest}, indent=2))
        scan(1)
        (work / 'unreviewed.json').unlink()
    delivery_contract = 'local-trial-delivery-device-openapi.json'
    # The scanner checks all refs, including staged versions of the public
    # schema. Probe the two reviewed historical digests on every branch.
    reviewed_delivery = {
        "00fe3dc58242783b4148add1870e7282c1ecc6a7e78566bc67131a15a02dc11f",
        "54010872edf634dd0b0c9059c7001847e11c8a7511523d310bc70176254e5599",
    }
    active_delivery = json.loads((root / 'contracts/lock.json').read_text())['files'].get(delivery_contract)
    if active_delivery is not None:
        assert active_delivery in reviewed_delivery
    for delivery_digest in sorted(reviewed_delivery):
        target.write_text(json.dumps({delivery_contract: delivery_digest}, indent=2))
        scan(0)
        target.write_text(json.dumps({delivery_contract: ('0' if delivery_digest[0] != '0' else '1') + delivery_digest[1:]}, indent=2))
        scan(1)
        target.write_text(json.dumps({'other-' + delivery_contract: delivery_digest}, indent=2))
        scan(1)
        target.unlink()
        (work / 'unreviewed.json').write_text(json.dumps({delivery_contract: delivery_digest}, indent=2))
        scan(1)
        (work / 'unreviewed.json').unlink()
    chat_digest = json.loads((root / 'contracts/lock.json').read_text())['files']['chat-openapi.json']
    target.write_text(json.dumps({'chat-openapi.json': chat_digest}, indent=2))
    scan(0)
    target.write_text(json.dumps({'chat-openapi.json': ('0' if chat_digest[0] != '0' else '1') + chat_digest[1:]}, indent=2))
    scan(1)
    target.unlink()
    (work / 'unreviewed.json').write_text(json.dumps({'chat-openapi.json': chat_digest}, indent=2))
    scan(1)
    (work / 'unreviewed.json').unlink()
    # The public device status contract is pinned by a published feature ref.
    status_digest = 'ccd5e92c2161b4546d7df0732347325282b96c9db12e6a769cc1e856e0b6b4f8'
    target.write_text(json.dumps({'support-status-openapi.json': status_digest}, indent=2))
    scan(0)
    changed_digest = ('0' if status_digest[0] != '0' else '1') + status_digest[1:]
    target.write_text(json.dumps({'support-status-openapi.json': changed_digest}, indent=2))
    scan(1)
    target.write_text(json.dumps({'unreviewed-openapi.json': status_digest}, indent=2))
    scan(1)
    target.unlink()
    (work / 'unreviewed.json').write_text(json.dumps({'support-status-openapi.json': status_digest}, indent=2))
    scan(1)
    (work / 'unreviewed.json').unlink()
    # The signature fixture has a public RFC7638 hash, not an API credential.
    # Exercise the actual recursive-hex decoder; changed value/other path still fail.
    fixture = json.loads((root / 'contracts/v1/policy-device-signature.json').read_text())
    fixture_path = work / 'contracts/v1/policy-device-signature.json'
    fixture_path.parent.mkdir()
    fixture_path.write_text(json.dumps(fixture, indent=2))
    scan(0)
    payload = json.loads(bytes.fromhex(fixture['payloadHex']))
    digest_value = payload['keyThumbprint']
    payload['keyThumbprint'] = ('A' if digest_value[0] != 'A' else 'B') + digest_value[1:]
    changed = dict(fixture)
    changed['payloadHex'] = json.dumps(payload, separators=(',', ':')).encode().hex()
    fixture_path.write_text(json.dumps(changed, indent=2))
    scan(1)
    fixture_path.unlink()
    (work / 'unreviewed.json').write_text(json.dumps(fixture, indent=2))
    scan(1)
    # A detector must inspect APK assets rather than silently skip the binary container.
    for suffix in ('apk', 'aar'):
        apk = work / ('synthetic.' + suffix)
        for payload, expected in (({'safe': 'synthetic'}, 0), ({'openapi.json': digest}, 1)):
            with zipfile.ZipFile(apk, 'w') as z:
                z.writestr('assets/synthetic.json', json.dumps(payload, indent=2))
            result = subprocess.run([sys.executable, str(root / 'tools/check_apk_secrets.py'), scanner, str(apk)],
                                    capture_output=True)
            assert (result.returncode != 0) == bool(expected), suffix + ' asset scanner test outcome mismatch'
print('Secret scanner: exact digest exception and APK/AAR asset detection verified')
