"""Build a runner-local APK pair with different embedded public installation roots.

Only the fixed synthetic profiles enter APKs. Publisher's ephemeral private keys
are closed before returning and neither the APK pair nor its inputs are uploaded.
"""
import contextlib
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from build_manifest import APKS, describe, native_members
from check_installation_profile import check_profile
from policy_fixture import Publisher, b64
from verify_signed_apk import signer_digest
from verify_upgrade_fixture import inspect_pair


def profiles(previous, following, policy, now):
    def signed(key, kid, kind, body):
        return key.signed_document({"alg": "ES256", "kid": kid, "typ": kind}, body)

    old = {"id": "ci-root-old", "epoch": 1, "spki": previous.spki}
    new = {"id": "ci-root-new", "epoch": 2, "spki": following.spki}
    transition = {"schemaVersion": 1, "audience": "syn443-root-transition", "from": old["id"],
                  "to": new["id"], "spki": new["spki"], "epoch": 2,
                  "issuedAt": now, "notBefore": now, "expires": now + 86400}

    def service(anchor, key, revision):
        value = {"schemaVersion": 1, "audience": "syn443-client-bootstrap", "rootEpoch": anchor["epoch"],
                 "revision": revision, "serviceId": "emulator", "issuer": "https://id.example.invalid/realms/test",
                 "clientId": "test", "apiOrigin": "https://control.example.invalid", "roots": {"policy-ci": policy.spki},
                 "issuedAt": now, "notBefore": now, "expires": now + 86400}
        return signed(key, anchor["id"], "syn443-bootstrap+jws", value)

    values = ({"schemaVersion": 1, "anchor": old, "service": service(old, previous, 2)},
              {"schemaVersion": 2, "anchor": new, "service": service(new, following, 3),
               "upgrade": {"previousAnchor": old, "rotation": {
                   "previous": signed(previous, old["id"], "syn443-root-transition+jws", transition),
                   "next": signed(following, new["id"], "syn443-root-transition+jws", transition)}}})
    encoded = tuple(b64(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")) for value in values)
    for value in encoded:
        check_profile(value)
    return encoded


def main(directory, manifest_path):
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise ValueError("Hosted fixture only")
    directory.mkdir(mode=0o700)
    root = Path(__file__).resolve().parents[1]
    manifest = json.loads(manifest_path.read_bytes())
    original = root / APKS[0][0]
    # These have already been sealed for ordinary CI; never rewrite its receipt.
    expected_signer = signer_digest(Path(os.environ["ANDROID_HOME"]) / "build-tools/36.0.0/apksigner", original)
    metadata = original.with_name("output-metadata.json")
    with tempfile.TemporaryDirectory(prefix="syn443-root-build-") as saved:
        saved = Path(saved)
        shutil.copyfile(original, saved / "before.apk")
        shutil.copyfile(metadata, saved / "before.json")
        try:
            with contextlib.ExitStack() as stack:
                keys = [stack.enter_context(contextlib.closing(Publisher())) for _ in range(3)]
                pair = profiles(*keys, int(time.time()) - 10)
                for index, profile in enumerate(pair):
                    command = ["./gradlew", *(["-Psyn443CiUpgrade=true"] if index else []), ":app:assembleDebug"]
                    subprocess.run(command, cwd=root, env={**os.environ, "SYN443_INSTALLATION_PROFILE": profile},
                                   check=True, timeout=600)
                    shutil.copyfile(original, directory / ("new-debug.apk" if index else "base-debug.apk"))
        finally:
            # Keep the prior output and its selector metadata byte-identical;
            # already sealed ordinary/release artifacts are never replaced.
            shutil.copyfile(saved / "before.apk", original)
            shutil.copyfile(saved / "before.json", metadata)
    base, candidate = directory / "base-debug.apk", directory / "new-debug.apk"
    local_manifest = copy.deepcopy(manifest)
    local_manifest["artifacts"][APKS[0][0].as_posix()].update(describe(base))
    receipt = inspect_pair(base, candidate, local_manifest, root)
    if receipt["signerSha256"] != expected_signer or native_members(base, "lib") != manifest["nativeLibraries"]["debugApk"]:
        raise ValueError("Root fixture changed the signer or embedded engine")
    (directory / "manifest.json").write_text(json.dumps(local_manifest, sort_keys=True) + "\n", encoding="utf-8")
    (directory / "upgrade.json").write_text(json.dumps(receipt, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
