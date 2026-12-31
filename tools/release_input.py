"""Describe the Android release build passed to an independent signer."""

import argparse
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET

from build_manifest import AAR, apk_record, describe, native_members

ANDROID = "{http://schemas.android.com/apk/res/android}"
PACKAGE = "io.syn443.android"
APK = Path("app/build/outputs/apk/release/app-release-unsigned.apk")
VPN_SERVICE = PACKAGE + ".vpn.TunnelService"
TRIAL_SERVICE = PACKAGE + ".TrialFixtureVpnService"
VPN_PERMISSION = "android.permission.BIND_VPN_SERVICE"
VPN_ACTION = "android.net.VpnService"


def component_name(element):
    raw = element.get(ANDROID + "name", "")
    if raw.startswith("."):
        return PACKAGE + raw
    if raw and "." not in raw:
        return PACKAGE + "." + raw
    return raw


def inspect_vpn_service(xml):
    """Require the ordinary VPN owner without an emulator fixture."""
    return _inspect_vpn_service(xml, debug=False)


def inspect_debug_vpn_service(xml):
    """The debug APK also needs one explicit, same-process test service."""
    return _inspect_vpn_service(xml, debug=True)


def _inspect_vpn_service(xml, *, debug):
    manifest = ET.fromstring(xml)
    if manifest.tag != "manifest" or manifest.get("package") != PACKAGE:
        raise ValueError("unexpected application")
    app, = manifest.findall("application")
    if app.get(ANDROID + "enabled", "true") != "true":
        raise ValueError("VPN application must be enabled")

    services = app.findall("service")
    trials = [service for service in services if component_name(service) == TRIAL_SERVICE]
    if debug:
        if (app.get(ANDROID + "debuggable") != "true" or app.get(ANDROID + "process", PACKAGE) != PACKAGE or
                app.get(ANDROID + "permission") == VPN_PERMISSION or len(trials) != 1):
            raise ValueError("expected a debug application with one trial VPN fixture")
        trial = trials[0]
        name = trial.get(ANDROID + "name")
        if (name not in (".TrialFixtureVpnService", TRIAL_SERVICE) or len(trial) or (trial.text or "").strip() or
                trial.attrib != {ANDROID + "name": name, ANDROID + "permission": VPN_PERMISSION,
                                 ANDROID + "exported": "false"}):
            raise ValueError("unexpected trial VPN service declaration")
        # Exempt only this exact declaration from the ordinary owner check.
        services.remove(trial)
    elif trials:
        raise ValueError("trial VPN fixture in release package")

    def declares_vpn(service):
        return any(action.get(ANDROID + "name") == VPN_ACTION
                   for action in service.findall("intent-filter/action"))

    # A disabled declaration could be enabled later. Include either marker,
    # inherited permissions and duplicate declarations of the owner itself.
    owners = [service for service in services
              if component_name(service) == VPN_SERVICE or declares_vpn(service) or
              service.get(ANDROID + "permission", app.get(ANDROID + "permission")) == VPN_PERMISSION]
    if len(owners) != 1 or component_name(owners[0]) != VPN_SERVICE:
        raise ValueError("expected exactly one VPN service owned by TunnelService")
    vpn = owners[0]
    if (vpn.get(ANDROID + "permission") != VPN_PERMISSION or not declares_vpn(vpn) or
            vpn.get(ANDROID + "exported") != "true" or vpn.get(ANDROID + "enabled", "true") != "true" or
            (debug and vpn.get(ANDROID + "process") != ":controller")):
        raise ValueError("unexpected TunnelService permission, action or availability")
    return manifest, app


def inspect_manifest(xml, metadata):
    manifest, app = inspect_vpn_service(xml)
    if (manifest.get(ANDROID + "versionCode") != str(metadata["versionCode"]) or
            manifest.get(ANDROID + "versionName") != metadata["versionName"]):
        raise ValueError("manifest and APK output metadata disagree")
    sdk, = manifest.findall("uses-sdk")
    minimum = int(sdk.attrib[ANDROID + "minSdkVersion"])
    target = int(sdk.attrib[ANDROID + "targetSdkVersion"])
    if minimum != 29 or target < 37:
        raise ValueError("unexpected release SDK")
    if (app.get(ANDROID + "allowBackup") != "false" or
            any(app.get(ANDROID + flag, "false") != "false"
                for flag in ("debuggable", "testOnly", "usesCleartextTraffic")) or
            manifest.findall("instrumentation")):
        raise ValueError("debug, backup or cleartext application flags")

    control, = [item for item in app.findall("provider") if component_name(item) == PACKAGE + ".vpn.ControlProvider"]
    if control.get(ANDROID + "exported") != "false" or control.get(ANDROID + "authorities") != "io.syn443.control":
        raise ValueError("release control provider must be private")
    diagnostic, = [item for item in app.findall("provider") if component_name(item) == PACKAGE + ".vpn.OperatorReadProvider"]
    expected = {"authorities": "io.syn443.operator.read", "permission": "android.permission.DUMP",
                "exported": "true", "process": ":controller", "grantUriPermissions": "false"}
    if (any(diagnostic.get(ANDROID + key) != value for key, value in expected.items()) or
            any(diagnostic.get(ANDROID + key) is not None for key in ("readPermission", "writePermission")) or
            diagnostic.findall("path-permission") or diagnostic.findall("grant-uri-permission")):
        raise ValueError("unexpected release operator read boundary")
    probes = {PACKAGE + ".HostProbeService", PACKAGE + ".EarlyEngineProbeService"}
    if (any(component_name(item) in probes for item in app.findall("service")) or
            any("io.syn443.chat.fixture" in item.get(ANDROID + "authorities", "").split(";")
                for item in app.findall("provider"))):
        raise ValueError("debug fixture in release package")
    return {"minSdk": minimum, "targetSdk": target}


def inventory(root, manifest, commit):
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("invalid source revision")
    apk = apk_record(root, APK, PACKAGE)
    sdk = inspect_manifest(manifest, apk)
    libraries = native_members(root / APK, "lib")
    if libraries != native_members(root / AAR, "jni"):
        raise ValueError("release APK differs from the verified native engine artifact")
    return {"schemaVersion": 1, "kind": "unsigned-release-input", "sourceCommit": commit,
            "apk": {**apk, **sdk, "file": APK.name}, "nativeLibraries": libraries,
            "engineLock": describe(root / "native/engine-lock.json"),
            "contractLock": describe(root / "contracts/lock.json")}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument("--check-vpn-service", action="store_true",
                        help="require the single VPN owner without test fixtures")
    checks.add_argument("--check-debug-vpn-service", action="store_true",
                        help="require the VPN owner and the private debug trial fixture")
    parser.add_argument("manifest", type=Path)
    parser.add_argument("source_commit", nargs="?")
    parser.add_argument("output", type=Path, nargs="?")
    args = parser.parse_args(argv)
    if args.check_vpn_service or args.check_debug_vpn_service:
        if args.source_commit is not None or args.output is not None:
            parser.error("VPN service checks accept only the manifest")
        inspect = inspect_debug_vpn_service if args.check_debug_vpn_service else inspect_vpn_service
        inspect(args.manifest.read_bytes())
        return
    if args.source_commit is None or args.output is None:
        parser.error("release inventory requires a source commit and output path")
    record = inventory(Path.cwd(), args.manifest.read_bytes(), args.source_commit)
    args.output.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
