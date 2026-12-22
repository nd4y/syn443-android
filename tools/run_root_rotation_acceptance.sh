#!/usr/bin/env bash
set -euo pipefail

source tools/installer_emulator.sh
require_installer_emulator
echo "Installer acceptance: prepare root rotation"
# The preceding installer scenario owns this disposable package and has logged
# out in finally. Do not reuse any data for the A/B root fixture.
installer_adb uninstall io.syn443.android.test
installer_adb uninstall io.syn443.android
fixture="$RUNNER_TEMP/syn443-root-rotation-private"
python3 tools/verify_upgrade_fixture.py verify "$fixture/base-debug.apk" "$fixture/new-debug.apk" \
  "$fixture/manifest.json" "$fixture/upgrade.json"
installer_adb install "$fixture/base-debug.apk"
installer_adb install -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
cleanup() {
  echo "Installer acceptance: remove disposable packages"
  installer_adb uninstall io.syn443.android.test
  installer_adb uninstall io.syn443.android
}
trap cleanup EXIT
installer_adb shell input keyevent KEYCODE_WAKEUP
installer_adb shell wm dismiss-keyguard
installer_adb shell appops set io.syn443.android ACTIVATE_VPN allow
installer_adb shell pm grant io.syn443.android android.permission.POST_NOTIFICATIONS
python3 -c 'import sys; sys.path.insert(0, "tools"); from run_enrolled_vpn import root_rotation_phase; root_rotation_phase("seed")'
echo "Installer acceptance: verify root rotation"
python3 tools/run_enrolled_vpn.py --root-rotation
python3 tools/check_test_evidence.py root-rotation
python3 - "$fixture" <<'PY'
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
sys.path.insert(0, 'tools')
from collect_public_emulator import sanitize
directory = Path(sys.argv[1])
ET.ElementTree(sanitize(ET.parse(directory / 'result.xml').getroot())).write(
    directory / 'public-tests.xml', encoding='utf-8', xml_declaration=True)
PY
