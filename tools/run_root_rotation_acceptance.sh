#!/usr/bin/env bash
set -euo pipefail

test "${GITHUB_ACTIONS:-}" = true
test "${SYN443_CI_AVD:-}" = syn443-ci
test "$(adb -e emu avd name | tr -d '\r')" = $'syn443-ci\nOK'
test "$(adb -e shell getprop ro.build.version.sdk | tr -d '\r')" = 35
case "$(adb -e shell getprop ro.hardware | tr -d '\r')" in
  ranchu|goldfish) ;;
  *) exit 1 ;;
esac
# The preceding installer scenario owns this disposable package and has logged
# out in finally. Do not reuse any data for the A/B root fixture.
adb -e uninstall io.syn443.android.test
adb -e uninstall io.syn443.android
fixture="$RUNNER_TEMP/syn443-root-rotation-private"
python3 tools/verify_upgrade_fixture.py verify "$fixture/base-debug.apk" "$fixture/new-debug.apk" \
  "$fixture/manifest.json" "$fixture/upgrade.json"
adb -e install "$fixture/base-debug.apk"
adb -e install -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
cleanup() {
  adb -e uninstall io.syn443.android.test
  adb -e uninstall io.syn443.android
}
trap cleanup EXIT
adb -e shell input keyevent KEYCODE_WAKEUP
adb -e shell wm dismiss-keyguard
adb -e shell appops set io.syn443.android ACTIVATE_VPN allow
adb -e shell pm grant io.syn443.android android.permission.POST_NOTIFICATIONS
python3 -c 'import sys; sys.path.insert(0, "tools"); from run_enrolled_vpn import root_rotation_phase; root_rotation_phase("seed")'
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
