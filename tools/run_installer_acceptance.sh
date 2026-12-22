#!/usr/bin/env bash
set -euo pipefail

source tools/installer_emulator.sh
require_installer_emulator
# A new emulator has no installed identity. The run never receives a real account.
packages=$(installer_adb shell pm list packages --user 0 io.syn443.android | tr -d '\r')
test -z "$packages"
case "${1:---system-installer}" in
  --system-installer)
    echo "Installer acceptance: release consent"
    python3 tools/run_release_operator_consent.py
    base="$RUNNER_TEMP/base-debug.apk"
    driver=app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk ;;
  --online-upgrade)
    base="$RUNNER_TEMP/base-debug.apk"
    driver=app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk ;;
  --historical|--compatibility-rollback)
    base="$RUNNER_TEMP/historical-upgrade/previous.apk"
    driver="$RUNNER_TEMP/historical-upgrade/driver.apk" ;;
  *) exit 2 ;;
esac
echo "Installer acceptance: install baseline"
installer_adb install "$base"
installer_adb install -t "$driver"
installer_adb shell appops set io.syn443.android ACTIVATE_VPN allow
installer_adb shell pm grant io.syn443.android android.permission.POST_NOTIFICATIONS
original=$(installer_adb shell settings get global stay_on_while_plugged_in | tr -d '\r')
restore_display() {
  echo "Installer acceptance: restore emulator settings"
  if [[ "$original" == null ]]; then installer_adb shell settings delete global stay_on_while_plugged_in
  else installer_adb shell settings put global stay_on_while_plugged_in "$original"; fi
}
trap restore_display EXIT
installer_adb shell settings put global stay_on_while_plugged_in 7
installer_adb shell input keyevent KEYCODE_WAKEUP
installer_adb shell wm dismiss-keyguard
echo "Installer acceptance: verify update"
python3 tools/run_enrolled_vpn.py "${1:---system-installer}"
