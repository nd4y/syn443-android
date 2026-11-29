#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${SYN443_CI_AVD:-}" == syn443-ci ]]
test "$(adb -e emu avd name | tr -d '\r')" = $'syn443-ci\nOK'
test "$(adb -e shell getprop ro.build.version.sdk | tr -d '\r')" = 35
case "$(adb -e shell getprop ro.hardware | tr -d '\r')" in
  ranchu|goldfish) ;;
  *) exit 1 ;;
esac
adb -e shell svc data disable
adb -e shell cmd connectivity airplane-mode enable
test "$(adb -e shell cmd connectivity airplane-mode | tr -d '\r')" = enabled
adb -e shell svc wifi enable
original="$(adb -e shell settings get global stay_on_while_plugged_in | tr -d '\r')"
[[ "$original" == null || "$original" =~ ^[0-9]+$ ]]
restore() {
  if [[ "$original" == null ]]; then adb -e shell settings delete global stay_on_while_plugged_in
  else adb -e shell settings put global stay_on_while_plugged_in "$original"; fi
}
trap restore EXIT
adb -e shell settings put global stay_on_while_plugged_in 7
adb -e shell input keyevent KEYCODE_WAKEUP
adb -e shell wm dismiss-keyguard
adb -e install -r app/build/outputs/apk/debug/app-debug.apk
adb -e install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
timeout --signal=TERM --kill-after=15s 8m python3 tools/run_packaged_instrumentation.py run
