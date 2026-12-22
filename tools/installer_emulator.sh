# Shared by the two disposable API 35 installer scenarios. Always use the
# emulator transport. A failed read must never count as an empty package list.
installer_adb() {
    local seconds=45 rc
    case "$1" in
        install|uninstall) seconds=120 ;;
    esac
    if timeout --kill-after=5s "$seconds" adb -e "$@"; then
        return 0
    else
        rc=$?
        if [[ $rc == 124 || $rc == 137 ]]; then
            echo 'Installer acceptance: emulator command timed out' >&2
        fi
        return "$rc"
    fi
}

require_installer_emulator() {
    local name api hardware
    test "${GITHUB_ACTIONS:-}" = true
    test "${SYN443_CI_AVD:-}" = syn443-ci
    name=$(installer_adb emu avd name | tr -d '\r')
    test "$name" = $'syn443-ci\nOK'
    api=$(installer_adb shell getprop ro.build.version.sdk | tr -d '\r')
    test "$api" = 35
    hardware=$(installer_adb shell getprop ro.hardware | tr -d '\r')
    case "$hardware" in
        ranchu|goldfish) ;;
        *) exit 1 ;;
    esac
}
