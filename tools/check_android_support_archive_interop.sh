#!/usr/bin/env bash
set -euo pipefail

test "${GITHUB_ACTIONS:-}" = true
test "${SYN443_CI_AVD:-}" = syn443-ci
[[ "$(adb -e get-serialno)" =~ ^emulator-[0-9]+$ ]]
test "$(adb -e emu avd name | tr -d '\r')" = $'syn443-ci\nOK'
[[ "$1" =~ ^(29|35|37)$ ]]

root=$(git rev-parse --show-toplevel)
validator="$root/.support-archive-verifier"
[[ "${SYN443_ARCHIVE_VALIDATOR_SHA:-}" =~ ^[0-9a-f]{40}$ ]]
test "$(git -C "$validator" rev-parse HEAD)" = "$SYN443_ARCHIVE_VALIDATOR_SHA"
test -z "$(git -C "$validator" status --porcelain --untracked-files=all)"
shim="$validator/internal/supportarchive/android_fixture_interop_test.go"
test ! -e "$shim"

umask 077
temporary=$(mktemp -d "${RUNNER_TEMP:?}/syn443-archive-interop.XXXXXXXX")
cleanup() {
  rm -f -- "$temporary/archive.zip" "$temporary/manifest.json" "$temporary/go-test.out" "$shim"
  rmdir -- "$temporary"
}
trap cleanup EXIT

copy_fixture() {
  local source=$1 destination=$2 limit=$3 size
  timeout 10s adb -e exec-out run-as io.syn443.android cat "no_backup/$source" 2>/dev/null \
    | head -c "$((limit + 1))" > "$destination" || return 1
  size=$(wc -c < "$destination") || return 1
  test "$size" -gt 0 && test "$size" -le "$limit"
}
if ! copy_fixture ci-synthetic-support-archive.zip "$temporary/archive.zip" 524288 ||
   ! copy_fixture ci-synthetic-support-manifest.json "$temporary/manifest.json" 16384; then
  echo 'Synthetic support archive fixture export failed' >&2
  exit 1
fi

cp -- "$root/tools/android_support_archive_interop_test.go" "$shim"
if ! (
  cd -- "$validator"
  GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOSUMDB=off \
    SYN443_SYNTHETIC_ARCHIVE_DIR="$temporary" \
    timeout 120s go test -mod=readonly -count=1 -v -run '^TestAndroidRemoteSupportArchiveInterop$' \
      ./internal/supportarchive/archive.go ./internal/supportarchive/remote_projection.go \
      ./internal/supportarchive/android_fixture_interop_test.go
) > "$temporary/go-test.out" 2>&1 ||
   [[ "$(grep -Ec '^--- PASS: TestAndroidRemoteSupportArchiveInterop \([0-9.]+s\)$' "$temporary/go-test.out")" != 1 ]]; then
  echo 'Synthetic Android support archive failed the pinned Go verification' >&2
  exit 1
fi
printf 'Android support archive interop PASS: API %s, 6 ZIP entries, 9 manifest rows, 5 projected, 4 withheld\n' "$1"
