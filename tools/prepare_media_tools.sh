#!/usr/bin/env bash
set -euo pipefail
# Prefer Canonical's HTTPS archives. GitHub's Azure mirror is a fallback
# because it can be slow. Both use the installed Ubuntu Archive keyring.
source /etc/os-release
test "$ID" = ubuntu && test "$VERSION_CODENAME" = noble
sources=$(mktemp "${RUNNER_TEMP:?}/syn443-ubuntu-XXXXXX.sources")
trap 'rm -f -- "$sources"' EXIT
apt_options=(
  -o Dir::Etc::sourceparts=-
  -o "Dir::Etc::sourcelist=$sources"
  -o APT::Get::List-Cleanup=false
  -o APT::Get::AllowUnauthenticated=false
  -o Acquire::AllowInsecureRepositories=false
  -o Acquire::AllowDowngradeToInsecureRepositories=false
  -o Acquire::Check-Valid-Until=true
  -o Acquire::Retries=1
  -o Acquire::http::Timeout=15
  -o Acquire::https::Timeout=15
  -o Acquire::ForceIPv4=true
)

fetch_media_packages() {
  local download_timeout="$1"
  timeout --kill-after=5s 90s sudo apt-get "${apt_options[@]}" --error-on=any update &&
    timeout --kill-after=5s "$download_timeout" sudo apt-get "${apt_options[@]}" \
      --download-only install -y --no-install-recommends ffmpeg
}

cat > "$sources" <<'SOURCES'
Types: deb
URIs: https://archive.ubuntu.com/ubuntu/
Suites: noble noble-updates
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: https://security.ubuntu.com/ubuntu/
Suites: noble-security
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
SOURCES

if ! fetch_media_packages 150s; then
  printf '%s\n' 'Canonical archive fetch failed. Trying the signed Ubuntu Azure mirror once.' >&2
  cat > "$sources" <<'SOURCES'
Types: deb
URIs: http://azure.archive.ubuntu.com/ubuntu/
Suites: noble noble-updates noble-security
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
SOURCES
  fetch_media_packages 300s
fi

# Only archive downloads can fall back. Never retry a partial dpkg installation.
timeout --kill-after=5s 120s sudo apt-get "${apt_options[@]}" \
  --no-download install -y --no-install-recommends ffmpeg
ffmpeg -version
