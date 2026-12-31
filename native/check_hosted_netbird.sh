#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$root/native/build"
fixtures="$root/native/netbird-hosted"
test -s "$work/bridge/go.mod"
test -d "$work/netbird"
test -z "$(gofmt -l "$fixtures"/*.go)"

# Reuse the engine build's verified upstream trees and replacements. Server
# dependencies belong only to this disposable test module, never to the AAR.
temporary="$(mktemp -d "$work/netbird-hosted.XXXXXXXX")"
image="syn443-netbird-hosted-local:${GITHUB_RUN_ID:?}-${GITHUB_RUN_ATTEMPT:?}"
container="syn443-netbird-hosted-local-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
cleanup() {
    docker container rm --force "$container" >/dev/null 2>&1 || true
    docker image rm "$image" >/dev/null 2>&1 || true
    rm -rf -- "$temporary"
}
trap cleanup EXIT
mkdir -p "$temporary/image"
cp "$work/bridge/"*.go "$work/bridge/go.mod" "$work/bridge/go.sum" "$fixtures/"*.go "$temporary/"
cp -R "$work/bridge/testdata" "$temporary/"

# Test-only overlays add a barrier around a genuine SDK Start and a boolean
# readback. No file in the release build tree is edited or replaced.
before="$work/engine-netbird/syn443_interrupted_owner.go"
observer="$work/netbird/client/embed/syn443_interrupted_embed.go"
test ! -e "$before"
test ! -e "$observer"
owner_src="$root/native/netbird-guard/interrupted_owner.go"
embed_src="$root/native/netbird-guard/interrupted_embed.go"
test -z "$(gofmt -l "$owner_src" "$embed_src")"
jq -n --arg owner "$before" --arg observer "$observer" --arg a "$owner_src" --arg b "$embed_src" \
    '{Replace:{($owner):$a, ($observer):$b}}' >"$temporary/interruption-overlay.json"

(
    cd "$temporary"
    export CGO_ENABLED=1 GOTOOLCHAIN=local GOWORK=off GOMAXPROCS=2
    # Stock upstream SQLite requires CGO. A static fixture fits a scratch
    # container without downloading a runtime image or sharing host files.
    go test -p=2 -mod=mod -trimpath -overlay="$temporary/interruption-overlay.json" -c \
        -tags=with_gvisor,with_utls,with_quic,netgo,osusergo,sqlite_omit_load_extension \
        -ldflags='-linkmode external -extldflags "-static"' \
        -o image/netbird-hosted.test .
)
cat >"$temporary/image/Dockerfile" <<'EOF'
FROM scratch
COPY netbird-hosted.test /netbird-hosted.test
USER 65532:65532
ENTRYPOINT ["/netbird-hosted.test"]
EOF
docker build --quiet --network none --tag "$image" "$temporary/image" >/dev/null

# No credentials, sockets, files, environment variables, interfaces or
# capabilities are injected from the runner. Only loopback and scratch /tmp
# exist for the local service and its two child SDK/server processes.
status=0
go tool test2json -t -p io.syn443/netbird-hosted \
    docker run --rm --name "$container" --network none --cap-drop ALL \
        --security-opt no-new-privileges --read-only --pids-limit 96 \
        --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777 \
        --env HOME=/tmp --env USER=fixture --env GOMAXPROCS=2 \
        --env NB_DISABLE_GEOLOCATION=true \
        --env SYN443_HOSTED_NETBIRD_FIXTURE=1 "$image" \
        -test.v=test2json -test.run '^TestHostedNetBirdEmergencyRelay$' -test.timeout=115s \
    >"$temporary/runner-local.jsonl" 2>&1 || status=$?

# Do not publish raw test output. The cases have a closed set of names and
# outcomes. The runner discards the database, logs, keys and certificate.
python3 "$root/tools/hosted_netbird_emergency_slo.py" --consume "$temporary/runner-local.jsonl" "$status"

if [[ "${SYN443_HOSTED_NETBIRD_DIRECT_TEST:-0}" == 1 ]]; then
    bash "$root/native/check_hosted_netbird_direct.sh" "$image"
    bash "$root/native/check_hosted_netbird_direct.sh" "$image" default
fi

# The registration crash uses a fresh network-disabled container and tmpfs.
# Validate only named outcomes. Do not retain logs or transient provider data.
status=0
go tool test2json -t -p io.syn443/netbird-hosted \
    docker run --rm --name "$container" --network none --cap-drop ALL \
        --security-opt no-new-privileges --read-only --pids-limit 96 \
        --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777 \
        --env HOME=/tmp --env USER=fixture --env GOMAXPROCS=2 \
        --env NB_DISABLE_GEOLOCATION=true \
        --env SYN443_HOSTED_NETBIRD_FIXTURE=1 "$image" \
        -test.v=test2json -test.run '^TestHostedNetBirdRegistrationInterruption$' -test.timeout=115s \
    >"$temporary/interruption.jsonl" 2>&1 || status=$?

python3 "$root/tools/hosted_netbird_interruption.py" "$temporary/interruption.jsonl" "$status"

# Repeat independently for the local profile, without a managed assignment.
# Validate only named outcomes. Do not retain logs or transient provider data.
status=0
go tool test2json -t -p io.syn443/netbird-hosted \
    docker run --rm --name "$container" --network none --cap-drop ALL \
        --security-opt no-new-privileges --read-only --pids-limit 96 \
        --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777 \
        --env HOME=/tmp --env USER=fixture --env GOMAXPROCS=2 \
        --env NB_DISABLE_GEOLOCATION=true \
        --env SYN443_HOSTED_NETBIRD_FIXTURE=1 "$image" \
        -test.v=test2json -test.run '^TestHostedNetBirdLocalRegistrationInterruption$' -test.timeout=115s \
    >"$temporary/local-interruption.jsonl" 2>&1 || status=$?

python3 "$root/tools/hosted_netbird_interruption.py" --local "$temporary/local-interruption.jsonl" "$status"
