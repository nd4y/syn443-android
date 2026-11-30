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

(
    cd "$temporary"
    export CGO_ENABLED=1 GOTOOLCHAIN=local GOWORK=off GOMAXPROCS=2
    # Stock upstream SQLite requires CGO. A static fixture fits a scratch
    # container without downloading a runtime image or sharing host files.
    go test -p=2 -mod=mod -trimpath -c \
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
python3 - "$temporary/runner-local.jsonl" "$status" <<'PY'
import json
import sys
from collections import Counter

root = "TestHostedNetBirdEmergencyRelay"
cases = (
    root + "/first_overlay_endpoint",
    root + "/second_overlay_endpoint",
    root + "/closed_vless_no_direct_fallback",
    root,
)
results = Counter()
reasons = {
    "local management did not return a server key over TLS",
    "second SDK peer did not publish both userspace listeners",
    "management, signal and the same relayed SDK peer were not observed",
    "successful endpoint probes lack corroborating relay and VLESS ingress evidence",
}
observed = set()
with open(sys.argv[1], encoding="utf-8") as stream:
    for line in stream:
        try:
            record = json.loads(line)
        except (TypeError, ValueError):
            continue
        if not isinstance(record, dict):
            continue
        case, action = record.get("Test"), record.get("Action")
        if case in cases and action in ("pass", "fail", "skip"):
            results[case, action] += 1
        output = record.get("Output", "")
        for reason in reasons:
            if isinstance(output, str) and reason in output:
                observed.add(reason)

for case in cases:
    print(case, "PASS" if results[case, "pass"] == 1 else "FAILED OR NOT REACHED")
for reason in sorted(observed):
    print(reason)
if sys.argv[2] != "0" or results != Counter({(case, "pass"): 1 for case in cases}):
    sys.exit("Hosted NetBird emergency relay proof failed")
PY

if [[ "${SYN443_HOSTED_NETBIRD_DIRECT_TEST:-0}" == 1 ]]; then
    bash "$root/native/check_hosted_netbird_direct.sh" "$image"
fi
