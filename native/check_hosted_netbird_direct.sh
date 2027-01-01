#!/usr/bin/env bash
set -euo pipefail

# Takes the scratch image already compiled by check_hosted_netbird.sh.
# The direct test never builds a second image or consumes external inputs.
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${RUNNER_OS:-}" == Linux ]]
[[ "$#" == 1 || ( "$#" == 2 && "${2-}" == default ) ]]
schedule="${2:-accelerated}"
process_limit=255s
isolation_seconds=15
return_budget=60
relay_budget=65
ice=(--env NB_ICE_KEEP_ALIVE_INTERVAL_SEC=1 --env NB_ICE_DISCONNECTED_TIMEOUT_SEC=5 --env NB_ICE_FAILED_TIMEOUT_SEC=10)
monitor=(--env NB_ICE_MONITOR_PERIOD=2)
if [[ "$schedule" == default ]]; then
    # Cover two full candidate monitoring intervals on an isolated link.
    # No application dial deadline or SDK setting is extended in this run.
    process_limit=24m
    isolation_seconds=613
    return_budget=420
    relay_budget=120
    ice=()
    monitor=()
fi
monotonic_ms() {
    python3 -c 'import time; print(time.monotonic_ns() // 1000000)'
}
runner_uid="$(id -u)"
runner_gid="$(id -g)"
[[ "$runner_uid" =~ ^[1-9][0-9]*$ && "$runner_gid" =~ ^[0-9]+$ ]]
image_id="$(docker image inspect --format '{{.Id}}' "$1")"
[[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]]
scratch="$(mktemp -d "${RUNNER_TEMP:?}/syn443-netbird-direct.XXXXXXXX")"
suffix="${scratch##*.}"
scope="syn443-netbird-direct-${GITHUB_RUN_ID:?}-${GITHUB_RUN_ATTEMPT:?}-${suffix,,}"
owned_containers=()
owned_networks=()
umask 077

emit_direct_diagnostics() {
    local marker kind phase stage
    local markers=(a.defaults b.defaults a.loopback-stun b.loopback-stun b.relay-held-ready a.relay-held b.relay-held
        a.diag-mgmt-rpc a.diag-outbound-ready a.diag-overlay-target a.diag-sdk-started
        a.diag-management-connected a.diag-signal-connected a.diag-peer-observed
        a.diag-transport-p2p a.diag-transport-relayed a.diag-status-unavailable
        a.diag-first-probe a.diag-first-probe-no-nonce a.diag-first-nonce
        a.diag-cycle-icmp-not-sent a.diag-cycle-icmp-no-reply a.diag-cycle-icmp-reply
        b.diag-mgmt-rpc b.diag-sdk-constructed b.diag-sdk-started b.diag-overlay-listening
        b.diag-management-connected b.diag-signal-connected b.diag-peer-observed
        b.diag-transport-p2p b.diag-transport-relayed b.diag-status-unavailable
    )
    for kind in unavailable host srflx prflx relay other; do
        markers+=("b.diag-local-candidate-$kind" "b.diag-remote-candidate-$kind")
        for phase in p2p return-ready returned cycle-direct; do
            markers+=("b.diag-proof-$phase-local-candidate-$kind" "b.diag-proof-$phase-remote-candidate-$kind")
        done
    done
    for kind in unparseable shared-bridge mapped-shared-bridge control-bridge outside-owned-bridges; do
        for phase in p2p return-ready returned cycle-direct; do
            markers+=("b.diag-proof-$phase-local-endpoint-$kind" "b.diag-proof-$phase-remote-endpoint-$kind")
        done
    done
    markers+=("b.diag-proof-p2p-shared-bridge-endpoints"
        "b.diag-proof-return-ready-shared-bridge-endpoints" "b.diag-proof-returned-shared-bridge-endpoints")
    for phase in p2p relay relay-held returned cycle-vless cycle-failover cycle-direct; do
        for stage in sender-ready exact-deliveries status control-connected single-peer transport \
            handshake bidirectional-bytes owned-endpoints identity-valid; do
            markers+=("b.diag-proof-$phase-$stage")
        done
    done
    # Observations here cannot publish readiness or the final payload proof.
    for stage in status control-connected single-peer transport handshake \
        bidirectional-bytes owned-endpoints identity-valid; do
        markers+=("b.diag-proof-return-ready-$stage")
    done
    for phase in p2p return-ready returned cycle-direct; do
        markers+=("b.diag-proof-$phase-local-control-srflx")
    done
    markers+=("a.after-restoration" "b.after-restoration" "b.returned-ready" "a.returned" "b.returned"
        "b.diag-proof-relay-identity-unchanged" "b.diag-proof-returned-identity-unchanged")
    markers+=(b.cycle-vless-ready a.cycle-urltest a.cycle-vless b.cycle-vless
        a.cycle-failover-start a.diag-cycle-failover-sdk-ingress b.diag-proof-cycle-failover-identity-unchanged
        a.diag-cycle-failover-overlay-ready b.diag-proof-cycle-failover-wireguard-progress
        b.cycle-failover-ready a.cycle-failover b.cycle-failover a.cycle-blocked b.cycle-blocked
        b.cycle-direct-ready a.cycle-direct b.cycle-direct b.diag-proof-cycle-direct-shared-bridge-endpoints
        b.diag-proof-cycle-vless-identity-unchanged b.diag-proof-cycle-direct-identity-unchanged)
    # A marker records a category seen at least once, not the current state.
    # Only paired completion markers are accepted by wait_direct_proof.
    markers+=(a.diag-cycle-start a.diag-cycle-direct-stopped
        a.diag-local-interface a.diag-local-registered a.diag-local-vless a.diag-local-restored)
    for stage in hosts-ready ingress-ready dial-failed dial-ready probe-ingress server-dns tls-failed tls-ready \
        control-h2 probe-certificate probe-dns probe-timeout probe-eof probe-other probe-drained sdk-ingress stopped; do
        markers+=("a.diag-cycle-vless-$stage")
    done
    for phase in cycle-vless cycle-failover cycle-direct; do
        for stage in outbound-ready status-unavailable sdk-Configured sdk-Starting sdk-Started sdk-Recovering \
            sdk-NeedsAction sdk-unknown selected-route management-connected signal-connected relay-connected \
            target-observed target-not-connected other-peer transport-relayed transport-p2p sender-ready \
            reason-retry_scheduled reason-overlay_unavailable reason-enrollment_rejected reason-enrollment_required \
            reason-identity_metadata_unavailable reason-state_unavailable reason-cleanup_unconfirmed \
            startup-tls startup-dns startup-timeout startup-transport startup-authorization startup-management startup-other; do
            markers+=("a.diag-$phase-$stage")
        done
        for stage in waiting status-unavailable management-connected signal-connected roster-not-single single-peer \
            identity-unchanged identity-mismatch peer-not-connected transport-relayed transport-p2p count-mismatch; do
            markers+=("b.diag-$phase-$stage")
        done
    done
    for marker in "${markers[@]}"; do
        if [[ -f "$scratch/exchange/$marker" && ! -L "$scratch/exchange/$marker" ]] &&
            [[ "$(head -c 3 "$scratch/exchange/$marker")" == ok ]]; then
            printf 'Direct SDK stage: %s\n' "$marker"
        fi
    done
}
cleanup() {
    local result=$? container_id network_id
    emit_direct_diagnostics
    for container_id in "${owned_containers[@]}"; do
        timeout 10s docker container rm --force "$container_id" >/dev/null 2>&1 || result=1
    done
    for network_id in "${owned_networks[@]}"; do
        timeout 10s docker network rm "$network_id" >/dev/null 2>&1 || result=1
    done
    rm -rf -- "$scratch" || result=1
    if (( result != 0 )); then
        printf 'Direct NetBird fixture or its owned-resource cleanup failed\n' >&2
    fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
mkdir "$scratch/server" "$scratch/a" "$scratch/b" "$scratch/exchange"

new_fixture_bridge() {
    docker network create --driver bridge --internal --ipv6=false --subnet "$1" \
        --opt com.docker.network.bridge.gateway_mode_ipv4=isolated \
        --label "io.syn443.fixture=$scope" "$scope-$2"
}
control_a_name="$scope-control-a"
control_b_name="$scope-control-b"
direct_name="$scope-direct"
control_a="$(new_fixture_bridge 192.0.2.0/28 control-a)"
[[ "$control_a" =~ ^[0-9a-f]{64}$ ]]
owned_networks+=("$control_a")
control_b="$(new_fixture_bridge 198.51.100.0/28 control-b)"
[[ "$control_b" =~ ^[0-9a-f]{64}$ ]]
owned_networks+=("$control_b")
direct_bridge="$(new_fixture_bridge 203.0.113.0/28 direct)"
[[ "$direct_bridge" =~ ^[0-9a-f]{64}$ ]]
owned_networks+=("$direct_bridge")
verify_bridge() {
    local descriptor
    descriptor="$(docker network inspect --format '{{.Id}} {{.Name}} {{.Internal}} {{.EnableIPv6}} {{.Driver}} {{index .Options "com.docker.network.bridge.gateway_mode_ipv4"}}' "$1")"
    [[ "$descriptor" == "$1 $2 true false bridge isolated" ]]
}
verify_bridge "$control_a" "$control_a_name"
verify_bridge "$control_b" "$control_b_name"
verify_bridge "$direct_bridge" "$direct_name"

common=(
    --label "io.syn443.fixture=$scope" --user "$runner_uid:$runner_gid"
    --read-only --security-opt no-new-privileges --cap-drop ALL --pids-limit 96
    --log-driver none --pull never --dns 127.0.0.1
    --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777
    --env HOME=/tmp --env USER=fixture --env GOMAXPROCS=2
    --env NB_DISABLE_GEOLOCATION=true --env SYN443_HOSTED_NETBIRD_FIXTURE=1
)
if [[ "$schedule" == default ]]; then
    common+=(--env SYN443_NETBIRD_DEFAULT_SCHEDULE=1)
fi
new_fixture_node() {
    local role="$1"
    shift
    docker create --name "$scope-$role" "${common[@]}" --env "SYN443_NETBIRD_DIRECT_ROLE=$role" "$@" \
        "$image_id" -test.run '^TestHostedNetBirdDirectNode$' -test.timeout="$process_limit"
}

prepare_id="$(new_fixture_node prepare --network none \
    --mount "type=bind,source=$scratch,target=/fixture/state")"
[[ "$prepare_id" =~ ^[0-9a-f]{64}$ ]]
owned_containers+=("$prepare_id")
timeout 25s docker start -a "$prepare_id" >/dev/null 2>&1
[[ "$(docker container inspect --format '{{.State.ExitCode}}' "$prepare_id")" == 0 ]]

server_id="$(new_fixture_node server \
    --network "$control_a_name" --ip 192.0.2.2 \
    --sysctl net.ipv4.ip_forward=0 --add-host syn443-fixture-control:127.0.0.1 \
    --mount "type=bind,source=$scratch/server,target=/fixture/state" \
    --mount "type=bind,source=$scratch/exchange,target=/fixture/exchange,readonly")"
[[ "$server_id" =~ ^[0-9a-f]{64}$ ]]
owned_containers+=("$server_id")
peer_a="$(new_fixture_node a --network "$control_a_name" --ip 192.0.2.3 \
    --add-host syn443-fixture-control:192.0.2.2 \
    --workdir /fixture/state --mount "type=bind,source=$scratch/a,target=/fixture/state" \
    --mount "type=bind,source=$scratch/exchange,target=/fixture/exchange" \
    "${ice[@]}")"
[[ "$peer_a" =~ ^[0-9a-f]{64}$ ]]
owned_containers+=("$peer_a")
# Only the accelerated scenario changes the monitor on the receiver.
peer_b="$(new_fixture_node b --network "$control_b_name" --ip 198.51.100.3 \
    --add-host syn443-fixture-control:198.51.100.2 \
    --workdir /fixture/state --mount "type=bind,source=$scratch/b,target=/fixture/state" \
    --mount "type=bind,source=$scratch/exchange,target=/fixture/exchange" \
    "${ice[@]}" "${monitor[@]}")"
[[ "$peer_b" =~ ^[0-9a-f]{64}$ ]]
owned_containers+=("$peer_b")

topology() {
    local node="$1"
    shift
    docker container inspect --format '{{json .NetworkSettings.Networks}}' "$node" |
        python3 -c '
import json
import re
import sys

def valid_networks(expected):
    payload = sys.stdin.read(8193)
    if len(payload) > 8192:
        return False
    try:
        networks = json.loads(payload)
    except ValueError:
        return False
    if not isinstance(networks, dict) or len(networks) != len(expected):
        return False
    ids = [entry.get("NetworkID") for entry in networks.values() if isinstance(entry, dict)]
    return (
        len(ids) == len(expected)
        and all(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) for value in ids)
        and len(set(ids)) == len(expected)
        and set(ids) == set(expected)
    )

if not valid_networks(sys.argv[1:]):
    sys.exit("Direct fixture topology membership readback mismatch")
' "$@"
}
running_actor() {
    docker container inspect --format '{{.State.Running}} {{.State.Pid}} {{.State.StartedAt}}' "$1"
}
release_phase() {
    printf ok >"$scratch/exchange/$1.new"
    mv -- "$scratch/exchange/$1.new" "$scratch/exchange/$1"
}
wait_direct_proof() {
    local phase="$1" budget="${2:-65}"
    local deadline=$((SECONDS+budget))
    while (( SECONDS < deadline )); do
        if [[ -f "$scratch/exchange/a.$phase" && ! -L "$scratch/exchange/a.$phase" &&
              -f "$scratch/exchange/b.$phase" && ! -L "$scratch/exchange/b.$phase" ]] &&
            [[ "$(<"$scratch/exchange/a.$phase")" == ok && "$(<"$scratch/exchange/b.$phase")" == ok ]]; then
            return
        fi
        [[ "$(running_actor "$server_id")" == true* && "$(running_actor "$peer_a")" == true* && "$(running_actor "$peer_b")" == true* ]] || break
        sleep 1
    done
    printf 'Direct fixture did not establish %s\n' "$phase" >&2
    return 1
}

printf 'Direct fixture: starting workers on primary bridges\n'
docker start "$server_id" "$peer_a" "$peer_b" >/dev/null
topology "$server_id" "$control_a"
topology "$peer_a" "$control_a"
topology "$peer_b" "$control_b"
server_actor="$(running_actor "$server_id")"
a_actor="$(running_actor "$peer_a")"
b_actor="$(running_actor "$peer_b")"
[[ "$server_actor" == true* && "$a_actor" == true* && "$b_actor" == true* ]]
printf 'Direct fixture: isolated primary memberships verified\n'

# The three Go workers are alive but are waiting for topology.ready. Connect
# secondaries using exact IDs in the running-container API before allowing any
# worker to open a network socket.
printf 'Direct fixture: attaching owned secondary bridges\n'
timeout 12s docker network connect --ip 198.51.100.2 "$control_b" "$server_id"
timeout 12s docker network connect --ip 203.0.113.2 "$direct_bridge" "$peer_a"
timeout 12s docker network connect --ip 203.0.113.3 "$direct_bridge" "$peer_b"
topology "$server_id" "$control_a" "$control_b"
topology "$peer_a" "$control_a" "$direct_bridge"
topology "$peer_b" "$control_b" "$direct_bridge"
[[ "$(running_actor "$server_id")" == "$server_actor" && "$(running_actor "$peer_a")" == "$a_actor" && "$(running_actor "$peer_b")" == "$b_actor" ]]
printf 'Direct fixture: secondary memberships and actors verified\n'
if [[ "$schedule" == default ]]; then
    wait_direct_proof defaults 12
fi
release_phase topology.ready
printf 'Direct fixture: released workers on verified topology\n'
wait_direct_proof before-isolation
wait_direct_proof p2p
if [[ "$schedule" == default ]]; then
    wait_direct_proof loopback-stun 5
fi
if [[ "$schedule" == accelerated ]]; then
    printf 'TestHostedNetBirdDirectBridge/confirmed_p2p_before_loss PASS\n'
fi

# Detach only the receiver's owned direct endpoint. Peer A, both control
# interfaces and all three processes remain live.
timeout 12s docker network disconnect "$direct_bridge" "$peer_b"
detached_ms="$(monotonic_ms)"
detached_at=$SECONDS
topology "$server_id" "$control_a" "$control_b"
topology "$peer_a" "$control_a" "$direct_bridge"
topology "$peer_b" "$control_b"
release_phase direct.detached
printf 'Direct fixture: detached only the receiver direct bridge\n'
wait_direct_proof after-isolation
if [[ "$schedule" == accelerated ]]; then
    printf 'TestHostedNetBirdDirectBridge/isolated_p2p_loss_preserves_control PASS\n'
fi
wait_direct_proof relay "$relay_budget"
relay_ms="$(monotonic_ms)"
[[ "$(running_actor "$server_id")" == "$server_actor" && "$(running_actor "$peer_a")" == "$a_actor" && "$(running_actor "$peer_b")" == "$b_actor" ]]
if [[ "$schedule" == accelerated ]]; then
    printf 'TestHostedNetBirdDirectBridge/same_peers_deliver_through_local_relay PASS\n'
fi

# Allow two candidate-monitor intervals plus two bounded gathers to observe
# the detached link before restoring the very same address on B.
# SECONDS is integral, so give it one extra second for rounding.
while (( SECONDS < detached_at + isolation_seconds )); do
    if [[ "$schedule" == default ]] && (( (SECONDS-detached_at) % 30 == 0 )); then
        [[ "$(running_actor "$server_id")" == "$server_actor" && "$(running_actor "$peer_a")" == "$a_actor" && "$(running_actor "$peer_b")" == "$b_actor" ]]
    fi
    sleep 1
done
if [[ "$schedule" == default ]]; then
    # Both original peers must still be able to communicate on the
    # relay after the long outage. Earlier proof markers are insufficient.
    topology "$server_id" "$control_a" "$control_b"
    topology "$peer_a" "$control_a" "$direct_bridge"
    topology "$peer_b" "$control_b"
    held_ms="$(monotonic_ms)"
    (( held_ms-detached_ms >= 612000 ))
    release_phase direct.hold
    wait_direct_proof relay-held 60
fi
[[ "$(running_actor "$server_id")" == "$server_actor" && "$(running_actor "$peer_a")" == "$a_actor" && "$(running_actor "$peer_b")" == "$b_actor" ]]
verify_bridge "$direct_bridge" "$direct_name"
restore_ms="$(monotonic_ms)"
timeout 12s docker network connect --ip 203.0.113.3 "$direct_bridge" "$peer_b"
topology "$server_id" "$control_a" "$control_b"
topology "$peer_a" "$control_a" "$direct_bridge"
topology "$peer_b" "$control_b" "$direct_bridge"
release_phase direct.restored
wait_direct_proof after-restoration 12
wait_direct_proof returned "$return_budget"
returned_ms="$(monotonic_ms)"
[[ "$(running_actor "$server_id")" == "$server_actor" && "$(running_actor "$peer_a")" == "$a_actor" && "$(running_actor "$peer_b")" == "$b_actor" ]]
if [[ "$schedule" == accelerated ]]; then
    # Only A replaces its SDK. Keep the same live control server, receiver, P2P
    # bridge and process identities through the VLESS outage and return to Direct.
    release_phase cycle.start
    wait_direct_proof cycle-vless
    # Only A has the mobile URLTest group. Require its post-delivery SDK
    # observation in addition to the receiver's independent nonce proof.
    proof="$scratch/exchange/a.cycle-urltest"
    [[ -f "$proof" && ! -L "$proof" && "$(<"$proof")" == ok ]]
    # Both nodes must have already recorded this proof before cycle-vless.
    wait_direct_proof cycle-diagnostics 2
    # The same VLESS-bound SDK must deliver a new nonce through the surviving
    # group member before both working inputs are withdrawn.
    wait_direct_proof cycle-failover
    wait_direct_proof cycle-blocked
    wait_direct_proof cycle-direct
    for phase in interface registered vless restored; do
        proof="$scratch/exchange/a.diag-local-$phase"
        [[ -f "$proof" && ! -L "$proof" && "$(<"$proof")" == ok ]]
    done
else
    for phase in interface registered; do
        proof="$scratch/exchange/a.diag-local-$phase"
        [[ -f "$proof" && ! -L "$proof" && "$(<"$proof")" == ok ]]
    done
fi
topology "$server_id" "$control_a" "$control_b"
topology "$peer_a" "$control_a" "$direct_bridge"
topology "$peer_b" "$control_b" "$direct_bridge"
[[ "$(running_actor "$server_id")" == "$server_actor" && "$(running_actor "$peer_a")" == "$a_actor" && "$(running_actor "$peer_b")" == "$b_actor" ]]
release_phase runner.done
[[ "$(timeout 30s docker wait "$peer_a")" == 0 && "$(timeout 30s docker wait "$peer_b")" == 0 ]]
if [[ "$schedule" == accelerated ]]; then
    printf 'TestHostedNetBirdDirectBridge/same_peers_return_to_p2p_after_restore PASS\n'
    printf 'TestHostedNetBirdDirectBridge/same_identity_direct_vless_direct_no_fallback PASS\n'
    printf 'TestHostedNetBirdDirectBridge/local_registration_persists_without_setup PASS\n'
    printf 'TestHostedNetBirdDirectBridge/all_assigned_peers_and_service_over_vless PASS\n'
    printf 'TestHostedNetBirdDirectBridge/active_urltest_member_after_relay_delivery PASS\n'
    printf 'TestHostedNetBirdDirectBridge/same_sdk_urltest_failover_keeps_peer PASS\n'
else
    [[ "$(running_actor "$server_id")" == "$server_actor" ]]
    (( relay_ms > detached_ms && relay_ms <= held_ms && returned_ms > restore_ms && restore_ms > held_ms ))
    printf 'TestHostedNetBirdDefaultSchedule/relay_after_loss PASS\n'
    printf 'TestHostedNetBirdDefaultSchedule/relay_still_delivers PASS\n'
    printf 'TestHostedNetBirdDefaultSchedule/same_peers_back_on_p2p PASS\n'
    printf 'Default SDK isolated topology: relay_ms=%d held_ms=%d restored_ms=%d\n' \
        "$((relay_ms-detached_ms))" "$((held_ms-detached_ms))" "$((returned_ms-restore_ms))"
fi
