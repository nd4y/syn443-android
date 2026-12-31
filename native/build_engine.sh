#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$root/native/build"
export GOTOOLCHAIN=local GOWORK=off PYTHONDONTWRITEBYTECODE=1
gomobile=v0.1.12
require_clean_source() {
    local changes
    changes="$(git -C "$root" status --porcelain --untracked-files=all)"
    if [[ -n "$changes" ]]; then
        echo "Native build requires an unchanged source checkout" >&2
        exit 1
    fi
}
require_clean_source
python3 "$root/tools/check_engine_compatibility.py"
python3 - "$root/native" "$gomobile" <<'PY'
import pathlib,subprocess,sys
root=pathlib.Path(sys.argv[1])
sys.path.insert(0, str(root.parent/'tools'))
from check_native_workspace import prepare

go=subprocess.check_output(['go','env','GOVERSION'],text=True).strip()
work,sources,patches=prepare(root, go, sys.argv[2])
for name,source in sources.items():
    patch=patches[name]
    target=work/name
    target.mkdir()
    subprocess.run(['git','init',str(target)],check=True,stdout=subprocess.DEVNULL)
    subprocess.run(['git','-C',str(target),'fetch','--depth=1',source['url'],source['base']],check=True)
    subprocess.run(['git','-C',str(target),'checkout','--detach','FETCH_HEAD'],check=True)
    if subprocess.check_output(['git','-C',str(target),'rev-parse','HEAD'],text=True).strip()!=source['base']:
        raise SystemExit('Fetched native base differs from engine-lock.json')
    if patch: subprocess.run(['git','-C',str(target),'apply','--binary','-'],input=patch,check=True)
    if name=='sing-box':
        compat=patches['http2-compat']
        test=subprocess.run(['git','-C',str(target),'apply','--check','-'],input=compat,capture_output=True)
        if test.returncode==0: subprocess.run(['git','-C',str(target),'apply','-'],input=compat,check=True)
        else: subprocess.run(['git','-C',str(target),'apply','--reverse','--check','-'],input=compat,check=True)
PY
python3 "$root/tools/check_netbird_notices.py" "$work/netbird"
cmp "$root/app/src/main/assets/licenses/sing-notice.txt" "$work/sing/LICENSE"
mkdir "$work/bridge"
cp -R "$root/native/engine-netbird" "$work/"
cp -R "$root/native/routegraph" "$work/"
# Keep the relative path to ../../contracts used by the route graph tests.
# A fuzz failure must write only to the disposable copy.
mkdir -p "$work/graph-tests/native" "$work/graph-tests/contracts/v1"
cp -R "$work/routegraph" "$work/graph-tests/native/"
cp "$root/contracts/v1/route-graph-vectors.json" "$work/graph-tests/contracts/v1/"
(
    cd "$work/graph-tests/native/routegraph"
    test -z "$(gofmt -l .)"
    go test -race -count=1 -json ./... | tee "$work/routegraph-tests.jsonl"
    python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/routegraph-tests.jsonl" --route-graph
    go test -run '^$' -fuzz '^FuzzRouteGraphDecode$' -fuzztime=15s -parallel=2
)
cp "$root"/native/bridge/*.go "$root"/native/bridge/go.mod "$root"/native/bridge/go.sum "$work/bridge/"
gofmt -w "$work"/engine-netbird/*.go
mkdir -p "$work/bridge/testdata"
cp "$root/core/policy/src/test/resources/portable-probe-targets.json" "$work/bridge/testdata/portable-probe-targets.json"
cp "$root/contracts/v1/route-check-profile-v2-vectors.json" "$work/bridge/testdata/route-check-profile-v2-vectors.json"
cp "$root/contracts/v1/https-status-check-vectors.json" "$work/bridge/testdata/https-status-check-vectors.json"
cd "$work/bridge"
export GOMAXPROCS="${GOMAXPROCS:-2}" GOFLAGS="-p=1"
export GOMEMLIMIT="${GOMEMLIMIT:-1400MiB}" GOGC="${GOGC:-50}"
export GOMODCACHE="$(go env GOPATH)/pkg/mod"
export PATH="$work/bin:$PATH"
GOBIN="$work/bin" go install "github.com/sagernet/gomobile/cmd/gomobile@$gomobile"
GOBIN="$work/bin" go install "github.com/sagernet/gomobile/cmd/gobind@$gomobile"
export GOBIND="$work/bin/gobind"
# Dependency updates are reviewed source changes, never a side effect of
# assembling a release. Both gomobile tools and the bind package are pinned.
test "$(go list -mod=readonly -m -f '{{.Version}}' github.com/sagernet/gomobile)" = "$gomobile"
test "$(go list -mod=readonly -m -f '{{.Version}} {{if .Replace}}{{.Replace.Path}}{{end}}' github.com/sagernet/sing)" = 'v0.8.10 ../sing'
require_bridge_lock() {
    cmp "$root/native/bridge/go.mod" "$work/bridge/go.mod"
    cmp "$root/native/bridge/go.sum" "$work/bridge/go.sum"
}
require_bridge_lock
gofmt -w ./*.go
python3 "$root/tools/check_local_engine_sources.py"
test -z "$(gofmt -l "$root/native/udp-guard/handoff_test.go")"
python3 "$root/native/udp-guard/overlay.py" "$work"
run_udp_handoff() {
    local variant=$1 report=$2 package=github.com/sagernet/sing/common/udpnat2
    local test=TestDNSFirstDatagramHandoff name
    shift 2
    go test "$@" -mod=readonly -overlay="$work/udp-$variant.json" -json -count=1 \
        -timeout=30s -run "^$test$" "$package" | tee "$report"
    for name in "$test" "$test/$variant"/{shared,single}/{during_copy,after_enqueue}; do
        jq -es --arg test "$name" --arg pkg "$package" '[.[] | select(.Package == $pkg and
            .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$report"
    done
}
for variant in upstream fixed; do
    run_udp_handoff "$variant" "$work/udp-$variant-tests.jsonl"
    if [[ "${SYN443_RACE:-0}" == 1 ]]; then
        run_udp_handoff "$variant" "$work/udp-$variant-race-tests.jsonl" -race
    fi
done
check_body_responses() {
    local tail=TestExitEvidenceRequiresWireEOF deadline=TestExitEvidenceKeepsOriginalDeadline
    for test in "$tail" "$tail"/{ip_exact,ip_extra,ip_mismatch_extra,country_exact,country_extra,country_mismatch_extra,chunked_exact,chunked_extra,ip_budget,chunked_budget,chunked_over_budget} "$deadline" "$deadline"/{https_exit_ip,https_exit_country}; do
        jq -es --arg name "$test" '[.[] | select(.Package == "io.syn443/bridge" and
            .Test == $name and .Action != "output") | .Action] == ["run","pass"]' "$1"
    done
    local exit_ip=TestExitIPRejectsEmptyAndRepeatedCacheOrEncodingFields
    for test in TestRouteExitProofRequiresExactIPFromFreshVerifiedHTTPSResponse "$exit_ip" "$exit_ip"/{empty_age,masked_age,empty_encoding,masked_encoding}; do
        jq -es --arg name "$test" '[.[] | select(.Package == "io.syn443/bridge" and
            .Test == $name and .Action != "output") | .Action] == ["run","pass"]' "$1"
    done
    local origin=TestHTTPSProbeRejectsCrossOriginRedirectWithoutSecondDial
    for test in "$origin" "$origin"/{https_204,https_body,https_exit_ip,https_exit_country,https_status_GET,https_status_HEAD} \
        TestHTTPSResponseCannotOutrunContextDeadline TestHTTPS204RequiresEmptyUnencodedResponseAndBoundedHeaders TestHTTPS204TailReadKeepsOriginalDeadline TestHTTPSBodyWireStrictAndProgramEquality TestHTTPSBodyUsesSelectedTrustedTLSAndExactBytes TestHTTPSBodyRejectsInvalidFramingAndBounds TestHTTPSBodyRejectsCancelledOrLateEvidence TestRequiredRouteStatusCannotBorrowProofAtNativePreflight; do
        jq -es --arg name "$test" '[.[] | select(.Package == "io.syn443/bridge" and
            .Test == $name and .Action != "output") | .Action] == ["run","pass"]' "$1"
    done
}
check_selector_sessions() {
    for test in TestRouteAdaptiveDialAttestsOnlyObservedSelectorChain TestRouteAdaptiveDialRejectsStaleAndSubstitutedStreams TestRouteAdaptiveDialWithdrawsEvidenceOnReselectionAndExpiry TestRouteAdaptiveDialPreservesLegacyWireBudget; do
        jq -es --arg test "$test" '[.[] | select(.Package == "io.syn443/bridge" and
            .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$1"
    done
    local identity=TestEngineCompatibilityIdentity
    for test in "$identity" "$identity"/{current,api,orchestrator,proxy,netbird,lock,duplicate}; do
        jq -es --arg test "$test" '[.[] | select(.Package == "io.syn443/bridge" and
            .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$1"
    done
    jq -es '[.[] | select(.Package == "io.syn443/bridge" and
        .Test == "TestConcurrentTCPUDPSelectorSwitchAndRefusalRecoveryAccountsEveryFlow" and
        .Action != "output") | .Action] == ["run","pass"]' "$1"
    local udp_trace=TestUDPSelectorProxyTraceRejectsEqualCountSubstitution
    local udp_answer=TestURLTestUDPDNSAnswer
    local udp_chain=TestURLTestUDPDNSOverIPv6ThroughHTTPToVLESS
    for test in "$udp_chain" "$udp_chain"/{valid,wrong-entry-auth,wrong-uuid}; do
        jq -es --arg test "$test" '[.[] | select(.Package == "io.syn443/bridge" and
            .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$1"
    done
    for test in "$udp_answer" "$udp_answer"/{direct,cname_chain,duplicate_alias,aaaa_only,txt_only,unrelated_a,wrong_class,missing_target,additional_only,cycle,conflicting_aliases,alias_and_a,wrong_opcode,truncated}; do
        jq -es --arg test "$test" '[.[] | select(.Package == "io.syn443/bridge" and
            .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$1"
    done
    for test in "$udp_trace" "$udp_trace"/{reordered,swapped,duplicate,unexpected-on-reserve}; do
        jq -es --arg test "$test" '[.[] | select(.Package == "io.syn443/bridge" and
            .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$1"
    done
    for test in TestRegisteredSOCKS4RejectsIPv6BeforeDial TestRegisteredSOCKS4RejectsIPv6BeforeDial/{4,4a} \
        TestRegisteredSOCKSFamilyWirePayload TestRegisteredSOCKSFamilyWirePayload/{4-ipv4,4a-ipv4,4a-remote-name,5-ipv6} \
        TestPrivateProbeSOCKS4FamilyRefusalStaysLocal TestPrivateProbeSOCKS4FamilyRefusalSurvivesRetry \
        TestRouteProbeSOCKS4FamilyRefusalIsIncomplete \
        TestProbeTCPPayloadNetworks TestProbeTCPPreflightAndLateDispatch TestProbeTCPAdaptiveReachableExit \
        TestProbeFamilyPreflightFollowsReachableAdaptiveTerminals TestProbeFamilyPreflightGuardsStaticAndDirectDispatch \
        TestAdaptiveGroupsEnforceIPv6WithoutLiteralTargets TestImplicitURLTestRequiresEveryExit \
        TestImplicitURLTestRequiresEveryExit/{unusable-default,dual,invalid,alias,mapped,query,nested,v4} \
        TestImplicitURLTestRequiresEveryExit/{scheme,credentials,fragment,empty-port,zero-port,overflow-port,first-port,last-port}; do
        jq -es --arg test "$test" '[.[] | select(.Package == "io.syn443/bridge" and
            .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$1"
    done
    jq -es '[.[] | select(.Package == "io.syn443/bridge" and .Action == "pass")
        | .Test | select(. == "TestVerifiedSelectorSwitchKeepsExistingTrafficAndRejectsStaleProof"
                      or . == "TestUDPSelectorKeepsOpenAssociationUntilCloseAndUsesCurrentExitOnReopen")]
        | sort == ["TestUDPSelectorKeepsOpenAssociationUntilCloseAndUsesCurrentExitOnReopen",
                   "TestVerifiedSelectorSwitchKeepsExistingTrafficAndRejectsStaleProof"]' "$1"
    jq -es '[.[] | select(.Package == "io.syn443/bridge" and
        .Test == "TestDefaultURLTestVLESSRecoversAfterInnerTLSClosure" and
        .Action != "output") | .Action] == ["run","pass"]' "$1"
    for test in TestManagementProbeUsesSingleAuthenticatedExchange TestManagementProbeRejectsTLSAndEmptyResponse TestManagementProbeRejectsInvalidOriginsBeforeDial TestManagementProbeBoundsCancellationAndLateDial TestManagementProbeNeverRedialsOrRetries TestControlProbePinsTCPLeafAndRequiresSameOriginOwner TestControlProbeRejectsUnsafeOrChangedSelection TestControlProbeRetiresAcrossRealNetworkUpdate TestRestrictedManagementConsumesOneLiveReceipt TestRestrictedManagementRequiresReadyDirectIdentityBeforeDetour TestRestrictedManagementRejectsChangedBinding TestRestrictedManagementRetiresOnReplacementUpdateAndClose TestRestrictedManagementConcurrentConsumeAndRetirement TestDirectReturnConsumesOnlyBoundSocketOnce TestDirectReturnRejectsUnboundTargetsAndOwners TestDirectReturnRequiresAuthenticatedManagement TestDirectReturnRetiresWithOwnerOrUnderlay TestDirectReturnCancellationAndExclusiveSlot TestHeldPeerRequiresExplicitManagedVLESSProfile TestHeldPeerKeepsRegisteredIdentityOfflineAndPrivate TestHeldPeerRejectsInvalidOrBusyIdentityWithoutRepair TestHeldPeerReleasesIdentityOnCancelAndClose TestHeldManagementAuthenticatesBothPaths TestHeldManagementRejectsMissingAuthority TestHeldManagementRejectsChangedBinding TestHeldManagementRetiresDuringProbe; do
        jq -es --arg test "$test" '[.[] | select(.Package == "io.syn443/engine-netbird" and
            .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$1"
    done
    for test in TestFinalTCPWindowRequiresUnchangedLease TestFinalTCPRecheckConfiguration TestFinalTCPRecheckRequiresLiveOwner TestFinalTCPRecheckSignalsManagedURLTest TestRuntimeHandoverNotificationOrder TestRuntimeFirstDNSAfterNetworkUpdate TestRestrictedManagementCheckSingleUse TestRestrictedManagementCheckRequiresBoundedAuthority TestRestrictedManagementCheckRejectsStaleAuthority TestRestrictedManagementCheckConcurrentCancel TestRestrictedManagementCheckActiveCancellation TestDirectReturnCheckSingleUse TestDirectReturnCheckRequiresCurrentGrant TestDirectReturnCheckRejectsStaleAuthority TestDirectReturnCheckConcurrentCancel TestDirectReturnCheckBorrowedDescriptor; do
        jq -es --arg test "$test" '[.[] | select(.Package == "io.syn443/bridge" and
            .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$1"
    done
}
go test -json -tags=with_gvisor,with_utls,with_quic ./... io.syn443/engine-netbird | tee "$work/native-tests.jsonl"
python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-tests.jsonl"
python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-tests.jsonl" --path-candidates
python3 "$root/tools/check_native_protocol_evidence.py" "$work/native-tests.jsonl"
check_selector_sessions "$work/native-tests.jsonl"
check_body_responses "$work/native-tests.jsonl"
for evidence_test in TestRouteCheckRetiresPathThatChangesDuringDial TestRouteProbeUsesActualTCPSelectionInsteadOfStableStaleStatus; do
  jq -es --arg name "$evidence_test" '[.[] | select(.Package == "io.syn443/bridge" and .Test == $name and .Action != "output") | .Action] == ["run","pass"]' "$work/native-tests.jsonl"
done
python3 "$root/tools/check_native_check_plan_evidence.py" "$work/native-tests.jsonl"
python3 "$root/tools/check_native_report_evidence.py" "$work/native-tests.jsonl"
jq -es '[.[] | select(.Package == "io.syn443/bridge" and .Test == "TestManualAdaptiveCancellationDrainsOnlyItsRequestAndPreservesSelection" and .Action != "output") | .Action] == ["run","pass"]' "$work/native-tests.jsonl"
jq -es '[.[] | select(.Package == "io.syn443/bridge" and .Action == "pass") | .Test | strings | select(startswith("TestSplitDNSInternalApplicationAndNoPublicFallback/")) | split("/")[-1]] | sort == ["dns_tcp_http","nxdomain","recovery","servfail","silent"]' "$work/native-tests.jsonl"
jq -es '[.[] | select(.Package == "io.syn443/bridge" and .Action == "pass") | .Test | strings | select(startswith("TestPhysicalDNSNetworkHandover/") or . == "TestPhysicalDNSRejectsReplyAfterReset" or . == "TestPhysicalDNSScopePreservesRecordData") | split("/")[-1]] | sort == ["A","AAAA","NXDOMAIN","TestPhysicalDNSRejectsReplyAfterReset","TestPhysicalDNSScopePreservesRecordData","remote"]' "$work/native-tests.jsonl"
python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-tests.jsonl" --assigned-route
python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-tests.jsonl" --trial-service
python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-tests.jsonl" --trial-runtime
python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-tests.jsonl" --retirement-stack
python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-tests.jsonl" --transport-matrix
# Keep the first steady HTTPS requests inside the comparison budget.
# Check the passive choice against the next routed dial before the next scan.
go test -json -count=1 -timeout=45s -tags=with_gvisor,with_utls,with_quic \
    -run '^TestURLTest(ConcurrentStartupAndRetirement|EarlyTCP(Admission|Reserve)|PassiveSelectionFollowsFailedDialsBeforeUpdate)$' github.com/sagernet/sing-box/protocol/group | tee "$work/early-tcp-tests.jsonl"
for test in TestURLTestConcurrentStartupAndRetirement TestURLTestPassiveSelectionFollowsFailedDialsBeforeUpdate TestURLTestPassiveSelectionFollowsFailedDialsBeforeUpdate/selector/{tcp,udp,packet} TestURLTestEarlyTCPAdmission TestURLTestEarlyTCPReserve TestURLTestEarlyTCPReserve/{success,replied,queued-eof,steady,steady-replied}; do
    jq -es --arg test "$test" '[.[] | select(.Package == "github.com/sagernet/sing-box/protocol/group" and .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$work/early-tcp-tests.jsonl"
done
check_dns_path_leases() {
    local test
    for test in TestDNSRouteCacheAndPending TestDNSRouteCacheAndPending/{shared,shared_fixed,independent,independent_fixed} \
        TestDNSRouteCancellationDoesNotFallThrough TestDNSRouteExpiredDeadline TestDNSRouteColdSibling \
        TestDNSRouteLeaseBeforeNetworkReset TestDNSRouteLeaseBeforeNetworkReset/{exchange,lookup} \
        TestDNSRouteDependencies TestDNSRouteDependencies/{legacy_default,named_bootstrap,legacy_bootstrap,literal_ignores_bootstrap,typed_direct}; do
        jq -es --arg test "$test" '[.[] | select(.Package == "github.com/sagernet/sing-box/dns" and .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$1"
    done
    jq -es '[.[] | select(.Package == "github.com/sagernet/sing-box/protocol/group" and .Test == "TestURLTestDNSChoiceColdAndRebound" and .Action != "output") | .Action] == ["run","pass"]' "$1"
    jq -es '[.[] | select(.Package == "io.syn443/bridge" and .Test == "TestSelectorDNSRouteBoundary" and .Action != "output") | .Action] == ["run","pass"]' "$2"
}
go test -json -count=1 -timeout=45s -tags=with_gvisor,with_utls,with_quic \
    -run '^(TestDNSRoute(CacheAndPending|CancellationDoesNotFallThrough|ExpiredDeadline|ColdSibling|LeaseBeforeNetworkReset|Dependencies)|TestURLTestDNSChoiceColdAndRebound)$' \
    github.com/sagernet/sing-box/dns github.com/sagernet/sing-box/protocol/group | tee "$work/dns-choice-tests.jsonl"
check_dns_path_leases "$work/dns-choice-tests.jsonl" "$work/native-tests.jsonl"
if [ "${SYN443_RACE:-0}" = 1 ]; then
    go test -json -race -tags=with_gvisor,with_utls,with_quic ./... io.syn443/engine-netbird | tee "$work/native-race-tests.jsonl"
    python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-race-tests.jsonl"
    python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-race-tests.jsonl" --path-candidates
    python3 "$root/tools/check_native_protocol_evidence.py" "$work/native-race-tests.jsonl"
    check_selector_sessions "$work/native-race-tests.jsonl"
    check_body_responses "$work/native-race-tests.jsonl"
    python3 "$root/tools/check_native_check_plan_evidence.py" "$work/native-race-tests.jsonl"
    python3 "$root/tools/check_native_report_evidence.py" "$work/native-race-tests.jsonl"
    jq -es '[.[] | select(.Package == "io.syn443/bridge" and .Test == "TestManualAdaptiveCancellationDrainsOnlyItsRequestAndPreservesSelection" and .Action != "output") | .Action] == ["run","pass"]' "$work/native-race-tests.jsonl"
    jq -es '[.[] | select(.Package == "io.syn443/bridge" and .Action == "pass") | .Test | strings | select(startswith("TestSplitDNSInternalApplicationAndNoPublicFallback/")) | split("/")[-1]] | sort == ["dns_tcp_http","nxdomain","recovery","servfail","silent"]' "$work/native-race-tests.jsonl"
    jq -es '[.[] | select(.Package == "io.syn443/bridge" and .Action == "pass") | .Test | strings | select(startswith("TestPhysicalDNSNetworkHandover/") or . == "TestPhysicalDNSRejectsReplyAfterReset" or . == "TestPhysicalDNSScopePreservesRecordData") | split("/")[-1]] | sort == ["A","AAAA","NXDOMAIN","TestPhysicalDNSRejectsReplyAfterReset","TestPhysicalDNSScopePreservesRecordData","remote"]' "$work/native-race-tests.jsonl"
    go test -json -race -count=1 -timeout=90s -tags=with_gvisor,with_utls,with_quic \
      github.com/sagernet/sing-box/transport/v2raygrpclite \
      github.com/sagernet/sing-box/transport/v2rayxhttp \
      github.com/sagernet/sing-box/common/xray/buf \
      github.com/sagernet/sing-box/dns \
      github.com/sagernet/sing-box/protocol/ssh \
      github.com/sagernet/sing-box/protocol/socks \
      github.com/sagernet/sing-box/protocol/group \
      github.com/sagernet/sing-box/common/dialer | tee "$work/native-patched-race-tests.jsonl"
    python3 "$root/tools/check_native_protocol_evidence.py" "$work/native-patched-race-tests.jsonl" --nested-grpc
    jq -es '[.[] | select(.Package == "github.com/sagernet/sing-box/transport/v2rayxhttp" and
      .Test == "TestSYN443CancelledDownloadWakesMissingUpload" and .Action != "output") | .Action] == ["run","pass"]' "$work/native-patched-race-tests.jsonl"
    for test in TestSYN443SSHHandshakeCancellation TestSYN443SSHClientLifecycle TestSYN443SSHTransportHasOneCloseResult; do
      jq -es --arg test "$test" '[.[] | select(.Package == "github.com/sagernet/sing-box/protocol/ssh" and
        .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$work/native-patched-race-tests.jsonl"
    done
    go test -json -race -count=1 -timeout=90s -tags=with_gvisor,with_utls,with_quic \
      -run '^TestHTTPSTransport(DoesNotRetryCanceledCaller|RetriesInterruptedInternalDial)$' \
      github.com/sagernet/sing-box/dns/transport | tee "$work/doh-race-tests.jsonl"
    for test in TestHTTPSTransportDoesNotRetryCanceledCaller/{before-exchange,expired,during-dial} \
                TestHTTPSTransportRetriesInterruptedInternalDial/{closed-pipe,eof,internal-timeout,internal-cancel,persistent,certificate}; do
      jq -es --arg test "$test" '[.[] | select(.Package == "github.com/sagernet/sing-box/dns/transport" and
        .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$work/doh-race-tests.jsonl"
    done
    check_dns_path_leases "$work/native-patched-race-tests.jsonl" "$work/native-race-tests.jsonl"
    for test in TestDNSCacheHandoverFence TestDNSCacheCancellationFence TestDNSLookupHandoverFence; do
      jq -es --arg test "$test" '[.[] | select(.Package == "github.com/sagernet/sing-box/dns" and .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$work/native-patched-race-tests.jsonl"
    done
    jq -es '[.[] | select(.Package == "github.com/sagernet/sing-box/protocol/socks" and
        .Test == "TestSOCKS4AddressSelection" and .Action != "output") | .Action] == ["run","pass"]' "$work/native-patched-race-tests.jsonl"
    for test in TestURLTestConcurrentStartupAndRetirement TestURLTestPassiveSelectionFollowsFailedDialsBeforeUpdate TestURLTestPassiveSelectionFollowsFailedDialsBeforeUpdate/selector/{tcp,udp,packet} TestURLTestUnsupportedSOCKS4DestinationKeepsHealth TestURLTestResetSkipsQueuedTCPProbes TestURLTestReportsOnlySelectedTCP TestURLTestEarlyTCPAdmission TestURLTestEarlyTCPStreams TestURLTestEarlyTCPWriteHandshake/{legacy,modern} TestURLTestEarlyTCPReserve TestURLTestEarlyTCPReserve/{success,replied,queued-eof,steady,steady-replied} TestURLTestReserveTCPWait/{delayed,last,empty,reset,cancel,close,changed} TestURLTestReserveTCPAdmission TestURLTestReserveTCPStatus TestURLTestReserveTCPFences TestURLTestManagedTCPSelectionPreservesStreams/{early,settled,ordinary} TestURLTestRecheckSelectedTCPIsolated TestURLTestRecheckSelectedTCPAdmission/{single,unverified,expired,nested,detour,closed} TestURLTestRecheckSelectedTCPFences/{success,fresh,changed,lost,network,close}; do
      jq -es --arg test "$test" '[.[] | select(.Package == "github.com/sagernet/sing-box/protocol/group" and .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$work/native-patched-race-tests.jsonl"
    done
    for test in TestURLTestReserveTCPStatus/{success,network-reset,head-only,extra-byte,invalid-framing,missing-eof,interim,escaped-target} \
                TestURLTestReserveTCPStatus/{excess-interim,header-limit,encoded,upgrade,length,trailer,bad-status,empty-port} \
                TestURLTestReserveTCPScheduled TestURLTestInvalidatesPreviousNetwork TestURLTestWaitingSelectionUsesNewGeneration \
                TestURLTestInFlightSuccess TestURLTestInFlightSuccess/{tcp,udp,packet}/{handover,cancel,close,current}; do
      jq -es --arg test "$test" '[.[] | select(.Package == "github.com/sagernet/sing-box/protocol/group" and .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$work/native-patched-race-tests.jsonl"
    done
    for test in TestRootTCPRefusalRequiresActualAssignedPhysicalConnect TestRootTCPRefusalIsSuppressedAfterSuccessfulRootFallback; do
      jq -es --arg test "$test" '[.[] | select(.Package == "github.com/sagernet/sing-box/common/dialer" and .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$work/native-patched-race-tests.jsonl"
    done
    python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-race-tests.jsonl" --assigned-route
    python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-race-tests.jsonl" --trial-service
    python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-race-tests.jsonl" --trial-runtime
    python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-race-tests.jsonl" --retirement-stack
    python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-race-tests.jsonl" --transport-matrix
fi
peer_tests=(TestDirectFirstDefersRelayUntilUnreachable TestSuccessfulP2PDoesNotOpenRelayUntilLost TestDirectFirstWaitCancelsWithEngine TestDirectFirstRearmsAfterRestoration TestDirectFirstDiscardsReplacedWorker)
peer_tests+=(TestRelayRetryBudgetWithoutNetworkChange TestRelayRetryResetsOnNetworkRecovery TestRelayRetrySkipsIneligiblePeers)
peer_tests+=(TestDirectFirstLeaseGraceBoundary)
peer_package=github.com/netbirdio/netbird/client/internal/peer
retry_source="$root/native/netbird-guard/relay_retry_test.go"
retry_target="$work/netbird/client/internal/peer/syn443_relay_retry_test.go"
test ! -e "$retry_target"
test -z "$(gofmt -l "$retry_source")"
jq -n --arg target "$retry_target" --arg source "$retry_source" \
    '{Replace:{($target):$source}}' >"$work/peer-test-overlay.json"
peer_filter=$(IFS='|'; echo "${peer_tests[*]}")
run_direct_first_tests() {
    local report=$1
    shift
    go test "$@" -overlay="$work/peer-test-overlay.json" -json "$peer_package" -run "^($peer_filter)$" -count=1 | tee "$report"
    for test in "${peer_tests[@]}" TestDirectFirstLeaseGraceBoundary/{default,minimum,maximum,active,cancelled,lost}; do
        jq -es --arg pkg "$peer_package" --arg test "$test" '[.[] | select(.Package == $pkg and .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$report"
    done
}
run_direct_first_tests "$work/direct-first-peer.jsonl"
stdnet_package=github.com/netbirdio/netbird/client/internal/stdnet
discovery_source="$root/native/netbird-guard/interface_discovery_test.go"
discovery_target="$work/netbird/client/internal/stdnet/syn443_interface_discovery_test.go"
test ! -e "$discovery_target"
test -z "$(gofmt -l "$discovery_source")"
jq -n --arg target "$discovery_target" --arg source "$discovery_source" \
    '{Replace:{($target):$source}}' >"$work/interface-test-overlay.json"
run_interface_tests() {
    local report=$1 test
    local entry=TestEmbeddedInterfaceDiscovery
    shift
    go test "$@" -overlay="$work/interface-test-overlay.json" -json "$stdnet_package" \
        -run "^$entry$" -count=1 | tee "$report"
    for test in "$entry" "$entry"/{NewNet,NewNetWithDiscover} \
        "$entry"/{NewNet,NewNetWithDiscover}/{direct,callback_error,strict,no_callback}; do
        jq -es --arg pkg "$stdnet_package" --arg test "$test" '[.[] | select(.Package == $pkg and .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$report"
    done
}
run_interface_tests "$work/physical-interface.jsonl"
registration_package=github.com/netbirdio/netbird/shared/management/client
registration_source="$root/native/netbird-guard/registration_test.go"
registration_target="$work/netbird/shared/management/client/syn443_guarded_setup_test.go"
test ! -e "$registration_target"
test -z "$(gofmt -l "$registration_source")"
jq -n --arg target "$registration_target" --arg source "$registration_source" \
    '{Replace:{($target):$source}}' >"$work/registration-test-overlay.json"
run_registration_tests() {
    local report=$1 test
    local entry=TestGuardedSetupRPC
    shift
    go test "$@" -overlay="$work/registration-test-overlay.json" -json "$registration_package" \
        -run "^$entry$" -count=1 | tee "$report"
    for test in "$entry" "$entry"/{preparation,canceled,storage,interrupted,concurrent,ordinary}; do
        jq -es --arg pkg "$registration_package" --arg test "$test" '[.[] | select(.Package == $pkg and .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$report"
    done
}
run_registration_tests "$work/registration.jsonl"
# Use upstream package tests pinned in the reviewed patch. The dedicated
# tag keeps the DNS lease fixture out of the SDK's default test inventory.
run_embedded_dns_tests() {
    local report=$1 entry
    shift
    local prefix=github.com/netbirdio/netbird/client
    local cases=(
        underlay:TestEmbeddedDNSLease
        internal/dns:TestEmbeddedDNSZoneBoundary
        internal/dns:TestEmbeddedDNSZoneBoundary/direct
        internal/dns:TestEmbeddedDNSZoneBoundary/proxy
        internal/dns:TestEmbeddedDNSWithoutNetstack
        internal/dns:TestEmbeddedDNSWithoutNetstack/direct
        internal/dns:TestEmbeddedDNSWithoutNetstack/proxy
        internal/dns/local:TestEmbeddedDNSRejectsExternalCNAME
        internal/dns/mgmt:TestEmbeddedDNSRejectsSystemLookup
        internal/routemanager/dynamic:TestEmbeddedDNSRejectsDynamicHostFallback
        internal/routemanager/dynamic:TestEmbeddedDNSLegacyDynamic
        internal/routemanager/dynamic:TestEmbeddedDNSLegacyDynamic/direct
        internal/routemanager/dynamic:TestEmbeddedDNSLegacyDynamic/proxy
    )
    go test "$@" -tags=syn443_dns_guard -json -count=1 -run '^TestEmbeddedDNS' \
        "$prefix"/{underlay,internal/dns,internal/dns/local,internal/dns/mgmt,internal/routemanager/dynamic} | tee "$report"
    for entry in "${cases[@]}"; do
        jq -es --arg pkg "$prefix/${entry%:*}" --arg test "${entry#*:}" '
            [.[] | select(.Package == $pkg and .Test == $test and .Action != "output") | .Action] == ["run","pass"]
        ' "$report"
    done
    jq -es --argjson count "${#cases[@]}" '
        all(.[]; .Action != "skip" and .Action != "fail") and
        ([.[] | select(.Test and .Action == "pass")] | length) == $count
    ' "$report"
}
run_embedded_dns_tests "$work/embedded-dns.jsonl"
if [[ "${SYN443_RACE:-0}" == 1 ]]; then
    run_direct_first_tests "$work/direct-first-peer-race.jsonl" -race
    run_interface_tests "$work/physical-interface-race.jsonl" -race
    run_registration_tests "$work/registration-race.jsonl" -race
    run_embedded_dns_tests "$work/embedded-dns-race.jsonl" -race
fi
go test github.com/netbirdio/netbird/client/underlay -count=1
go test github.com/netbirdio/netbird/client/underlaytest -run '^TestControlAndRelayUseOnlyUnderlay$' -count=1
require_bridge_lock
python3 "$root/tools/check_local_engine_sources.py"
gomobile bind -target=android/arm64,android/amd64 -androidapi=29 -trimpath -tags=with_gvisor,with_utls,with_quic -ldflags='-checklinkname=0 -s -w -linkmode=external -extldflags=-Wl,-z,max-page-size=16384' -o "$work/engine.aar" .
# gomobile v0.1.12 removes each generated libgojni tree, leaving two
# empty ABI directories in the previously verified disposable bridge copy.
# Never ignore arbitrary contents or follow links during the postflight.
test -d "$work/bridge/build" && test ! -L "$work/bridge/build" || exit 1
rmdir -- "$work/bridge/build/arm64" "$work/bridge/build/amd64" "$work/bridge/build"
require_bridge_lock
python3 "$root/tools/check_local_engine_sources.py"
require_clean_source
echo 'Embedded engine AAR built from pinned source'
