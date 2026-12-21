#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$root/native/build"
# The managed runtime decoder retains the shared vectors and actual native race gate.
mkdir -p "$work"
(
    cd "$root/native/routegraph"
    test -z "$(gofmt -l .)"
    go test -race -count=1 -json ./... | tee "$work/routegraph-tests.jsonl"
    python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/routegraph-tests.jsonl" --route-graph
    go test -run '^$' -fuzz '^FuzzRouteGraphDecode$' -fuzztime=15s -parallel=2
)
mkdir -p "$work"
python3 - "$root/native" "$work" <<'PY'
import hashlib,json,pathlib,subprocess,sys
root,work=map(pathlib.Path,sys.argv[1:])
lock=json.loads((root/'engine-lock.json').read_text())
assert subprocess.check_output(['go','env','GOVERSION'],text=True).strip()=='go'+lock['go'], 'Use the exact patched Go toolchain from engine-lock.json'
for name,source in lock['sources'].items():
    patch=(root/'patches'/f'{name}.patch').read_bytes()
    assert hashlib.sha256(patch).hexdigest()==source['patchSha256']
    target=work/name
    if not (target/'.git').is_dir():
        subprocess.run(['git','init',str(target)],check=True,stdout=subprocess.DEVNULL)
        subprocess.run(['git','-C',str(target),'fetch','--depth=1',source['url'],source['base']],check=True)
        subprocess.run(['git','-C',str(target),'checkout','--detach','FETCH_HEAD'],check=True)
        if patch: subprocess.run(['git','-C',str(target),'apply','--binary','-'],input=patch,check=True)
    if name=='sing-box':
        compat=(root/'patches/http2-compat.patch').read_bytes()
        assert hashlib.sha256(compat).hexdigest()==lock['compatibilityPatchSha256']
        test=subprocess.run(['git','-C',str(target),'apply','--check','-'],input=compat,capture_output=True)
        if test.returncode==0: subprocess.run(['git','-C',str(target),'apply','-'],input=compat,check=True)
        else: subprocess.run(['git','-C',str(target),'apply','--reverse','--check','-'],input=compat,check=True)
PY
python3 "$root/tools/check_netbird_notices.py" "$work/netbird"
mkdir -p "$work/bridge"
gofmt -w "$root"/native/bridge/*.go "$root"/native/engine-netbird/*.go
cp -R "$root/native/engine-netbird" "$work/"
cp -R "$root/native/routegraph" "$work/"
cp "$root"/native/bridge/*.go "$root"/native/bridge/go.mod "$root"/native/bridge/go.sum "$work/bridge/"
mkdir -p "$work/bridge/testdata"
cp "$root/core/policy/src/test/resources/portable-probe-targets.json" "$work/bridge/testdata/portable-probe-targets.json"
cp "$root/contracts/v1/route-check-profile-v2-vectors.json" "$work/bridge/testdata/route-check-profile-v2-vectors.json"
cp "$root/contracts/v1/https-status-check-vectors.json" "$work/bridge/testdata/https-status-check-vectors.json"
cd "$work/bridge"
export GOMAXPROCS="${GOMAXPROCS:-2}" GOFLAGS="-p=1" GOTOOLCHAIN=local
export GOMEMLIMIT="${GOMEMLIMIT:-1400MiB}" GOGC="${GOGC:-50}"
export GOMODCACHE="$(go env GOPATH)/pkg/mod"
export PATH="$(go env GOPATH)/bin:$PATH"
go install github.com/sagernet/gomobile/cmd/gomobile@v0.1.12
go install github.com/sagernet/gomobile/cmd/gobind@v0.1.12
export GOBIND="$(go env GOPATH)/bin/gobind"
go mod tidy
go get github.com/sagernet/gomobile/bind@v0.1.12
gofmt -w ./*.go
check_body_responses() {
    for test in TestHTTPSResponseCannotOutrunContextDeadline TestHTTPS204RequiresEmptyUnencodedResponseAndBoundedHeaders TestHTTPS204TailReadKeepsOriginalDeadline TestHTTPSBodyWireStrictAndProgramEquality TestHTTPSBodyUsesSelectedTrustedTLSAndExactBytes TestHTTPSBodyRejectsInvalidFramingAndBounds TestHTTPSBodyRejectsCancelledOrLateEvidence; do
        jq -es --arg name "$test" '[.[] | select(.Package == "io.syn443/bridge" and
            .Test == $name and .Action != "output") | .Action] == ["run","pass"]' "$1"
    done
}
check_selector_sessions() {
    jq -es '[.[] | select(.Package == "io.syn443/bridge" and
        .Test == "TestConcurrentTCPUDPSelectorSwitchAndRefusalRecoveryAccountsEveryFlow" and
        .Action != "output") | .Action] == ["run","pass"]' "$1"
    local udp_trace=TestUDPSelectorProxyTraceRejectsEqualCountSubstitution
    for test in "$udp_trace" "$udp_trace"/{reordered,swapped,duplicate,unexpected-on-reserve}; do
        jq -es --arg test "$test" '[.[] | select(.Package == "io.syn443/bridge" and
            .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$1"
    done
    for test in TestProbeTCPPayloadNetworks TestProbeTCPPreflightAndLateDispatch TestProbeTCPAdaptiveReachableExit TestProbeFamilyPreflightFollowsReachableAdaptiveTerminals TestProbeFamilyPreflightGuardsStaticAndDirectDispatch; do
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
    for test in TestManagementProbeUsesSingleAuthenticatedExchange TestManagementProbeRejectsTLSAndEmptyResponse TestManagementProbeRejectsInvalidOriginsBeforeDial TestManagementProbeBoundsCancellationAndLateDial TestManagementProbeNeverRedialsOrRetries TestControlProbePinsTCPLeafAndRequiresSameOriginOwner TestControlProbeRejectsUnsafeOrChangedSelection TestControlProbeRetiresAcrossRealNetworkUpdate; do
        jq -es --arg test "$test" '[.[] | select(.Package == "io.syn443/engine-netbird" and
            .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$1"
    done
    for test in TestFinalTCPWindowRequiresUnchangedLease TestFinalTCPRecheckConfiguration TestFinalTCPRecheckRequiresLiveOwner TestFinalTCPRecheckSignalsManagedURLTest TestRuntimeHandoverNotificationOrder; do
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
python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-tests.jsonl" --retirement-stack
python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-tests.jsonl" --transport-matrix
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
      github.com/sagernet/sing-box/protocol/group \
      github.com/sagernet/sing-box/common/dialer | tee "$work/native-patched-race-tests.jsonl"
    python3 "$root/tools/check_native_protocol_evidence.py" "$work/native-patched-race-tests.jsonl" --nested-grpc
    jq -es '[.[] | select(.Package == "github.com/sagernet/sing-box/transport/v2rayxhttp" and
      .Test == "TestSYN443CancelledDownloadWakesMissingUpload" and .Action != "output") | .Action] == ["run","pass"]' "$work/native-patched-race-tests.jsonl"
    for test in TestSYN443SSHHandshakeCancellation TestSYN443SSHClientLifecycle; do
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
    for test in TestDNSCacheHandoverFence TestDNSCacheCancellationFence TestDNSLookupHandoverFence; do
      jq -es --arg test "$test" '[.[] | select(.Package == "github.com/sagernet/sing-box/dns" and .Test == $test and .Action != "output") | .Action] == ["run","pass"]' "$work/native-patched-race-tests.jsonl"
    done
    for test in TestURLTestResetSkipsQueuedTCPProbes TestURLTestReportsOnlySelectedTCP TestURLTestEarlyTCPAdmission TestURLTestEarlyTCPStreams TestURLTestEarlyTCPWriteHandshake/{legacy,modern} TestURLTestEarlyTCPReserve TestURLTestEarlyTCPReserve/{replied,queued-eof} TestURLTestReserveTCPWait/{delayed,last,empty,reset,cancel,close,changed} TestURLTestReserveTCPAdmission TestURLTestReserveTCPStatus TestURLTestReserveTCPFences TestURLTestManagedTCPSelectionPreservesStreams/{early,settled,ordinary} TestURLTestRecheckSelectedTCPIsolated TestURLTestRecheckSelectedTCPAdmission/{single,unverified,expired,nested,detour,closed} TestURLTestRecheckSelectedTCPFences/{success,fresh,changed,lost,network,close}; do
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
    python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-race-tests.jsonl" --retirement-stack
    python3 "$root/tools/check_native_diagnostic_evidence.py" "$work/native-race-tests.jsonl" --transport-matrix
fi
go test github.com/netbirdio/netbird/client/internal/peer -run 'Test(DirectFirstDefersRelayUntilUnreachable|SuccessfulP2PDoesNotOpenRelayUntilLost|DirectFirstWaitCancelsWithEngine)$' -count=1
go test github.com/netbirdio/netbird/client/underlay -count=1
go test github.com/netbirdio/netbird/client/underlaytest -run '^TestControlAndRelayUseOnlyUnderlay$' -count=1
gomobile bind -target=android/arm64,android/amd64 -androidapi=29 -trimpath -tags=with_gvisor,with_utls,with_quic -ldflags='-checklinkname=0 -s -w -linkmode=external -extldflags=-Wl,-z,max-page-size=16384' -o "$work/engine.aar" .
cp go.mod go.sum "$root/native/bridge/"
echo 'Embedded engine AAR built from pinned source'
