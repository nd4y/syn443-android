package netbird

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/sagernet/sing-box/adapter/outbound"
)

type diagnosticPeer struct {
	peerClient
	concurrent, maximum atomic.Int32
}

type emptyRosterPeer struct{ peerClient }

func (*emptyRosterPeer) ConnectionSnapshot() embed.ConnectionSnapshot {
	return embed.ConnectionSnapshot{ManagementConnected: true, SignalConnected: true, Peers: []embed.PeerSnapshot{}}
}
func (*emptyRosterPeer) ProbePeer(context.Context, string) (time.Duration, error) {
	panic("empty roster must not admit probe traffic")
}
func (*emptyRosterPeer) NotifyNetworkChange() {}

func TestEmptyRosterIsNotACompletedHealthCheckAndCanBeRetried(t *testing.T) {
	o := &Outbound{ctx: context.Background(), client: &emptyRosterPeer{}, ready: true}
	runtimePeer.Lock()
	old := runtimePeer.outbound
	runtimePeer.outbound = o
	runtimePeer.Unlock()
	defer func() { runtimePeer.Lock(); runtimePeer.outbound = old; runtimePeer.Unlock() }()
	var result DiagnosticJob
	if e := json.Unmarshal([]byte(StartDiagnostics()), &result); e != nil || result.State != "no_peers" || len(result.Results) != 0 || result.Started.IsZero() || result.Stale {
		t.Fatal("empty recorder reported successful completion", e)
	}
	o.InterfaceUpdated()
	if e := json.Unmarshal([]byte(RuntimeDiagnostics()), &result); e != nil || !result.Stale {
		t.Fatal("empty result reused across network change", e)
	}
	o.mu.Lock()
	o.client = &diagnosticPeer{}
	o.mu.Unlock()
	if e := json.Unmarshal([]byte(StartDiagnostics()), &result); e != nil || result.State != "running" || len(result.Results) != 12 || result.Stale {
		t.Fatal("empty recorder poisoned later diagnostic admission", e)
	}
	CancelDiagnostics()
	deadline := time.Now().Add(time.Second)
	for {
		if e := json.Unmarshal([]byte(RuntimeDiagnostics()), &result); e != nil {
			t.Fatal(e)
		}
		if result.State == "cancelled" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("retry diagnostic did not cancel")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestExpiredAuthorizationDoesNotAdmitDiagnosticTraffic(t *testing.T) {
	previous := DiagnosticsAllowed
	DiagnosticsAllowed = func() bool { return false }
	defer func() { DiagnosticsAllowed = previous }()
	if RequestDiagnostics() || diagnosticAdmission.Load() {
		t.Fatal("expired authorization admitted diagnostic worker")
	}
}

func (p *diagnosticPeer) ConnectionSnapshot() embed.ConnectionSnapshot {
	s := embed.ConnectionSnapshot{ManagementConnected: true, Peers: []embed.PeerSnapshot{}}
	for i := 0; i < 12; i++ {
		s.Peers = append(s.Peers, embed.PeerSnapshot{IP: fmt.Sprintf("198.51.100.%d", i+1), FQDN: fmt.Sprintf("peer%d.example", i)})
	}
	return s
}
func (p *diagnosticPeer) ProbePeer(ctx context.Context, _ string) (time.Duration, error) {
	current := p.concurrent.Add(1)
	defer p.concurrent.Add(-1)
	for old := p.maximum.Load(); current > old; old = p.maximum.Load() {
		if p.maximum.CompareAndSwap(old, current) {
			break
		}
	}
	<-ctx.Done()
	return 0, ctx.Err()
}
func (*diagnosticPeer) NotifyNetworkChange() {}

func TestNetworkChangeInvalidatesDiagnosticEvidence(t *testing.T) {
	o := &Outbound{job: DiagnosticJob{State: "completed", Results: []ProbeResult{{IP: "192.0.2.4", State: "reply"}}}}
	o.InterfaceUpdated()
	if !o.job.Stale || o.job.Results[0].State != "reply" {
		t.Fatal("network change must mark retained evidence stale", o.job)
	}
}

type blockedSnapshotPeer struct {
	peerClient
	entered, release chan struct{}
}

func (p *blockedSnapshotPeer) ConnectionSnapshot() embed.ConnectionSnapshot {
	close(p.entered)
	<-p.release
	return embed.ConnectionSnapshot{}
}
func (p *blockedSnapshotPeer) ProbePeer(context.Context, string) (time.Duration, error) {
	return 0, context.Canceled
}
func (p *blockedSnapshotPeer) NotifyNetworkChange() {}
func TestBlockedSdkSnapshotCannotHoldNetworkChangeOrCommitOldEvidence(t *testing.T) {
	peer := &blockedSnapshotPeer{entered: make(chan struct{}), release: make(chan struct{})}
	o := &Outbound{ctx: context.Background(), client: peer, ready: true, options: OutboundOptions{ConnectionMode: "direct"}}
	runtimePeer.Lock()
	runtimePeer.outbound = o
	runtimePeer.Unlock()
	defer func() { runtimePeer.Lock(); runtimePeer.outbound = nil; runtimePeer.Unlock() }()
	done := make(chan string, 1)
	go func() { done <- StartDiagnostics() }()
	select {
	case <-peer.entered:
	case <-time.After(time.Second):
		t.Fatal("snapshot did not start")
	}
	changed := make(chan struct{})
	go func() { o.InterfaceUpdated(); close(changed) }()
	select {
	case <-changed:
	case <-time.After(time.Second):
		close(peer.release)
		t.Fatal("SDK snapshot blocked network change")
	}
	close(peer.release)
	select {
	case result := <-done:
		if result != `{"state":"stale","results":[]}` {
			t.Fatal("stale diagnostic snapshot was committed")
		}
	case <-time.After(time.Second):
		t.Fatal("snapshot did not finish")
	}
}
func TestDiagnosticsAreAsynchronousBoundedAndCancellable(t *testing.T) {
	peer := new(diagnosticPeer)
	o := &Outbound{Adapter: outbound.NewAdapter("netbird", "mesh", nil, nil), ctx: context.Background(), client: peer, ready: true, options: OutboundOptions{ConnectionMode: "direct"}}
	runtimePeer.Lock()
	runtimePeer.outbound = o
	runtimePeer.Unlock()
	defer func() { runtimePeer.Lock(); runtimePeer.outbound = nil; runtimePeer.Unlock() }()
	started := time.Now()
	if !json.Valid([]byte(StartDiagnostics())) {
		t.Fatal("invalid JSON")
	}
	if time.Since(started) > time.Second {
		t.Fatal("start blocked on peer probes")
	}
	var status map[string]any
	if err := json.Unmarshal([]byte(RuntimeStatus()), &status); err != nil {
		t.Fatal(err)
	}
	if status["mode"] != "direct" || status["selected_proxy"] != "" {
		t.Fatal(status)
	}
	deadline := time.Now().Add(time.Second)
	for peer.maximum.Load() < 4 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if peer.maximum.Load() != 4 {
		t.Fatal("worker limit", peer.maximum.Load())
	}
	var running diagnosticReport
	if !decodeReport(RuntimeDiagnostics(), &running) || !validDiagnosticReport(running) || !validDiagnosticID(running.JobID) {
		t.Fatal("running diagnostic was not addressable")
	}
	if CancelDiagnosticJob("") || CancelDiagnosticJob(running.JobID+"0") || !CancelDiagnosticJob(running.JobID) {
		t.Fatal("cancellation must address the observed job")
	}
	for time.Now().Before(deadline) {
		o.diagMu.Lock()
		state := o.job.State
		o.diagMu.Unlock()
		if state == "cancelled" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	o.diagMu.Lock()
	defer o.diagMu.Unlock()
	if o.job.State != "cancelled" || len(o.job.Results) != 12 {
		t.Fatal(o.job)
	}
	for _, result := range o.job.Results {
		if result.State != "cancelled" {
			t.Fatal(result)
		}
	}
}

// Reserve exactly as RequestDiagnostics does, then control the worker boundary
// without a timer or mutable scheduling hook in the production coordinator.
func queuedDiagnostic(t *testing.T) func() {
	t.Helper()
	start := reserveDiagnosticStart()
	if start == nil || !diagnosticAdmission.Load() || RequestDiagnostics() {
		t.Fatal("expected exactly one reserved roster worker")
	}
	return start
}

func requireUntouchedDiagnostic(t *testing.T, o *Outbound, p *reportTestPeer) {
	t.Helper()
	o.diagMu.Lock()
	defer o.diagMu.Unlock()
	if diagnosticAdmission.Load() || o.diagBusy || !o.job.Started.IsZero() || p.snapshotCalls.Load() != 0 || p.probeCalls.Load() != 0 {
		t.Fatal("stale request reserved work, changed a job or contacted the SDK")
	}
}

func requireNewDiagnostic(t *testing.T, o *Outbound, p *reportTestPeer, snapshots int32) {
	t.Helper()
	if !RequestDiagnostics() {
		t.Fatal("new request was not admitted")
	}
	reportWait(t, func() bool {
		o.diagMu.Lock()
		defer o.diagMu.Unlock()
		return !diagnosticAdmission.Load() && !o.diagBusy
	})
	report := reportRead(t, o)
	if report.Stale || report.State != "completed" || report.Coverage.Checked != 1 || p.snapshotCalls.Load() != snapshots || p.probeCalls.Load() != 1 {
		t.Fatal("current owner did not complete exactly one fresh check")
	}
}

func TestQueuedDiagnosticRejectsChangedNetworkBeforeRoster(t *testing.T) {
	p := &reportTestPeer{snapshot: reportRoster(1)}
	o := reportOwner(t, p)
	start := queuedDiagnostic(t)
	o.InterfaceUpdated()
	start()
	requireUntouchedDiagnostic(t, o, p)
	requireNewDiagnostic(t, o, p, 1)
}

func TestQueuedDiagnosticCannotBorrowReplacementOwner(t *testing.T) {
	first := &reportTestPeer{snapshot: reportRoster(1)}
	old := reportOwner(t, first)
	start := queuedDiagnostic(t)
	second := &reportTestPeer{snapshot: reportRoster(1)}
	replacement := reportOwner(t, second)
	start()
	requireUntouchedDiagnostic(t, old, first)
	requireUntouchedDiagnostic(t, replacement, second)
	requireNewDiagnostic(t, replacement, second, 1)
}

func TestQueuedDiagnosticRejectsExpiredLeaseBeforeRoster(t *testing.T) {
	var granted atomic.Bool
	granted.Store(true)
	previous := DiagnosticsAllowed
	DiagnosticsAllowed = granted.Load
	t.Cleanup(func() { DiagnosticsAllowed = previous })
	p := &reportTestPeer{snapshot: reportRoster(1)}
	o := reportOwner(t, p)
	start := queuedDiagnostic(t)
	granted.Store(false)
	start()
	requireUntouchedDiagnostic(t, o, p)
	granted.Store(true)
	requireNewDiagnostic(t, o, p, 1)
}

func TestQueuedDiagnosticRechecksLeaseAfterRoster(t *testing.T) {
	var granted atomic.Bool
	granted.Store(true)
	previous := DiagnosticsAllowed
	DiagnosticsAllowed = granted.Load
	t.Cleanup(func() { DiagnosticsAllowed = previous })
	p := &reportTestPeer{snapshotFn: func() embed.ConnectionSnapshot {
		granted.Store(false)
		return reportRoster(1)
	}}
	o := reportOwner(t, p)
	start := queuedDiagnostic(t)
	start()
	report := reportRead(t, o)
	if !report.Stale || report.State != "cancelled" || diagnosticAdmission.Load() || p.snapshotCalls.Load() != 1 || p.probeCalls.Load() != 0 {
		t.Fatal("a revoked roster was treated as usable")
	}
	p.snapshotFn = nil
	p.snapshot = reportRoster(1)
	granted.Store(true)
	requireNewDiagnostic(t, o, p, 2)
}

func TestQueuedDiagnosticAdmissionCannotBlockHost(t *testing.T) {
	p := &reportTestPeer{snapshot: reportRoster(1)}
	o := reportOwner(t, p)
	for _, lock := range []sync.Locker{&runtimePeer, &o.diagMu} {
		lock.Lock()
		done := make(chan bool, 1)
		go func() { done <- RequestDiagnostics() }()
		select {
		case admitted := <-done:
			lock.Unlock()
			if admitted {
				t.Fatal("busy owner admitted a request")
			}
		case <-time.After(2 * time.Second):
			lock.Unlock()
			t.Fatal("diagnostic request waited on an owner lock")
		}
	}
	requireUntouchedDiagnostic(t, o, p)
	requireNewDiagnostic(t, o, p, 1)
}
