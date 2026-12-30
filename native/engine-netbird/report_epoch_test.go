package netbird

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/netbirdio/netbird/client/embed"
)

func epochReportOwner(t *testing.T, p *reportTestPeer) (*Deferred, *Outbound) {
	t.Helper()
	o := reportOwner(t, p)
	d := &Deferred{ctx: o.ctx, current: o, options: o.options}
	d.state.Store(moduleState{Active: true, Phase: "Started", Mode: "direct"})
	deferredPeer.Lock()
	previous := deferredPeer.current
	deferredPeer.current = d
	deferredPeer.Unlock()
	t.Cleanup(func() {
		deferredPeer.Lock()
		deferredPeer.current = previous
		deferredPeer.Unlock()
	})
	return d, o
}

func readEpochReport(t *testing.T) (connectionReport, diagnosticReport) {
	t.Helper()
	var result struct {
		Connection connectionReport `json:"peer_state"`
		Diagnostic diagnosticReport `json:"diagnostics"`
	}
	if json.Unmarshal([]byte(DeferredStatus()), &result) != nil ||
		!validConnectionReport(result.Connection) || !validDiagnosticReport(result.Diagnostic) {
		t.Fatal("invalid host report")
	}
	return result.Connection, result.Diagnostic
}

func requireRetiredCaches(t *testing.T) {
	t.Helper()
	c, j := readEpochReport(t)
	if !c.ConnectionUnknown || !c.MetadataUnknown || c.ManagementConnected || c.SignalConnected ||
		!c.Sampled.IsZero() || len(c.Peers) != 0 || c.View.Request != "" ||
		!j.Stale || !j.MetadataUnknown || j.JobID != "" || j.HasMore || len(j.Results) != 0 ||
		j.View.Request != "" || j.Coverage != (reportCoverage{}) {
		t.Fatal("old connection or diagnostic evidence crossed an interface change")
	}
}

func TestDiagnosticEpochRetiresRunningPageAndAcceptsNewJob(t *testing.T) {
	var recovered atomic.Bool
	p := &reportTestPeer{snapshot: reportRoster(17), probeFn: func(ctx context.Context, _ string) (time.Duration, error) {
		if recovered.Load() {
			return time.Millisecond, nil
		}
		<-ctx.Done()
		return 0, ctx.Err()
	}}
	d, o := epochReportOwner(t, p)
	StartDiagnostics()
	reportWait(t, func() bool { return p.active.Load() == 4 })
	if !RequestView(reportViewRequest("diagnostics", 1, "old-job")) ||
		!RequestView(reportViewRequest("peers", 1, "old-peers")) {
		t.Fatal("page selection refused")
	}
	epoch, current := d.beginReport(o)
	before := o.diagnosticsSnapshot()
	if !current || !d.publishDiagnosticReport(o, epoch, before) {
		t.Fatal("cannot publish initial page")
	}
	if report, keep := d.sampleConnectionReport(o); !keep || !report.connected {
		t.Fatal("missing initial roster")
	}
	c, j := readEpochReport(t)
	if !c.ManagementConnected || c.View.Page != 1 || j.View.Page != 1 || j.State != "running" ||
		c.View.Request != "old-peers" || j.View.Request != "old-job" ||
		!validDiagnosticID(j.JobID) || j.Stale || j.Coverage.Planned != 17 || j.Coverage.Checked != 0 {
		t.Fatal("fixture lacks active paged work")
	}
	d.InterfaceUpdated()
	requireRetiredCaches(t)
	if CancelDiagnosticJob(j.JobID) || !d.publishDiagnosticReport(o, epoch, before) {
		t.Fatal("stale job was actionable or surviving sampler retired")
	}
	requireRetiredCaches(t)
	reportWait(t, func() bool { o.diagMu.Lock(); defer o.diagMu.Unlock(); return !o.diagBusy })
	next, current := d.beginReport(o)
	if !current || next == epoch || !d.publishDiagnosticReport(o, next, o.diagnosticsSnapshot()) {
		t.Fatal("new sampler epoch unavailable")
	}
	if sample, keep := d.sampleConnectionReport(o); !keep || !sample.connected || sample.epoch != next {
		t.Fatal("fresh roster unavailable")
	}
	fresh, cancelled := readEpochReport(t)
	if fresh.View.Page != 0 || fresh.View.Request != "" || fresh.View.Shown != 16 ||
		cancelled.View.Page != 0 || cancelled.View.Request != "" {
		t.Fatal("resampling restored a previous network's page or request")
	}
	if !cancelled.Stale || cancelled.State != "cancelled" || cancelled.JobID != "" || cancelled.Coverage.Checked != 0 {
		t.Fatal("old job became current after cancellation")
	}
	recovered.Store(true)
	StartDiagnostics()
	reportWait(t, func() bool { return reportRead(t, o).State == "completed" })
	if !d.publishDiagnosticReport(o, next, o.diagnosticsSnapshot()) {
		t.Fatal("new job rejected")
	}
	_, finished := readEpochReport(t)
	if finished.View.Page != 0 || finished.View.Request != "" || finished.View.Shown != 16 {
		t.Fatal("new job inherited a previous network's diagnostic selection")
	}
	if finished.Stale || finished.Coverage.Checked != 17 || finished.State != "completed" || p.maximum.Load() > 4 {
		t.Fatal("new bounded job was not independently visible")
	}
}

func TestDiagnosticEpochDropsBlockedSDKReadAndKeepsSampler(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var first sync.Once
	p := &reportTestPeer{snapshotFn: func() embed.ConnectionSnapshot {
		first.Do(func() { close(entered); <-release })
		return reportRoster(2)
	}}
	d, o := epochReportOwner(t, p)
	accepted := make(chan bool, 1)
	go func() {
		sample, keep := d.sampleConnectionReport(o)
		accepted <- !sample.connected && keep
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("SDK read did not start")
	}
	updated := make(chan struct{})
	go func() { d.InterfaceUpdated(); close(updated) }()
	select {
	case <-updated:
	case <-time.After(time.Second):
		t.Fatal("network update waited on a blocked recorder")
	}
	unblock()
	select {
	case dropped := <-accepted:
		if !dropped {
			t.Fatal("old SDK result reached the stability timer or stopped sampling")
		}
	case <-time.After(time.Second):
		t.Fatal("late SDK result did not drain")
	}
	requireRetiredCaches(t)
	if sample, keep := d.sampleConnectionReport(o); !sample.connected || !keep {
		t.Fatal("fresh sample refused")
	}
	c, j := readEpochReport(t)
	if c.ConnectionUnknown || !c.ManagementConnected || len(c.Peers) != 2 || !j.Stale || p.snapshotCalls.Load() != 2 {
		t.Fatal("fresh connection refreshed unrelated diagnostics or created extra work")
	}
}

func TestDiagnosticEpochRejectsPublicationsDuringOverlappingUpdates(t *testing.T) {
	p := &reportTestPeer{snapshot: reportRoster(1)}
	d, o := epochReportOwner(t, p)
	o.diagMu.Lock()
	unlock := sync.OnceFunc(o.diagMu.Unlock)
	defer unlock()
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); d.InterfaceUpdated() }()
	}
	reportWait(t, func() bool { d.mu.RLock(); defer d.mu.RUnlock(); return d.reportUpdates == 2 })
	epoch, current := d.beginReport(o)
	sample := marshal(unknownDiagnostics(reportSelection{}, false))
	if !current || !d.publishDiagnosticReport(o, epoch, sample) {
		t.Fatal("handover retired the active sampler")
	}
	if sample, keep := d.sampleConnectionReport(o); sample.connected || !keep {
		t.Fatal("published an SDK result before interface reset completed")
	}
	if p.snapshotCalls.Load() != 0 || d.reportEpochReady(o, epoch) {
		t.Fatal("a sampler started a redundant SDK read or accepted stability during handover")
	}
	requireRetiredCaches(t)
	unlock()
	wg.Wait()
	if !d.publishDiagnosticReport(o, epoch, sample) {
		t.Fatal("late local read retired the sampler")
	}
	requireRetiredCaches(t)
	fresh, current := d.beginReport(o)
	if !current || fresh == epoch || d.reportEpochReady(o, epoch) || !d.reportEpochReady(o, fresh) || !d.publishDiagnosticReport(o, fresh, sample) {
		t.Fatal("fresh publication refused")
	}
	if _, j := readEpochReport(t); j.Stale {
		t.Fatal("handover fence was never released")
	}
}

func TestDiagnosticEpochControlStabilityRestartsBetweenTicks(t *testing.T) {
	d, o := epochReportOwner(t, &reportTestPeer{snapshot: reportRoster(1)})
	start := time.Unix(100, 0)
	var stable controlStability
	before, current := d.sampleConnectionReport(o)
	if !current || !before.connected || stable.observe(before, start) || stable.observe(before, start.Add(25*time.Second)) {
		t.Fatal("unexpected initial stability")
	}
	// Both adjacent sampler ticks see connected management and signal.
	// The update in between must not inherit the first network's 25 seconds.
	d.InterfaceUpdated()
	after, current := d.sampleConnectionReport(o)
	rebound := start.Add(30 * time.Second)
	if !current || !after.connected || after.epoch == before.epoch || stable.observe(after, rebound) ||
		stable.observe(after, rebound.Add(30*time.Second-time.Nanosecond)) ||
		!stable.observe(after, rebound.Add(30*time.Second)) {
		t.Fatal("stable session deadline crossed the handover")
	}
	if stable.observe(controlSample{}, rebound.Add(31*time.Second)) ||
		stable.observe(after, rebound.Add(32*time.Second)) {
		t.Fatal("disconnected interval retained earlier stability")
	}
}
