package netbird

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDiagnosticDeadlineIncludesRosterAndFreezesHungPeerReport(t *testing.T) {
	probeDeadline := make(chan time.Time, 1)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	p := &reportTestPeer{snapshot: reportRoster(1), probeFn: func(ctx context.Context, _ string) (time.Duration, error) {
		limit, _ := ctx.Deadline()
		probeDeadline <- limit
		<-release // Model an SDK that ignores cancellation and later returns success.
		return time.Millisecond, nil
	}}
	o := reportOwner(t, p)
	defer unblock()
	const limit = 500 * time.Millisecond
	startDiagnosticJob(nil, limit, 2*time.Second)
	select {
	case deadline := <-probeDeadline:
		o.diagMu.Lock()
		elapsed := deadline.Sub(o.job.Started)
		o.diagMu.Unlock()
		if elapsed != limit {
			t.Fatal("probe deadline did not include roster time", elapsed)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("probe did not start")
	}
	reportWait(t, func() bool { return reportRead(t, o).State == "partial" })
	ended := reportRead(t, o)
	if ended.JobID != "" || ended.Finished.IsZero() || ended.Coverage.Checked != 0 || ended.Coverage.Unprobed != 1 || ended.Results[0].State != "cancelled" {
		t.Fatal("incomplete evidence was presented as a live or successful probe")
	}
	StartDiagnostics()
	if p.snapshotCalls.Load() != 1 || p.probeCalls.Load() != 1 {
		t.Fatal("replacement admitted while original SDK call was outstanding")
	}
	unblock()
	reportWait(t, func() bool { o.diagMu.Lock(); defer o.diagMu.Unlock(); return !o.diagBusy })
	final := reportRead(t, o)
	if final.State != ended.State || !final.Finished.Equal(ended.Finished) || final.Results[0] != ended.Results[0] || final.Coverage != ended.Coverage {
		t.Fatal("late SDK success rewrote the terminal report")
	}
}

func TestDiagnosticPeerTimeoutCannotPublishLateSDKSuccess(t *testing.T) {
	p := &reportTestPeer{snapshot: reportRoster(1), probeFn: func(ctx context.Context, _ string) (time.Duration, error) {
		<-ctx.Done()
		return 9 * time.Millisecond, nil
	}}
	o := reportOwner(t, p)
	startDiagnosticJob(nil, 3*time.Second, 20*time.Millisecond)
	reportWait(t, func() bool { o.diagMu.Lock(); defer o.diagMu.Unlock(); return !o.diagBusy })
	report := reportRead(t, o)
	if report.State != "completed" || report.Coverage.Checked != 1 || report.Results[0].State != "no_reply" || report.Results[0].RTTMillis != 0 {
		t.Fatal("expired peer response changed reachability or latency", report)
	}
}

func TestDiagnosticPeerReplyCannotOutliveLease(t *testing.T) {
	checkRetiredPeerResult(t, false)
}

func TestDiagnosticPeerFailureCannotOutliveOwner(t *testing.T) {
	checkRetiredPeerResult(t, true)
}

// Hold all four workers in the SDK. Only the first call returns when authority
// changes. Its result must cancel the remaining work before a fifth dial.
func checkRetiredPeerResult(t *testing.T, replace bool) {
	t.Helper()
	var granted atomic.Bool
	granted.Store(true)
	previous := DiagnosticsAllowed
	DiagnosticsAllowed = granted.Load
	t.Cleanup(func() { DiagnosticsAllowed = previous })
	first, others := make(chan struct{}), make(chan struct{})
	releaseFirst := sync.OnceFunc(func() { close(first) })
	releaseOthers := sync.OnceFunc(func() { close(others) })
	defer releaseFirst()
	defer releaseOthers()
	p := &reportTestPeer{snapshot: reportRoster(5)}
	sibling := make(chan context.Context, 1)
	p.probeFn = func(ctx context.Context, ip string) (time.Duration, error) {
		if ip == p.snapshot.Peers[0].IP {
			<-first
			if replace {
				return 0, context.DeadlineExceeded // A late no_reply is evidence too.
			}
		} else {
			if ip == p.snapshot.Peers[1].IP {
				sibling <- ctx
			}
			<-others
		}
		return 9 * time.Millisecond, nil
	}
	o := reportOwner(t, p)
	StartDiagnostics()
	reportWait(t, func() bool { return p.active.Load() == 4 && len(sibling) == 1 })
	waiting := <-sibling
	initial := reportRead(t, o)
	if !validDiagnosticID(initial.JobID) || initial.State != "running" || initial.Coverage.Planned != 5 {
		t.Fatal("missing active peer fixture")
	}
	var replacement *Outbound
	other := &reportTestPeer{snapshot: reportRoster(1)}
	if replace {
		replacement = reportOwner(t, other)
	} else {
		granted.Store(false)
	}
	releaseFirst()
	reportWait(t, func() bool { return reportRead(t, o).State == "cancelled" })
	frozen := reportRead(t, o)
	if !frozen.Stale || frozen.JobID != "" || frozen.HasMore || frozen.Finished.IsZero() ||
		frozen.Coverage.Checked != 0 || frozen.Coverage.Unprobed != 5 || len(frozen.Results) != 5 || frozen.EchoCounts != nil {
		t.Fatal("retired evidence remained live or counted a peer")
	}
	for _, row := range frozen.Results {
		if row.State != "cancelled" || row.RTTMillis != 0 {
			t.Fatal("retired call published a result")
		}
	}
	o.diagMu.Lock()
	busy := o.diagBusy
	o.diagMu.Unlock()
	if !busy || waiting.Err() != context.Canceled || p.active.Load() != 3 || p.probeCalls.Load() != 4 {
		t.Fatal("retirement failed to cancel siblings, released an occupied slot or dispatched another peer")
	}
	if !replace {
		granted.Store(true)
		if RequestDiagnostics() {
			t.Fatal("new job admitted before the old workers drained")
		}
	}
	releaseOthers()
	reportWait(t, func() bool { o.diagMu.Lock(); defer o.diagMu.Unlock(); return !o.diagBusy })
	if marshal(reportRead(t, o)) != marshal(frozen) || p.probeCalls.Load() != 4 || p.snapshotCalls.Load() != 1 {
		t.Fatal("late workers rewrote the frozen report")
	}
	if replace {
		requireUntouchedDiagnostic(t, replacement, other)
		requireNewDiagnostic(t, replacement, other, 1)
		return
	}
	StartDiagnostics()
	reportWait(t, func() bool { o.diagMu.Lock(); defer o.diagMu.Unlock(); return !o.diagBusy })
	if fresh := reportRead(t, o); fresh.Stale || fresh.State != "completed" || fresh.Coverage.Checked != 5 ||
		p.probeCalls.Load() != 9 || p.snapshotCalls.Load() != 2 {
		t.Fatal("fresh lease did not admit exactly one new full scan")
	}
}

func TestDiagnosticTerminalCallbacksCannotAdvanceRetiredCursor(t *testing.T) {
	// Drive the actual deadline and post-scan callbacks under the job lock.
	// One answer was already accepted before the ownership boundary.
	p := &reportTestPeer{snapshot: reportRoster(2)}
	o := reportOwner(t, p)
	o.diagMu.Lock()
	defer o.diagMu.Unlock()
	seed := func() {
		o.job = DiagnosticJob{id: "current", State: "running", total: 2, planned: 2, Started: time.Now(),
			Results: []ProbeResult{
				{IP: p.snapshot.Peers[0].IP, IPValid: true, State: "reply", RTTMillis: 7},
				{IP: p.snapshot.Peers[1].IP, IPValid: true, State: "queued"},
			}}
	}
	seed()
	epoch := o.diagEpoch
	o.diagEpoch++
	o.interruptRunningDiagnostic("previous", epoch, context.DeadlineExceeded)
	o.finishScannedPeers("previous", epoch, "connected")
	if o.job.Stale || o.job.State != "running" || !o.job.Finished.IsZero() || o.job.Results[1].State != "queued" {
		t.Fatal("an old callback retired the replacement job")
	}
	for _, deadline := range []bool{true, false} {
		seed()
		if deadline {
			o.interruptRunningDiagnostic("current", epoch, context.DeadlineExceeded)
		} else {
			o.job.tailPending = true
			o.job.Results[1].State = "not_sent"
			o.finishScannedPeers("current", epoch, "connected")
		}
		if !o.job.Stale || o.job.State != "cancelled" || o.job.Finished.IsZero() || o.job.nextAfter != "" ||
			o.job.service != "" || o.job.Results[0].State != "reply" || o.job.Results[0].RTTMillis != 7 {
			t.Fatal("retired callback moved the cursor or lost an earlier result")
		}
	}
	seed()
	o.interruptRunningDiagnostic("current", o.diagEpoch, context.Canceled)
	if o.job.State != "cancelled" || o.job.Stale || o.job.nextAfter != "" || o.job.Results[1].State != "cancelled" {
		t.Fatal("manual cancellation changed ownership or advanced the cursor")
	}
	seed()
	o.interruptRunningDiagnostic("current", o.diagEpoch, context.DeadlineExceeded)
	if o.job.State != "partial" || o.job.Stale || o.job.nextAfter != p.snapshot.Peers[0].IP {
		t.Fatal("current deadline lost the continuation cursor")
	}
	finished := o.job.Finished
	o.interruptRunningDiagnostic("current", epoch, context.Canceled)
	o.finishScannedPeers("current", epoch, "connected")
	if !o.job.Finished.Equal(finished) || o.job.Stale || o.job.State != "partial" || o.job.nextAfter != p.snapshot.Peers[0].IP {
		t.Fatal("late callback rewrote a terminal report")
	}
	seed()
	o.job.Results[1].State = "no_reply"
	o.finishScannedPeers("current", o.diagEpoch, "")
	finished = o.job.Finished
	o.interruptRunningDiagnostic("current", epoch, context.DeadlineExceeded)
	o.finishScannedPeers("current", epoch, "connected")
	if finished.IsZero() || !o.job.Finished.Equal(finished) || o.job.Stale || o.job.State != "completed" || o.job.service != "" {
		t.Fatal("late callback changed a completed scan")
	}
}
