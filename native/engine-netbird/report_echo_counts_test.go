package netbird

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/netbirdio/netbird/client/embed"
)

func TestReportEchoCountsFollowExplicitBatchesAcrossPages(t *testing.T) {
	const total = 2*1024 + 1
	p := &reportTestPeer{snapshot: reportRoster(total)}
	states := make(map[string]string, total)
	for i := range p.snapshot.Peers {
		// Keep the synthetic roster in SDK address order across both cursors.
		ip := fmt.Sprintf("2001:db8::%04x", i+1)
		p.snapshot.Peers[i].IP = ip
		switch {
		case i < 768 || i >= 1024 && i < 1040:
			states[ip] = "reply"
		case i >= 1008 && i < 1024:
			states[ip] = "not_sent"
		default:
			states[ip] = "no_reply"
		}
	}
	silent := errors.New("synthetic no reply")
	p.probeFn = func(_ context.Context, ip string) (time.Duration, error) {
		switch states[ip] {
		case "reply":
			return time.Millisecond, nil
		case "no_reply":
			return 0, silent
		default:
			return 0, embed.ErrProbeNotSent
		}
	}
	o := reportOwner(t, p)
	for batch, want := range []reportEchoCounts{
		{Replies: 768, NoReply: 240},
		{Replies: 16, NoReply: 1008},
		{Replies: 0, NoReply: 1},
	} {
		StartDiagnostics()
		reportWait(t, func() bool {
			o.diagMu.Lock()
			defer o.diagMu.Unlock()
			return !o.diagBusy
		})
		start := batch * 1024
		retained := min(1024, total-start)
		checked := want.Replies + want.NoReply
		coverage := reportCoverage{total, retained, checked, total - checked, total - retained}
		first := reportRead(t, o)
		if first.EchoCounts == nil || *first.EchoCounts != want ||
			first.View.Start != start || first.View.Page != 0 || first.View.Request != "" ||
			first.View.Retained != retained || first.View.Pages != (retained+15)/16 {
			t.Fatal("explicit continuation inherited a page or used the wrong window")
		}
		for page := 0; page < first.View.Pages; page++ {
			request := fmt.Sprintf("echo-%d-%d", batch, page)
			if !RequestView(reportViewRequest("diagnostics", page, request)) {
				t.Fatal("diagnostic page rejected")
			}
			r := reportRead(t, o)
			if r.State != "partial" || r.Stale || r.MetadataUnknown || r.HasMore != (batch < 2) ||
				r.Coverage != coverage || r.EchoCounts == nil || *r.EchoCounts != want ||
				r.View.Request != request || r.View.Page != page || r.View.Start != start ||
				!r.Started.Equal(first.Started) || !r.Finished.Equal(first.Finished) {
				t.Fatalf("wrong job totals in batch %d page %d", batch, page)
			}
			for j, row := range r.Results {
				ip := p.snapshot.Peers[start+page*16+j].IP
				if row.IP != ip || row.State != states[ip] {
					t.Fatal("page lost the outcome for a captured target")
				}
			}
		}
		// The fixture only remembers 2048 target strings. The atomic call
		// counters and the final one-row page also cover the last target.
		if p.snapshotCalls.Load() != int32(batch+1) || p.probeCalls.Load() != int32(start+retained) ||
			p.active.Load() != 0 || p.maximum.Load() > 4 {
			t.Fatal("paging repeated SDK work or exceeded the worker bound")
		}
	}
}

func echoFixtureJob(p *reportTestPeer, replies int) DiagnosticJob {
	when := time.Unix(1_800_000_000, 0).UTC()
	n := len(p.snapshot.Peers)
	job := DiagnosticJob{State: "completed", Started: when, Finished: when, total: n, planned: n}
	for i, peer := range p.snapshot.Peers {
		state := "no_reply"
		if i < replies {
			state = "reply"
		}
		job.Results = append(job.Results, ProbeResult{IP: peer.IP, IPValid: true, State: state})
	}
	return job
}

func echoFixtureReport(t *testing.T, o *Outbound, job DiagnosticJob) diagnosticReport {
	t.Helper()
	o.diagMu.Lock()
	o.job = job
	o.diagMu.Unlock()
	return reportRead(t, o)
}

func TestReportEchoCountsRequireFreshFinishedJob(t *testing.T) {
	p := &reportTestPeer{snapshot: reportRoster(2)}
	o := reportOwner(t, p)
	fresh := echoFixtureJob(p, 1)
	r := echoFixtureReport(t, o, fresh)
	if r.State != "completed" || r.EchoCounts == nil || *r.EchoCounts != (reportEchoCounts{Replies: 1, NoReply: 1}) {
		t.Fatal("completed job with equal start and finish lost its counts")
	}
	absent := func(r diagnosticReport) {
		t.Helper()
		if r.EchoCounts != nil {
			t.Fatal("ineligible observation published counts")
		}
		// Use a matching split so the state or time must cause rejection.
		r.EchoCounts = &reportEchoCounts{Replies: r.Coverage.Checked / 2, NoReply: r.Coverage.Checked / 2}
		if validDiagnosticReport(r) {
			t.Fatal("ineligible observation accepted injected counts")
		}
	}
	o.InterfaceUpdated()
	reportWait(t, func() bool {
		o.mu.RLock()
		defer o.mu.RUnlock()
		return !o.directNotifierRunning
	})
	stale := reportRead(t, o)
	if !stale.Stale {
		t.Fatal("handover retained a current observation")
	}
	absent(stale)
	for _, state := range []string{"preparing", "running", "cancelled", "unavailable", "stale", "no_peers"} {
		job := fresh
		job.State = state
		absent(echoFixtureReport(t, o, job))
	}
	for _, edit := range []func(*DiagnosticJob){
		func(j *DiagnosticJob) { j.unknown = true },
		func(j *DiagnosticJob) { j.Started = time.Time{} },
		func(j *DiagnosticJob) { j.Started = time.Unix(0, 0).UTC() },
		func(j *DiagnosticJob) { j.Finished = time.Time{} },
		func(j *DiagnosticJob) { j.Finished = j.Started.Add(-time.Millisecond) },
		func(j *DiagnosticJob) { j.Finished = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
	} {
		job := fresh
		edit(&job)
		absent(echoFixtureReport(t, o, job))
	}
	empty := DiagnosticJob{State: "partial", Started: fresh.Started, Finished: fresh.Finished}
	absent(echoFixtureReport(t, o, empty))
	unplanned := empty
	unplanned.total = 1
	unplanned.Results = []ProbeResult{{State: "invalid_target"}}
	absent(echoFixtureReport(t, o, unplanned))
	partial := echoFixtureJob(p, 0)
	partial.State = "partial"
	partial.Results[0].State, partial.Results[1].State = "not_sent", "cancelled"
	r = echoFixtureReport(t, o, partial)
	if r.Coverage.Checked != 0 || r.Coverage.Planned != 2 || r.EchoCounts == nil || *r.EchoCounts != (reportEchoCounts{}) {
		t.Fatal("planned but unprobed targets must have explicit zero counts")
	}
}

func TestReportEchoCountsRejectContradictoryOrMalformedTotals(t *testing.T) {
	p := &reportTestPeer{snapshot: reportRoster(17)}
	o := reportOwner(t, p)
	r := echoFixtureReport(t, o, echoFixtureJob(p, 4))
	if r.EchoCounts == nil || r.EchoCounts.Replies != 4 || r.EchoCounts.NoReply != 13 || len(r.Results) != 16 {
		t.Fatal("expected one no-reply outcome beyond the first page")
	}
	unknown := r
	unknown.MetadataUnknown = true
	if validDiagnosticReport(unknown) {
		t.Fatal("counts accepted without known coverage")
	}
	for _, counts := range []reportEchoCounts{
		{Replies: 3, NoReply: 14}, // Too few replies for the visible page.
		{Replies: 6, NoReply: 11}, // Too few no-reply outcomes for the page.
		{Replies: 4, NoReply: 12}, {Replies: 5, NoReply: 13},
		{Replies: -1, NoReply: 18}, {Replies: 18, NoReply: -1},
		{Replies: math.MaxInt, NoReply: math.MaxInt},
		{Replies: math.MinInt, NoReply: math.MinInt + 17},
	} {
		bad := r
		bad.EchoCounts = &counts
		if validDiagnosticReport(bad) {
			t.Fatal("invalid diagnostic totals accepted")
		}
	}
	var fields map[string]json.RawMessage
	var wire map[string]int
	if json.Unmarshal([]byte(o.diagnosticsSnapshot()), &fields) != nil ||
		json.Unmarshal(fields["echo_counts"], &wire) != nil || len(wire) != 2 || wire["replies"] != 4 || wire["no_reply"] != 13 {
		t.Fatal("incorrect diagnostic counts in the wire report")
	}
	delete(fields, "echo_counts")
	var legacy diagnosticReport
	if !decodeReport(marshal(fields), &legacy) || !validDiagnosticReport(legacy) || legacy.EchoCounts != nil {
		t.Fatal("legacy report without totals rejected")
	}
	for _, raw := range []string{
		`null`, `{}`, `{"replies":4}`, `{"no_reply":13}`,
		`{"replies":"4","no_reply":13}`, `{"replies":4.0,"no_reply":13}`,
		`{"replies":4,"replies":4,"no_reply":13}`, `{"replies":4,"no_reply":13,"extra":0}`,
		`{"replies":9223372036854775808,"no_reply":13}`,
	} {
		fields["echo_counts"] = json.RawMessage(raw)
		var decoded diagnosticReport
		if decodeReport(marshal(fields), &decoded) {
			t.Fatal("malformed diagnostic counts decoded")
		}
	}
	// Either count can occupy the entire retained window, even at the
	// largest representable roster size. Omitted rows add no evidence.
	window := &reportTestPeer{snapshot: reportRoster(1024)}
	for _, replies := range []int{0, 1024} {
		job := echoFixtureJob(window, replies)
		job.State, job.total, job.start = "partial", reportMaximumTotal, reportMaximumTotal-1024
		tail := echoFixtureReport(t, o, job)
		if tail.EchoCounts == nil || tail.EchoCounts.Replies != replies || tail.EchoCounts.NoReply != 1024-replies {
			t.Fatal("maximum retained outcome count lost")
		}
	}
}
