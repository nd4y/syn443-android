package bridge

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestStaticRouteCancellationOwnsOnlyItsRunningRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &routeRunner{busy: true, cancel: cancel, report: routeReport{Request: "mine", Running: true}}
	runtime := &Runtime{routes: r}
	if runtime.CancelStaticRouteRequest("") || runtime.CancelStaticRouteRequest("other") {
		t.Fatal("foreign cancellation")
	}
	r.assigned = &AssignedRouteCheck{}
	if runtime.CancelStaticRouteRequest("mine") {
		t.Fatal("assigned work cancelled")
	}
	r.assigned = nil
	r.report.Running = false
	if runtime.CancelStaticRouteRequest("mine") || r.report.Request != "mine" || ctx.Err() != nil {
		t.Fatal("completed receipt lost")
	}
	r.report.Running = true
	if !runtime.CancelStaticRouteRequest("mine") || ctx.Err() == nil || r.report.Request != "" ||
		runtime.CancelStaticRouteRequest("mine") {
		t.Fatal("expected one cancellation")
	}
}

func assignedFixture(t *testing.T, dial routeDial) *routeRunner {
	t.Helper()
	program := checkPlanProgram(t, []routeCheck{
		{Method: "tcp", Target: "192.0.2.1:443"},
		{Method: "tcp", Target: "192.0.2.2:443"},
	}, []string{"l0"}, []routeCheckExpr{checkPlanLeaf("l1")})
	r := checkPlanRunner(t, program, routeNode{ID: "route-1", Kind: "direct"}, dial)
	r.limit = func() time.Duration { return time.Minute }
	r.report = routeReport{Request: "ordinary-history", Results: []routeResult{{ID: "route-1", Code: "ok", OK: true, Complete: true}}}
	return r
}

func assignedHandle(t *testing.T, r *routeRunner) *AssignedRouteCheck {
	t.Helper()
	a := (&Runtime{routes: r}).NewAssignedRouteCheck("owned", "owned-profile", 1, bootMillis()+10_000)
	if a == nil {
		t.Fatal("approved profile did not produce a bounded handle")
	}
	return a
}

func assignedSuccess(context.Context, string, M.Socksaddr) (net.Conn, error) {
	client, peer := net.Pipe()
	_ = peer.Close()
	return client, nil
}

func assignedDrain(t *testing.T, r *routeRunner) {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) {
		r.mu.Lock()
		busy := r.busy
		r.mu.Unlock()
		if !busy {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("native worker did not drain")
}

func assignedView(t *testing.T, a *AssignedRouteCheck) assignedRouteReport {
	t.Helper()
	var value assignedRouteReport
	if json.Unmarshal([]byte(a.Status()), &value) != nil {
		t.Fatal("invalid closed diagnostic report")
	}
	return value
}

func TestAssignedRouteWholeApprovedProfileHasSeparateOneShotReport(t *testing.T) {
	var calls atomic.Int32
	r := assignedFixture(t, func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
		calls.Add(1)
		return assignedSuccess(ctx, network, dst)
	})
	ordinary := r.snapshot()
	a := assignedHandle(t, r)
	if view := assignedView(t, a); view.State != "ready" || len(view.Request) != 32 || calls.Load() != 0 {
		t.Fatal("passive read dispatched or exposed an invalid request")
	}
	if !a.Start() || a.Start() {
		t.Fatal("handle did not admit exactly one attempt")
	}
	assignedDrain(t, r)
	view := assignedView(t, a)
	if view.State != "completed" || view.CheckPlan == nil || view.CheckPlan.Outcome != checkTrue || len(view.CheckPlan.Leaves) != 2 || calls.Load() != 2 {
		t.Fatal("whole approved predicate was not evaluated")
	}
	if r.snapshot() != ordinary || strings.Contains(a.Status(), "192.0.2.") || strings.Contains(a.Status(), "route-1") || strings.Contains(a.Status(), "ordinary-history") {
		t.Fatal("diagnostic result changed health or leaked path/target/receipt")
	}
	a.Cancel()
	if assignedView(t, a).CheckPlan != nil || r.snapshot() != ordinary || a.Start() {
		t.Fatal("retired result remained current or mutated ordinary history")
	}
}

func TestAssignedRouteReferenceDeadlineAndRuntimeBoundariesDenyBeforeIO(t *testing.T) {
	var calls atomic.Int32
	r := assignedFixture(t, func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		calls.Add(1)
		return nil, errPrivatePath
	})
	now := bootMillis()
	for _, test := range []struct {
		tag, profile string
		revision     int64
		deadline     int64
	}{
		{"foreign", "owned-profile", 1, now + 1000},
		{"owned", "foreign", 1, now + 1000},
		{"owned", "owned-profile", 2, now + 1000},
		{"owned", "owned-profile", 0, now + 1000},
		{"owned", "owned-profile", 1, now},
		{"owned", "owned-profile", 1, -1},
		{"owned", "owned-profile", 1, now + 60_000},
		{"owned", "owned-profile", 1, math.MaxInt64},
	} {
		if r.newAssignedRouteCheck(test.tag, test.profile, test.revision, test.deadline) != nil {
			t.Fatal("unapproved reference or unbounded deadline admitted")
		}
	}
	r.limit = nil
	if r.newAssignedRouteCheck("owned", "owned-profile", 1, now+1000) != nil {
		t.Fatal("missing managed lease admitted")
	}
	r.limit = func() time.Duration { return time.Minute }
	r.nodes["mixed"] = routeNode{ID: "route-2", Kind: privateAdaptiveOutboundType}
	if r.newAssignedRouteCheck("owned", "owned-profile", 1, now+1000) != nil {
		t.Fatal("mixed adaptive configuration admitted")
	}
	delete(r.nodes, "mixed")
	r.selectors = map[string]map[string]bool{"selector": {"owned": true}}
	if r.newAssignedRouteCheck("owned", "owned-profile", 1, now+1000) != nil || calls.Load() != 0 {
		t.Fatal("selector configuration acquired diagnostic I/O")
	}
}

func TestAssignedRoutePreparedHandleCannotSurviveOwnerChange(t *testing.T) {
	for _, transition := range []string{"cancel", "network", "runtime"} {
		t.Run(transition, func(t *testing.T) {
			var calls atomic.Int32
			r := assignedFixture(t, func(context.Context, string, M.Socksaddr) (net.Conn, error) {
				calls.Add(1)
				return nil, errPrivatePath
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.ctx = ctx
			a := assignedHandle(t, r)
			switch transition {
			case "cancel":
				a.Cancel()
			case "network":
				r.networkChanged()
			case "runtime":
				(&Runtime{routes: r, cancel: cancel}).Cancel()
			}
			if a.Start() || assignedView(t, a).State != "cancelled" || calls.Load() != 0 {
				t.Fatal("same raw route resurrected an old owner")
			}
		})
	}
}

func TestAssignedRouteCancelledBlockedWorkerRetainsSharedSlotUntilExit(t *testing.T) {
	for _, transition := range []string{"cancel", "network", "runtime"} {
		t.Run(transition, func(t *testing.T) { assignedBlockedOwner(t, transition) })
	}
}

func assignedBlockedOwner(t *testing.T, transition string) {
	t.Helper()
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	r := assignedFixture(t, func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release // Deliberately uncooperative adapter.
		}
		return assignedSuccess(ctx, network, dst)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.ctx = ctx
	a := assignedHandle(t, r)
	ordinary := r.snapshot()
	if !a.Start() {
		t.Fatal("first owner not admitted")
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("probe did not enter synthetic adapter")
	}
	switch transition {
	case "cancel":
		a.Cancel()
	case "network":
		r.networkChanged()
		ordinary = r.snapshot()
	case "runtime":
		(&Runtime{routes: r, cancel: cancel}).Cancel()
		ordinary = r.snapshot()
	}
	other := r.newAssignedRouteCheck("owned", "owned-profile", 1, bootMillis()+10_000)
	request, _ := json.Marshal(routeRequest{Request: "ordinary-next", Routes: []routePlan{a.plan}})
	if other != nil && other.Start() || r.start(string(request)) || r.snapshot() != ordinary || assignedView(t, a).CheckPlan != nil {
		close(release)
		t.Fatal("cancelled blocked work released the slot or changed ordinary health")
	}
	close(release)
	assignedDrain(t, r)
	if assignedView(t, a).State != "cancelled" || assignedView(t, a).CheckPlan != nil || calls.Load() != 1 || other != nil && other.Start() {
		t.Fatal("late work published or an unavailable handle retried")
	}
	if transition == "runtime" {
		if other != nil || r.start(string(request)) {
			t.Fatal("retired runtime admitted another owner")
		}
		return
	}
	if !r.start(string(request)) {
		t.Fatal("drained native worker did not release ordinary admission")
	}
	assignedDrain(t, r)
}

func TestAssignedRouteLateCancelAndOrdinaryCancelCannotRevokeAnotherHandle(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	r := assignedFixture(t, func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
		if calls.Add(1) == 3 {
			close(entered)
			<-release
		}
		return assignedSuccess(ctx, network, dst)
	})
	old := assignedHandle(t, r)
	if !old.Start() {
		t.Fatal("first request refused")
	}
	assignedDrain(t, r)
	current := assignedHandle(t, r)
	if !current.Start() {
		t.Fatal("second request refused")
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("second owner did not enter")
	}
	old.Cancel()
	(&Runtime{routes: r}).CancelRouteChecks()
	if !current.current() || assignedView(t, current).State != "running" {
		close(release)
		t.Fatal("another cancellation revoked current owner")
	}
	close(release)
	assignedDrain(t, r)
	if assignedView(t, current).State != "completed" || calls.Load() != 4 {
		t.Fatal("late cancellation changed the new result")
	}
}

func TestAssignedRouteDeadlineCannotBeRenewedByReadbackOrStart(t *testing.T) {
	r := assignedFixture(t, assignedSuccess)
	a := r.newAssignedRouteCheck("owned", "owned-profile", 1, bootMillis()+10)
	if a == nil {
		t.Fatal("short lease refused")
	}
	time.Sleep(20 * time.Millisecond)
	if a.Start() || assignedView(t, a).State != "cancelled" || a.current() {
		t.Fatal("expired handle acquired a renewed budget")
	}
}

func TestAssignedRouteBusyOrdinaryOwnerCannotBeCancelledByRefusedDiagnostic(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	r := assignedFixture(t, func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return assignedSuccess(ctx, network, dst)
	})
	request, _ := json.Marshal(routeRequest{Request: "ordinary-active", Routes: []routePlan{r.profilePlans["owned"]}})
	if !r.start(string(request)) {
		t.Fatal("ordinary owner refused")
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("ordinary owner did not enter")
	}
	a := assignedHandle(t, r)
	ordinary := r.snapshot()
	if a.Start() || assignedView(t, a).State != "unavailable" {
		close(release)
		t.Fatal("diagnostic displaced the ordinary owner")
	}
	a.Cancel()
	if r.snapshot() != ordinary {
		close(release)
		t.Fatal("refused handle changed ordinary report")
	}
	close(release)
	assignedDrain(t, r)
	var report routeReport
	if json.Unmarshal([]byte(r.snapshot()), &report) != nil || len(report.Results) != 1 || !report.Results[0].OK || calls.Load() != 2 {
		t.Fatal("refused diagnostic cancelled ordinary I/O")
	}
}

func TestAssignedRouteExpiredNativeBudgetCannotClaimCompletedProfile(t *testing.T) {
	var calls atomic.Int32
	r := assignedFixture(t, func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		calls.Add(1)
		return nil, errPrivatePath
	})
	a := assignedHandle(t, r)
	// The engine lease may shorten after the caller obtained its handle. The
	// original handle deadline is not the only budget and cannot extend it.
	r.limit = func() time.Duration { return time.Nanosecond }
	if !a.Start() {
		t.Fatal("short native budget did not enter bounded admission")
	}
	assignedDrain(t, r)
	if view := assignedView(t, a); view.State != "cancelled" || view.CheckPlan != nil || calls.Load() != 0 {
		t.Fatal("no executed profile was advertised as a completed diagnosis")
	}
}
