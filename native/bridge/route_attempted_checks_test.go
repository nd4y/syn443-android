package bridge

import (
	"context"
	"encoding/json"
	"net"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

func meshCheckFixture(t *testing.T, onDial func(int) error) (*routeRunner, routePlan, *int) {
	t.Helper()
	plan := routePlan{ID: "route-1", Outbound: "mesh", Checks: []routeCheck{
		{Method: "tcp", Target: "192.0.2.10:443"},
		{Method: "tcp", Target: "192.0.2.11:443"},
		{Method: "tcp", Target: "192.0.2.12:443"},
	}}
	calls := 0
	out := routeTestOutbound{dial: func(_ context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
		calls++
		if network != "tcp" || calls > len(plan.Checks) || dst.String() != plan.Checks[calls-1].Target {
			t.Fatal("unexpected, repeated or out-of-order probe")
		}
		if onDial != nil {
			if err := onDial(calls); err != nil {
				return nil, err
			}
		}
		a, b := net.Pipe()
		t.Cleanup(func() { _ = b.Close() })
		return a, nil
	}}
	r := newRouteRunner(context.Background(), func(string) (adapter.Outbound, bool) { return out, true })
	r.nodes = map[string]routeNode{"mesh": {ID: plan.ID, Kind: "netbird"}}
	return r, plan, &calls
}

func assertMeshPrefix(t *testing.T, result routeResult, want int) {
	t.Helper()
	raw, err := json.Marshal(result)
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(raw, &fields) != nil {
		t.Fatal("invalid route result")
	}
	value, present := fields["attemptedChecks"]
	var count int
	if result.AttemptedChecks != want || present != (want > 0) || present && (json.Unmarshal(value, &count) != nil || count != want) {
		t.Fatalf("unexpected attempted prefix %d, want %d", result.AttemptedChecks, want)
	}
	if strings.Contains(string(raw), "192.0.2.") || strings.Contains(string(raw), "mesh") {
		t.Fatal("route result exposed a target or outbound name")
	}
}

func TestNetBirdAttemptedChecksCountOnlyCompletedPrefix(t *testing.T) {
	for _, tc := range []struct {
		name       string
		fail, want int
	}{
		{"first_failed", 1, 1}, {"second_failed", 2, 2}, {"last_failed", 3, 3}, {"all_passed", 0, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, plan, calls := meshCheckFixture(t, func(step int) error {
				if step == tc.fail {
					return syscall.ECONNREFUSED
				}
				return nil
			})
			path := []string{plan.ID}
			if tc.fail == 2 {
				r.nodes["mesh"] = routeNode{ID: plan.ID, Kind: "netbird", Detour: "entry"}
				r.nodes["entry"] = routeNode{ID: "route-2", Kind: "vless"}
				path = append(path, "route-2")
			}
			got := r.runPlan(context.Background(), plan)
			if !got.Complete || got.OK != (tc.fail == 0) || !slices.Equal(got.Path, path) || *calls != tc.want ||
				tc.fail != 0 && got.Code != "dial_failed" || tc.fail == 0 && got.Code != "ok" {
				t.Fatal("route outcome, path or dial count changed")
			}
			assertMeshPrefix(t, got, tc.want)
			r.report = routeReport{Running: true, Results: []routeResult{got}}
			if strings.Contains(r.snapshot(), "attemptedChecks") {
				t.Fatal("published an in-flight prefix")
			}
			r.report.Running = false
			if !strings.Contains(r.snapshot(), "attemptedChecks") {
				t.Fatal("completed report lost its evidence")
			}
			r.limit = func() time.Duration { return 0 }
			if strings.Contains(r.snapshot(), "attemptedChecks") {
				t.Fatal("published an expired prefix")
			}
		})
	}
}

func TestNetBirdAttemptedChecksRequireCurrentConfirmedPath(t *testing.T) {
	for _, reason := range []string{"cancel", "expiry", "retired", "panic", "changed", "unconfirmed", "missing", "cycle"} {
		t.Run(reason, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var r *routeRunner
			var plan routePlan
			var calls *int
			r, plan, calls = meshCheckFixture(t, func(step int) error {
				if step == 1 {
					return nil
				}
				switch reason {
				case "cancel":
					cancel()
				case "expiry":
					r.limit = func() time.Duration { return 0 }
				case "retired":
					r.stop()
				case "panic":
					panic("synthetic probe panic")
				}
				return syscall.ECONNREFUSED
			})
			switch reason {
			case "changed", "unconfirmed":
				r.nodes["mesh"] = routeNode{ID: plan.ID, Kind: "netbird", Detour: "pool"}
				r.nodes["pool"] = routeNode{ID: "route-2", Kind: "urltest"}
				r.nodes["first"] = routeNode{ID: "route-3", Kind: "vless"}
				r.nodes["second"] = routeNode{ID: "route-4", Kind: "vless"}
				lookup := r.lookup
				r.lookup = func(tag string) (adapter.Outbound, bool) {
					if tag != "pool" {
						return lookup(tag)
					}
					return routeTestGroup{selected: func() string {
						if reason == "changed" && *calls == 2 {
							return "second"
						}
						return "first"
					}}, true
				}
			case "missing", "cycle":
				r.nodes["mesh"] = routeNode{ID: plan.ID, Kind: "netbird", Detour: "tail"}
				if reason == "cycle" {
					r.nodes["tail"] = routeNode{ID: "route-2", Kind: "vless", Detour: "mesh"}
				}
			}
			got := r.runPlan(ctx, plan)
			if *calls != 2 || got.OK {
				t.Fatal("probe did not stop at the second step")
			}
			if reason == "changed" && (got.Code != "path_changed" || got.Complete) ||
				reason == "unconfirmed" && (!got.Complete || len(got.Path) != 0) {
				t.Fatal("unexpected path classification")
			}
			assertMeshPrefix(t, got, 0)
		})
	}
}

func TestNetBirdAttemptedChecksStayOutOfOtherReports(t *testing.T) {
	for _, kind := range []string{"single", "wrong_id", "direct", "vless", "missing_owner"} {
		t.Run(kind, func(t *testing.T) {
			r, plan, calls := meshCheckFixture(t, nil)
			switch kind {
			case "single":
				plan.Checks = plan.Checks[:1]
			case "wrong_id":
				plan.ID = "route-2"
			case "missing_owner":
				r.ctx = nil
			default:
				r.nodes["mesh"] = routeNode{ID: plan.ID, Kind: kind}
			}
			got := r.runPlan(context.Background(), plan)
			if !got.OK || !got.Complete || *calls != len(plan.Checks) {
				t.Fatal("ordinary checks changed")
			}
			assertMeshPrefix(t, got, 0)
		})
	}
	p := checkPlanProgram(t, []routeCheck{{Method: "tcp", Target: "192.0.2.1:443"}}, []string{"l0"}, []routeCheckExpr{})
	r := checkPlanRunner(t, p, routeNode{ID: "route-1", Kind: "direct"}, func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		a, b := net.Pipe()
		t.Cleanup(func() { _ = b.Close() })
		return a, nil
	})
	result := r.runPlan(context.Background(), routePlan{ID: "route-1", Outbound: "owned", Profile: p.profile})
	if !result.Complete || !result.OK || result.CheckPlan == nil {
		t.Fatal("approved profile report changed")
	}
	assertMeshPrefix(t, result, 0)
}
