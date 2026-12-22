package bridge

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	M "github.com/sagernet/sing/common/metadata"
)

func TestNativeSelectionPlanRejectsWrongMemberIdentityAndMutablePath(t *testing.T) {
	runner := newRouteRunner(context.Background(), nil)
	runner.nodes = map[string]routeNode{
		"primary": {ID: "route-1", Kind: "http"},
		"reserve": {ID: "route-2", Kind: "socks"},
	}
	runner.selectors = map[string]map[string]bool{"group": {"primary": true, "reserve": true}}
	for _, fixture := range []struct {
		selector, memberID, memberTag, memberKind string
	}{
		{"unknown", "route-2", "reserve", "socks"},
		{"group", "route-3", "reserve", "socks"},
		{"group", "route-2", "primary", "socks"},
		{"group", "route-2", "reserve", "urltest"},
	} {
		runner.nodes["reserve"] = routeNode{ID: "route-2", Kind: fixture.memberKind}
		checks := []routeCheck{{Method: "tcp", Target: "127.0.0.1:12345"}}
		raw, err := json.Marshal(routeSelectionPlan{Selector: fixture.selector, Paths: []routePlan{
			{ID: "route-1", Outbound: "primary", Checks: checks},
			{ID: fixture.memberID, Outbound: fixture.memberTag, Checks: checks},
		}})
		if err != nil || runner.configureSelection(string(raw)) || runner.selectionGroup != "" {
			t.Fatal("invalid plan changed native selection authority", err)
		}
	}
}

func TestNativeSelectorRequiresIndependentProofOnEveryMember(t *testing.T) {
	status := routeCheck{Method: "https_status", HTTPMethod: "GET", ExpectedStatus: 200, Target: "https://service.example.invalid/"}
	proof := routeCheck{Method: "https_204", Target: "https://service.example.invalid/empty"}
	runner := newRouteRunner(context.Background(), nil)
	runner.nodes = map[string]routeNode{
		"primary": {ID: "route-1", Kind: "http"},
		"reserve": {ID: "route-2", Kind: "socks"},
	}
	runner.selectors = map[string]map[string]bool{"group": {"primary": true, "reserve": true}}
	selection := routeSelectionPlan{Selector: "group", Paths: []routePlan{
		{ID: "route-1", Outbound: "primary", Checks: []routeCheck{status, proof}},
		{ID: "route-2", Outbound: "reserve", Checks: []routeCheck{status, proof}},
	}}
	for i := range selection.Paths {
		selection.Paths[i].Checks = []routeCheck{status}
		if !validRouteRequest(routeRequest{Request: "diagnostic", Routes: selection.Paths}) {
			t.Fatal("diagnostic status probe unavailable")
		}
		if runner.configureSelection(string(privateAdaptiveMarshal(t, selection))) || runner.selectionGroup != "" {
			t.Fatal("member borrowed evidence from another route")
		}
		selection.Paths[i].Checks = []routeCheck{status, proof}
	}
	if !runner.configureSelection(string(privateAdaptiveMarshal(t, selection))) {
		t.Fatal("selector lost independent evidence")
	}
}

type selectorWithStaleStatus struct {
	adapter.Outbound
	sampled string
}

func (s selectorWithStaleStatus) Now() string { return s.sampled }

func TestRouteProbeUsesActualTCPSelectionInsteadOfStableStaleStatus(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(target.Close)
	address := target.Listener.Addr().String()
	primary := httpWire(t, "127.0.0.1:1", "", "") // Refuses this target without forwarding.
	reserve := httpWire(t, address, "", "")
	for _, kind := range []string{"selector", "urltest"} {
		t.Run(kind, func(t *testing.T) {
			config := map[string]any{"type": kind, "tag": "group", "outbounds": []string{"primary", "reserve"}}
			if kind == "selector" {
				config["default"] = "reserve"
			} else {
				config["url"] = target.URL
			}
			box := wireBox(t, primary.node("http", "primary"), reserve.node("http", "reserve"), config)
			for _, tc := range []struct {
				name, sampled, expectedCode string
			}{
				{name: "matched", sampled: "reserve", expectedCode: "ok"},
				{name: "stale", sampled: "primary", expectedCode: "path_changed"},
				{name: "unobserved", sampled: "reserve", expectedCode: "probe_unavailable"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					runner := newRouteRunner(context.Background(), func(tag string) (adapter.Outbound, bool) {
						node, ok := box.Outbound().Outbound(tag)
						if ok && tag == "group" {
							if tc.name == "unobserved" {
								node = routeTestOutbound{dial: routeTestDial}
							}
							return selectorWithStaleStatus{Outbound: node, sampled: tc.sampled}, true
						}
						return node, ok
					})
					runner.nodes = map[string]routeNode{
						"primary": {ID: "route-1", Kind: "http"},
						"reserve": {ID: "route-2", Kind: "http"},
						"group":   {ID: "route-3", Kind: kind},
					}
					result := runner.runPlan(context.Background(), routePlan{ID: "route-3", Outbound: "group",
						Checks: []routeCheck{{Method: "tcp", Target: address}}})
					if result.Code != tc.expectedCode {
						t.Fatalf("unexpected diagnostic status: %s", result.Code)
					}
					if tc.expectedCode == "ok" {
						if !result.OK || !result.Complete || len(result.Path) != 2 || result.Path[1] != "route-2" {
							t.Fatal("probe lost its actual TCP member")
						}
					} else if result.OK || result.Complete || len(result.Path) != 0 {
						t.Fatal("stale group status was used as path evidence")
					}
				})
			}
		})
	}
}

func TestVerifiedSelectorSwitchKeepsExistingTrafficAndRejectsStaleProof(t *testing.T) {
	target := listenWire(t, func(conn net.Conn) { _, _ = io.Copy(conn, conn) })
	address := target.listener.Addr().String()
	primary := httpWire(t, address, "", "")
	reserve := httpWire(t, address, "", "")
	box := wireBox(t, primary.node("http", "primary"), reserve.node("http", "reserve"),
		map[string]any{"type": "selector", "tag": "group", "default": "primary",
			"outbounds": []string{"primary", "reserve"}, "interrupt_exist_connections": false})
	lookup := func(tag string) (adapter.Outbound, bool) { return box.Outbound().Outbound(tag) }
	runner := newRouteRunner(context.Background(), lookup)
	t.Cleanup(runner.stop)
	runner.nodes = map[string]routeNode{
		"primary": {ID: "route-1", Kind: "http"},
		"reserve": {ID: "route-2", Kind: "http"},
		"group":   {ID: "route-3", Kind: "selector"},
	}
	runner.selectors = map[string]map[string]bool{
		"group": {"primary": true, "reserve": true}, "other-group": {"primary": true, "reserve": true},
	}
	checks := []routeCheck{{Method: "tcp", Target: address}}
	approved := routeSelectionPlan{Selector: "group", Paths: []routePlan{
		{ID: "route-1", Outbound: "primary", Checks: checks},
		{ID: "route-2", Outbound: "reserve", Checks: checks},
	}}
	raw, err := json.Marshal(approved)
	if err != nil || !runner.configureSelection(string(raw)) {
		t.Fatal("authorized route checks were not installed", err)
	}
	group, ok := lookup("group")
	if !ok {
		t.Fatal("configured selector missing")
	}
	selectable := group.(interface{ Now() string })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	open := func() net.Conn {
		t.Helper()
		flow, err := group.DialContext(interrupt.ContextWithIsExternalConnection(ctx), "tcp", M.ParseSocksaddr(address))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = flow.Close() })
		if err := flow.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return flow
	}
	send := func(flow net.Conn, value string) {
		t.Helper()
		if n, err := io.WriteString(flow, value); err != nil || n != len(value) {
			t.Fatalf("incomplete TCP write for %q: %d bytes, %v", value, n, err)
		}
	}
	receive := func(flow net.Conn, value string) {
		t.Helper()
		read := make([]byte, len(value))
		if _, err := io.ReadFull(flow, read); err != nil || string(read) != value {
			t.Fatalf("missing TCP echo for %q: %v", value, err)
		}
	}
	echo := func(flow net.Conn, value string) {
		t.Helper()
		send(flow, value)
		receive(flow, value)
	}
	var wantPrimary, wantReserve int32
	account := func(member string, count int32) {
		t.Helper()
		switch member {
		case "primary":
			wantPrimary += count
		case "reserve":
			wantReserve += count
		default:
			t.Fatal("unexpected TCP member")
		}
		// httpWire acknowledges CONNECT before dialing the echo target.
		// A bare probe can finish before the target's Accept returns.
		deadline := time.Now().Add(time.Second)
		for target.calls.Load() < wantPrimary+wantReserve && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if primary.calls.Load() != wantPrimary || reserve.calls.Load() != wantReserve || target.calls.Load() != wantPrimary+wantReserve {
			t.Fatalf("TCP connections primary %d/%d, reserve %d/%d, target %d/%d",
				primary.calls.Load(), wantPrimary, reserve.calls.Load(), wantReserve, target.calls.Load(), wantPrimary+wantReserve)
		}
	}
	original := open()
	echo(original, "first")
	account("primary", 1)
	if runner.selectVerified("before-probe", "route-2", "group", "primary", "reserve") {
		t.Fatal("member selected without evidence")
	}
	probe := func(receipt string, plan routePlan) {
		t.Helper()
		request, _ := json.Marshal(routeRequest{Request: receipt, Routes: []routePlan{plan}})
		if !runner.start(string(request)) {
			t.Fatal("probe not admitted")
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			var report routeReport
			if json.Unmarshal([]byte(runner.snapshot()), &report) == nil && !report.Running {
				if report.Request != receipt || len(report.Results) != 1 || !report.Results[0].OK || !report.Results[0].Complete ||
					report.Results[0].ID != plan.ID || len(report.Results[0].Path) != 1 || report.Results[0].Path[0] != plan.ID {
					t.Fatalf("wrong TCP probe result for %s", receipt)
				}
				account(plan.Outbound, int32(len(plan.Checks)))
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("probe completion not observed")
	}
	primaryPlan, reservePlan := approved.Paths[0], approved.Paths[1]
	diagnostic := reservePlan
	diagnostic.Checks = []routeCheck{checks[0], checks[0]}
	probe("diagnostic-only", diagnostic)
	if runner.selectVerified("diagnostic-only", "route-2", "group", "primary", "reserve") {
		t.Fatal("a successful diagnostic outside the approved plan authorized a switch")
	}
	probe("discarded-network", reservePlan)
	runner.stop()
	if runner.selectVerified("discarded-network", "route-2", "group", "primary", "reserve") {
		t.Fatal("network invalidation left the old proof usable")
	}
	probe("expired-proof", reservePlan)
	runner.mu.Lock()
	runner.report.Results[0].SampledElapsedMS = bootMillis() - 15_001
	runner.mu.Unlock()
	if runner.selectVerified("expired-proof", "route-2", "group", "primary", "reserve") {
		t.Fatal("old reserve result was treated as current")
	}
	probe("current-network", reservePlan)
	if runner.selectVerified("current-network", "wrong-check", "group", "primary", "reserve") ||
		runner.selectVerified("current-network", "route-2", "other-group", "primary", "reserve") ||
		runner.selectVerified("current-network", "route-2", "group", "another", "reserve") ||
		runner.selectVerified("current-network", "route-2", "group", "reserve", "primary") ||
		runner.selectVerified("current-network", "route-2", "group", "primary", "unassigned") {
		t.Fatal("selection accepted a mismatched probe, previous member or candidate")
	}
	send(original, "pending-on-primary")
	if !runner.selectVerified("current-network", "route-2", "group", "primary", "reserve") || selectable.Now() != "reserve" {
		t.Fatal("verified reserve did not become the new path")
	}
	receive(original, "pending-on-primary")
	echo(original, "after-switch")
	if runner.selectVerified("current-network", "route-2", "group", "primary", "reserve") {
		t.Fatal("selector reused a consumed check")
	}
	onReserve := open()
	echo(onReserve, "new-on-reserve")
	account("reserve", 1)

	// Returning needs fresh evidence for the original member. Both established
	// streams must still carry their own bytes after the selector changes.
	if runner.selectVerified("current-network", "route-1", "group", "reserve", "primary") {
		t.Fatal("reserve proof authorized a return to primary")
	}
	probe("return-primary", primaryPlan)
	send(original, "pending-on-original")
	send(onReserve, "pending-on-reserve")
	if !runner.selectVerified("return-primary", "route-1", "group", "reserve", "primary") || selectable.Now() != "primary" {
		t.Fatal("verified primary did not become the return path")
	}
	receive(onReserve, "pending-on-reserve")
	receive(original, "pending-on-original")
	echo(original, "original-after-return")
	echo(onReserve, "reserve-after-return")
	returned := open()
	echo(returned, "new-after-return")
	account("primary", 1)

	// Exercise an actual context reset from a non-default member as before.
	probe("reserve-again", reservePlan)
	if !runner.selectVerified("reserve-again", "route-2", "group", "primary", "reserve") || selectable.Now() != "reserve" {
		t.Fatal("could not reselect the verified reserve before context reset")
	}
	runner.networkChanged()
	if selectable.Now() != "primary" {
		t.Fatal("new physical context inherited an adaptive selection")
	}
	echo(original, "after-context-reset")
	echo(onReserve, "reserve-after-context-reset")
	echo(returned, "returned-after-context-reset")
	if err := payloadWire(t, group, address); err != nil {
		t.Fatal("fresh TCP stream failed after context reset", err)
	}
	account("primary", 1)
	if err := primary.listener.Close(); err != nil {
		t.Fatal(err)
	}
	if payloadWire(t, group, address) == nil {
		t.Fatal("refused primary escaped through a different TCP path")
	}
	account("primary", 0)
}
