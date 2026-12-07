package bridge

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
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
	flow, err := group.DialContext(interrupt.ContextWithIsExternalConnection(ctx), "tcp", M.ParseSocksaddr(address))
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	if err := flow.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	echo := func(value string) {
		t.Helper()
		if _, err := io.WriteString(flow, value); err != nil {
			t.Fatal(err)
		}
		read := make([]byte, len(value))
		if _, err := io.ReadFull(flow, read); err != nil || string(read) != value {
			t.Fatal("established proxy traffic did not survive", err)
		}
	}
	echo("first")
	if runner.selectVerified("before-probe", "route-2", "group", "primary", "reserve") {
		t.Fatal("member selected without evidence")
	}
	probe := func(receipt string, checks []routeCheck) {
		t.Helper()
		request, _ := json.Marshal(routeRequest{Request: receipt, Routes: []routePlan{
			{ID: "route-2", Outbound: "reserve", Checks: checks},
		}})
		if !runner.start(string(request)) {
			t.Fatal("probe not admitted")
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			var report routeReport
			if json.Unmarshal([]byte(runner.snapshot()), &report) == nil && !report.Running {
				if report.Request != receipt || len(report.Results) != 1 || !report.Results[0].OK || !report.Results[0].Complete {
					t.Fatal("reserve did not prove its path")
				}
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("probe completion not observed")
	}
	diagnosticChecks := []routeCheck{checks[0], checks[0]}
	probe("diagnostic-only", diagnosticChecks)
	if runner.selectVerified("diagnostic-only", "route-2", "group", "primary", "reserve") {
		t.Fatal("a successful diagnostic outside the approved plan authorized a switch")
	}
	probe("discarded-network", checks)
	runner.stop()
	if runner.selectVerified("discarded-network", "route-2", "group", "primary", "reserve") {
		t.Fatal("network invalidation left the old proof usable")
	}
	probe("expired-proof", checks)
	runner.mu.Lock()
	runner.report.Results[0].SampledElapsedMS = bootMillis() - 15_001
	runner.mu.Unlock()
	if runner.selectVerified("expired-proof", "route-2", "group", "primary", "reserve") {
		t.Fatal("old reserve result was treated as current")
	}
	probe("current-network", checks)
	if runner.selectVerified("current-network", "wrong-check", "group", "primary", "reserve") ||
		runner.selectVerified("current-network", "route-2", "other-group", "primary", "reserve") ||
		runner.selectVerified("current-network", "route-2", "group", "another", "reserve") ||
		runner.selectVerified("current-network", "route-2", "group", "reserve", "primary") ||
		runner.selectVerified("current-network", "route-2", "group", "primary", "unassigned") {
		t.Fatal("selection accepted a mismatched probe, previous member or candidate")
	}
	if !runner.selectVerified("current-network", "route-2", "group", "primary", "reserve") || selectable.Now() != "reserve" {
		t.Fatal("verified reserve did not become the new path")
	}
	echo("after-switch")
	if runner.selectVerified("current-network", "route-2", "group", "primary", "reserve") {
		t.Fatal("selector reused a consumed check")
	}
	calls := reserve.calls.Load()
	if err := payloadWire(t, group, address); err != nil || reserve.calls.Load() <= calls {
		t.Fatal("new connection did not use the verified reserve", err)
	}
	runner.networkChanged()
	if selectable.Now() != "primary" {
		t.Fatal("new physical context inherited an adaptive selection")
	}
	echo("after-context-reset")
}

// Count actual successful group DialContext returns, preserving its live Now view
// and the existing context-bound native TCP choice witness.
type countedGroupOutbound struct {
	adapter.Outbound
	successfulDials *atomic.Int32
}

func (o countedGroupOutbound) Now() string {
	return o.Outbound.(interface{ Now() string }).Now()
}

func (o countedGroupOutbound) DialContext(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
	conn, err := o.Outbound.DialContext(ctx, network, target)
	if conn != nil && err == nil {
		o.successfulDials.Add(1)
	}
	return conn, err
}

// This records a current diagnostic boundary, not a desired recovery policy:
// a configured URL test is not proof that another mandatory HTTPS target works.
// The native fixture does not replace signed Android assignment acceptance.
func TestClassicURLTestPostDialTLSFailureRetainsItsProbeHealthyMember(t *testing.T) {
	var healthRequests, mandatoryRequests, mandatoryConnections, rejectedClientHellos atomic.Int32
	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		healthRequests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(health.Close)
	mandatory := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mandatoryRequests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	mandatory.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			mandatoryConnections.Add(1)
		}
	}
	mandatory.StartTLS()
	t.Cleanup(mandatory.Close)
	healthAddress := health.Listener.Addr().String()
	mandatoryAddress := mandatory.Listener.Addr().String()
	member := listenWire(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		request, err := http.ReadRequest(reader)
		if err != nil || request.Method != http.MethodConnect {
			t.Error("fixture did not receive the expected proxy CONNECT")
			return
		}
		switch request.Host {
		case healthAddress:
			_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			relayWire(conn, reader, healthAddress)
		case mandatoryAddress:
			_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			// The proxy accepts CONNECT, then rejects a real TLS ClientHello.
			// No target connection or direct fallback is opened by this branch.
			var header [5]byte
			if _, err := io.ReadFull(reader, header[:]); err != nil || header[0] != 22 || header[1] != 3 {
				t.Error("accepted proxy path did not carry a TLS handshake record")
				return
			}
			size := int(header[3])<<8 | int(header[4])
			if size < 4 || size > 18432 {
				t.Error("unexpected bounded TLS record length")
				return
			}
			hello := make([]byte, size)
			if _, err := io.ReadFull(reader, hello); err != nil || hello[0] != 1 {
				t.Error("accepted proxy path did not carry a complete ClientHello record")
				return
			}
			rejectedClientHellos.Add(1)
		default:
			t.Error("fixture attempted an unassigned destination")
		}
	})
	control := httpWire(t, mandatoryAddress, "", "")
	instance, _ := wireNetworkBox(t, nil, []map[string]any{
		member.node("http", "primary"), control.node("http", "control"),
		{"type": "urltest", "tag": "group", "outbounds": []string{"primary"}, "url": health.URL, "interval": "1m"},
	}, map[string]any{"route": map[string]any{"final": "group"}})
	groupNode, ok := instance.Outbound().Outbound("group")
	if !ok {
		t.Fatal("fixture URLTest group unavailable")
	}
	selected := groupNode.(interface{ Now() string })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	waitSelected := func(minimum int32) {
		t.Helper()
		for selected.Now() != "primary" || healthRequests.Load() < minimum {
			select {
			case <-ctx.Done():
				t.Fatal("current-network configured URL probe did not complete")
			case <-time.After(time.Millisecond):
			}
		}
	}
	waitSelected(1)
	beforeReset := healthRequests.Load()
	instance.Network().ResetNetwork()
	waitSelected(beforeReset + 1)

	// The destination and strict test CA are independently valid through the
	// separate registered control proxy; the failing member cannot borrow it.
	controlNode, _ := instance.Outbound().Outbound("control")
	roots := x509.NewCertPool()
	roots.AddCert(mandatory.Certificate())
	check := routeCheck{Method: "https_204", Target: mandatory.URL}
	if code, complete := probeRouteWithRoots(ctx, controlNode.DialContext, check, roots); code != "ok" || !complete {
		t.Fatal("strict TLS control did not reach its expected HTTPS response")
	}
	if mandatoryRequests.Load() != 1 || mandatoryConnections.Load() != 1 || control.calls.Load() != 1 {
		t.Fatal("strict TLS control lost its exact proxy or request count")
	}
	configuredProbeRequests := healthRequests.Load()
	var successfulDials atomic.Int32
	runner := newRouteRunner(ctx, func(tag string) (adapter.Outbound, bool) {
		node, exists := instance.Outbound().Outbound(tag)
		if exists && tag == "group" {
			node = countedGroupOutbound{Outbound: node, successfulDials: &successfulDials}
		}
		return node, exists
	})
	runner.nodes = map[string]routeNode{
		"primary": {ID: "route-1", Kind: "http"},
		"control": {ID: "route-2", Kind: "http"},
		"group":   {ID: "route-3", Kind: "urltest"},
	}
	for range 2 {
		result := runner.runPlan(ctx, routePlan{ID: "route-3", Outbound: "group", Checks: []routeCheck{check}})
		if result.OK || !result.Complete || result.Code != "tls_failed" || result.selectionProof ||
			len(result.Path) != 2 || result.Path[0] != "route-3" || result.Path[1] != "route-1" {
			t.Fatal("post-dial TLS failure lost its actual current member or acquired selection authority")
		}
	}
	if successfulDials.Load() != 2 || rejectedClientHellos.Load() != 2 || selected.Now() != "primary" {
		t.Fatal("late TLS failure did not reproduce on the same actual successfully dialed member")
	}
	if mandatoryRequests.Load() != 1 || mandatoryConnections.Load() != 1 || control.calls.Load() != 1 ||
		healthRequests.Load() != configuredProbeRequests {
		t.Fatal("diagnostic TLS failure triggered fallback, selection or an extra configured URL probe")
	}
}
