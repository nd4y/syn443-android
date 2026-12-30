// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	netbird "io.syn443/engine-netbird"
)

// Strip exactly one canonical final field. Keep the remaining bytes intact for
// the golden comparisons, including every row key, order and duplicate field.
func splitActivitySnapshot(raw string) (string, string) {
	body, tail, found := strings.Cut(raw, `,"window":"`)
	if !found || len(tail) != 34 || tail[32:] != `"}` {
		return "", ""
	}
	id := tail[:32]
	if strings.Trim(id, "0123456789abcdef") != "" {
		return "", ""
	}
	return body + "}", id
}

func activityPayload(r *Runtime) string {
	payload, _ := splitActivitySnapshot(r.LocalActivity())
	return payload
}

func TestLocalActivityTracksTUNRuleIdentityAndDefault(t *testing.T) {
	const config = `{"log":{"disabled":true},
		"outbounds":[{"type":"direct","tag":"fallback"},{"type":"direct","tag":"shared-exit"}],
		"route":{"auto_detect_interface":true,"final":"fallback","rules":[
			{"network_type":"wifi","wifi_ssid":["Lab"],"port":443,"outbound":"shared-exit"},
			{"user_id":[20230],"outbound":"shared-exit"},
			{"port":25,"action":"reject","method":"drop"}]},
		"dns":{"servers":[{"type":"local","tag":"physical"}],"final":"physical"}}`
	source := &syntheticRoutingPlatform{state: "wifi\nLab"}
	r := syntheticRoutedRuntime(t, config, source)
	if r.LocalActivity() != "" {
		t.Fatal("activity visible before Start")
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	const empty = `{"rules":3,"flows":[]}`
	initial, first := splitActivitySnapshot(r.LocalActivity())
	if r.LocalGroups() != "[]" || initial != empty {
		t.Fatal("a profile without groups must still expose an empty activity snapshot")
	}
	// Use the real router and in-memory input. A cancelled dial context and
	// the rejecting test protector prevent successful outbound connections.
	route := func(inbound string, port uint16, uid int32, udp bool) {
		ctx, cancel := context.WithCancel(r.routes.ctx)
		cancel()
		conn, peer := net.Pipe()
		defer conn.Close()
		defer peer.Close()
		m := adapter.InboundContext{
			InboundType: inbound, Inbound: "fixture", Domain: "private.example.invalid",
			Source: M.ParseSocksaddr("192.0.2.1:34567"), Destination: M.ParseSocksaddrHostPort("127.0.0.1", port),
			ProcessInfo: &adapter.ConnectionOwner{UserId: uid},
		}
		if udp {
			r.box.Router().RoutePacketConnectionEx(ctx, bufio.NewUnbindPacketConn(conn), m, nil)
		} else {
			r.box.Router().RouteConnectionEx(ctx, conn, m, nil)
		}
	}
	route("other", 443, 20230, false)
	route("other", 443, 20230, true)
	route(C.TypeTun, 25, 10001, false)
	if activityPayload(r) != empty {
		t.Fatal("non-TUN or rejected traffic counted")
	}
	route(C.TypeTun, 443, 20230, false)
	route(C.TypeTun, 443, 20230, true)
	route(C.TypeTun, 8443, 20230, true)
	route(C.TypeTun, 8443, 10001, false)
	// Exact bytes also enforce the privacy boundary, including every row key.
	const expected = `{"rules":3,"flows":[{"rule":-1,"outbound":0,"tcp":1,"udp":0},{"rule":0,"outbound":1,"tcp":1,"udp":1},{"rule":1,"outbound":1,"tcp":0,"udp":1}]}`
	r.RefreshRouteIdentity()
	if payload, id := splitActivitySnapshot(r.LocalActivity()); payload != expected || id != first {
		t.Fatal("rule order, TUN counts or output schema changed")
	}
	source.state = "wifi\nOther"
	r.RefreshRouteIdentity()
	reset, second := splitActivitySnapshot(r.LocalActivity())
	if reset != empty || second == first {
		t.Fatal("same-interface Wi-Fi change retained the old window or decisions")
	}
	route(C.TypeTun, 443, 20230, false)
	payload, current := splitActivitySnapshot(r.LocalActivity())
	if current != second || payload != `{"rules":3,"flows":[{"rule":1,"outbound":1,"tcp":1,"udp":0}]}` {
		t.Fatal("stale Wi-Fi exemption after identity change")
	}
	if err := r.SetLeaseDeadline(bootMillis() + 60_000); err != nil {
		t.Fatal(err)
	}
	if err := r.SetLeaseDeadline(0); err != nil || r.LocalActivity() != "" {
		t.Fatal("a zero lease reactivated retired activity without a selector")
	}
}

// Use distinct SDK-style pointer identities. None of their methods should
// be needed by the observer, including Rule.String or Outbound.Tag.
type activityTestRule struct{ adapter.Rule }
type activityTestExit struct{ adapter.Outbound }

func activityTestRunner(cfg *routeProbeConfig) *routeRunner {
	exits := make(map[string]adapter.Outbound)
	for _, node := range cfg.allNodes() {
		exits[node.Tag] = &activityTestExit{}
	}
	return newRouteRunner(context.Background(), func(tag string) (adapter.Outbound, bool) {
		exit, found := exits[tag]
		return exit, found
	})
}

func TestLocalActivitySkipsWireGuardGuardAndKeepsEndpointIndex(t *testing.T) {
	var cfg routeProbeConfig
	if err := json.Unmarshal([]byte(`{"outbounds":[{"type":"direct","tag":"first"},{"type":"direct","tag":"second"}],
		"endpoints":[{"type":"wireguard","tag":"tunnel"}]}`), &cfg); err != nil {
		t.Fatal(err)
	}
	var options option.Options
	options.Endpoints = []option.Endpoint{{Type: C.TypeWireGuard, Tag: "tunnel"}}
	options.Route = &option.RouteOptions{Rules: make([]option.Rule, 2)}
	original := len(options.Route.Rules)
	if !protectWireGuardInbound(&options) || len(options.Route.Rules) != original+1 {
		t.Fatal("expected a single leading WireGuard guard")
	}
	rules := []adapter.Rule{&activityTestRule{}, &activityTestRule{}, &activityTestRule{}}
	runner := activityTestRunner(&cfg)
	lease := &leaseGuard{}
	if err := lease.set(0); err != nil {
		t.Fatal(err)
	}
	a := newLocalActivity(rules, original, &cfg, runner, lease)
	if a == nil || newLocalActivity(rules, len(rules), &cfg, runner, lease) != nil {
		t.Fatal("unexpected guard alignment")
	}
	a.window.Store(a.freshWindow())
	r := &Runtime{activity: a}
	exit, _ := runner.lookup("tunnel")
	other, _ := runner.lookup("second")
	m := adapter.InboundContext{InboundType: C.TypeTun}
	ctx := context.Background()
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	packet := bufio.NewUnbindPacketConn(peer)
	a.RoutedConnection(ctx, conn, m, rules[0], exit)
	a.RoutedConnection(ctx, conn, m, &activityTestRule{}, exit)
	a.RoutedPacketConnection(ctx, packet, m, rules[2], &activityTestExit{})
	if activityPayload(r) != `{"rules":2,"flows":[]}` {
		t.Fatal("guard, unknown rule or foreign outbound acquired a local position")
	}
	if a.RoutedConnection(ctx, conn, m, rules[1], exit) != conn ||
		a.RoutedPacketConnection(ctx, packet, m, rules[2], other) != packet {
		t.Fatal("passive observation replaced the input")
	}
	if activityPayload(r) != `{"rules":2,"flows":[{"rule":0,"outbound":2,"tcp":1,"udp":0},{"rule":1,"outbound":1,"tcp":0,"udp":1}]}` {
		t.Fatal("guard shifted the rendered rules or endpoint replaced an ordinary outbound")
	}
}

func TestLocalActivityOnlyForLiveLocalRuntime(t *testing.T) {
	if (*Runtime)(nil).LocalActivity() != "" || (&Runtime{}).LocalActivity() != "" {
		t.Fatal("missing runtime appeared ready")
	}
	allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
	for _, tc := range []struct {
		unmanaged bool
		deadline  int64
	}{{false, 0}, {true, bootMillis() + 60_000}} {
		r, err := NewRoutedRuntime(selectorFixture, "", 0, &testProtector{}, nil, "first", 1, tc.deadline, tc.unmanaged)
		if err != nil {
			t.Fatal(err)
		}
		if err = r.Start(); err != nil {
			_ = r.Close()
			t.Fatal(err)
		}
		if r.activity != nil || r.LocalActivity() != "" {
			t.Error("observer installed for an unmanaged legacy or leased runtime")
		}
		_ = r.Close()
	}
	r := syntheticRoutedRuntime(t, selectorFixture, nil)
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	if activityPayload(r) != `{"rules":0,"flows":[]}` {
		t.Fatal("new session did not start empty")
	}
	r.cancel()
	if r.LocalActivity() != "" {
		t.Fatal("cancelled route context remained visible")
	}
}

func TestLocalActivityConcurrentAccountingAndRetirement(t *testing.T) {
	r := syntheticRoutedRuntime(t, selectorFixture, nil)
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	a := r.activity
	exit := r.box.Outbound().Default()
	var workers sync.WaitGroup
	for range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := range 128 {
				a.record(nil, exit, i%2 == 0)
				if i%16 == 0 && !json.Valid([]byte(activityPayload(r))) {
					t.Error("invalid concurrent snapshot")
				}
			}
		}()
	}
	workers.Wait()
	if !r.SelectLocalGroup(2, 0) || activityPayload(r) != `{"rules":0,"flows":[{"rule":-1,"outbound":2,"tcp":512,"udp":512}]}` {
		t.Fatal("concurrent accounting lost events or followed a group member")
	}
	for range 4 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range 128 {
				a.record(nil, exit, true)
				a.reset()
				raw := r.LocalActivity()
				if _, id := splitActivitySnapshot(raw); raw != "" && (id == "" || !json.Valid([]byte(raw))) {
					t.Error("torn snapshot during retirement")
				}
			}
		}()
	}
	r.Cancel()
	workers.Wait()
	if a.window.Load() != nil || r.LocalActivity() != "" {
		t.Fatal("stopped runtime recovered its activity window")
	}
}

func TestLocalActivityBounds(t *testing.T) {
	cfg := &routeProbeConfig{}
	for i := range 64 {
		cfg.Outbounds = append(cfg.Outbounds, probeOutbound{Tag: strconv.Itoa(i)})
	}
	runner := activityTestRunner(cfg)
	rules := make([]adapter.Rule, 512)
	for i := range rules {
		rules[i] = &activityTestRule{}
	}
	lease := &leaseGuard{}
	if err := lease.set(0); err != nil {
		t.Fatal(err)
	}
	a := newLocalActivity(rules, len(rules), cfg, runner, lease)
	if a == nil || newLocalActivity(append(rules, &activityTestRule{}), 513, cfg, runner, lease) != nil {
		t.Fatal("rule bound not enforced")
	}
	cfg.Outbounds = append(cfg.Outbounds, probeOutbound{Tag: "extra"})
	if newLocalActivity(rules, len(rules), cfg, activityTestRunner(cfg), lease) != nil {
		t.Fatal("outbound bound not enforced")
	}
	w := a.freshWindow()
	a.window.Store(w)
	r := &Runtime{activity: a}
	exit, _ := runner.lookup("63")
	a.record(rules[511], exit, false)
	w.rows[512].tcp.Store(math.MaxInt32 - 1)
	w.rows[512].udp.Store(math.MaxInt32 - 1)
	for range 3 {
		a.record(rules[511], exit, false)
		a.record(rules[511], exit, true)
	}
	if activityPayload(r) != `{"rules":512,"flows":[{"rule":511,"outbound":63,"tcp":2147483647,"udp":2147483647}]}` {
		t.Fatal("Android counter overflow or final ordinal lost")
	}
	lease.state.Store(&leaseState{expired: true})
	if r.LocalActivity() != "" {
		t.Fatal("expired owner retained a readable snapshot")
	}
}
