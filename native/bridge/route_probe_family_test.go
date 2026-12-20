package bridge

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func TestProbeFamilyPreflightFollowsReachableAdaptiveTerminals(t *testing.T) {
	raw, _, control := adaptiveRuntimeTestConfig(t, 2)
	root := privateAdaptiveObject(t, raw)
	graph, catalogue, groups := privateAdaptiveWireFixture(t, 2)
	profiles := privateAdaptiveObject(t, catalogue)
	socks := profiles["hop-000"].(map[string]any)
	socks["type"], socks["version"] = "socks", "4a"
	render := func() []byte {
		root["adaptive_routes"] = json.RawMessage(privateAdaptiveEncode(t, graph, privateAdaptiveMarshal(t, profiles), groups))
		return privateAdaptiveMarshal(t, root)
	}
	accept := func() {
		t.Helper()
		if _, input, err := adaptiveRuntimeConfig(string(render()), control); err != nil || input == nil {
			t.Fatal("compatible probe configuration rejected")
		}
	}
	accept() // Existing IPv4 target with a mixed exit group.
	row := root["route_checks"].([]any)[0].(map[string]any)
	v4 := routeCheck{Method: "tcp", Target: "192.0.2.9:443"}
	v6 := routeCheck{Method: "ssh_banner", Target: "[::ffff:192.0.2.9]:22"}
	row["required"], row["checks"] = false, []routeCheck{v4, v6}
	rejectAdaptiveRuntimeConfig(t, render(), control)

	// The selector inherits every possible member even when the group's
	// own assigned check is compatible.
	row["checks"] = []routeCheck{v4}
	root["outbounds"] = append(root["outbounds"].([]any), map[string]any{
		"type": "selector", "tag": "pool", "outbounds": []string{"existing", "managed-inside"},
	})
	root["route_checks"] = []any{row, map[string]any{"outbound": "pool", "checks": []routeCheck{v6}}}
	rejectAdaptiveRuntimeConfig(t, render(), control)
	root["route_checks"] = []any{row}
	delete(row, "checks")
	leaves := []routeCheckExpr{checkPlanLeaf("l0"), checkPlanLeaf("l1")}
	for _, expr := range []routeCheckExpr{{Any: leaves}, {Quorum: &routeCheckQuorum{K: 1, Of: leaves}}} {
		row["profile"] = checkPlanProgram(t, []routeCheck{v4, v6}, []string{}, []routeCheckExpr{expr}).profile
		rejectAdaptiveRuntimeConfig(t, render(), control)
		socks["version"] = "5"
		accept()
		socks["version"] = "4"
	}
	// Keep the SOCKS4 hop as an entry to the HTTP proxy's IPv4 server.
	// Only the HTTP exit dials the literal IPv6 probe.
	doc := privateAdaptiveObject(t, graph)
	doc["templates"].([]any)[0].(map[string]any)["slots"] = [][]string{{"hop-000"}, {"hop-001"}}
	doc["edges"] = []any{map[string]any{"from": "hop-000", "to": "hop-001", "features": []string{"TCP", "IPV4"}}}
	graph = privateAdaptiveMarshal(t, doc)
	accept()
}

func TestProbeFamilyPreflightGuardsStaticAndDirectDispatch(t *testing.T) {
	cfg := routeProbeConfig{Outbounds: []probeOutbound{
		{Tag: "legacy", Kind: "socks", Version: "4a"},
		{Tag: "exit", Kind: "http", Detour: "legacy"},
		{Tag: "wrap", Kind: "direct", Detour: "legacy"},
		{Tag: "mesh", Kind: "netbird"},
		{Tag: "default", Kind: "socks"},
		{Tag: "pool", Kind: "selector", Members: []string{"exit", "legacy"}},
		{Tag: "outer", Kind: "urltest", Members: []string{"pool", "default"}},
	}}
	if !cfg.admit(nil) {
		t.Fatal("failed to derive static exit families")
	}
	v4 := routeCheck{Method: "tcp", Target: "192.0.2.9:443"}
	v6 := routeCheck{Method: "tcp", Target: "[2001:db8::9]:443"}
	for _, c := range []routeCheck{v6, {Method: "tls", Target: "https://[2001:db8::9]:443/"},
		{Method: "https_status", Target: "https://[2001:db8::9]/status", HTTPMethod: "GET", ExpectedStatus: 200}} {
		if !validRouteCheck(c) || !cfg.ipv6.permits("exit", []routeCheck{c}, nil) || !cfg.ipv6.permits("default", []routeCheck{c}, nil) {
			t.Fatal("compatible concrete target rejected")
		}
		for _, tag := range []string{"legacy", "mesh", "wrap", "pool", "outer"} {
			if cfg.ipv6.permits(tag, []routeCheck{v4, c}, nil) {
				t.Fatal("unavailable IPv6 exit accepted")
			}
		}
	}
	domain := routeCheck{Method: "https_exit_ip", Target: "https://a.example.invalid:443/ip:6?q=2001:db8::9", ExpectedIP: "2001:db8::1"}
	if !validRouteCheck(domain) || !cfg.ipv6.permits("legacy", []routeCheck{domain, v4}, nil) {
		t.Fatal("non-host IPv6 text constrained the dial")
	}
	profile := checkPlanProgram(t, []routeCheck{v6}, []string{"l0"}, []routeCheckExpr{}).profile
	raw := privateAdaptiveMarshal(t, map[string]any{
		"outbounds":    []any{map[string]any{"tag": "legacy", "type": "socks", "version": "4", "server": "192.0.2.1", "server_port": 1080}},
		"route_checks": []any{map[string]any{"outbound": "legacy", "required": false, "profile": profile}},
	})
	p := &checkPlanNoPlatform{}
	if runtime, err := NewRuntime(string(raw), "", 0, p, "fixture", 1, bootMillis()+60_000); runtime != nil || err == nil ||
		err.Error() != "invalid route probe configuration" || p.calls.Load() != 0 {
		t.Fatal("invalid profile reached SDK construction")
	}

	r := newRouteRunner(context.Background(), func(string) (adapter.Outbound, bool) {
		t.Fatal("incompatible request reached outbound lookup")
		return nil, false
	})
	r.ipv6 = cfg.ipv6
	for _, plan := range []routePlan{
		{ID: "route-1", Outbound: "legacy", Checks: []routeCheck{v6}},
		{ID: "route-1", Outbound: "legacy", Profile: profile},
	} {
		q := routeRequest{Request: "probe", Routes: []routePlan{plan}}
		if !validRouteRequest(q) || r.start(string(privateAdaptiveMarshal(t, q))) || r.busy {
			t.Fatal("host bypassed probe family preflight")
		}
	}
	r.nodes = map[string]routeNode{"legacy": {ID: "route-1", Kind: "socks"}, "exit": {ID: "route-2", Kind: "http", Detour: "legacy"}}
	r.selectors = map[string]map[string]bool{"pool": {"legacy": true, "exit": true}}
	selection := routeSelectionPlan{Selector: "pool", Paths: []routePlan{
		{ID: "route-1", Outbound: "legacy", Checks: []routeCheck{v6}},
		{ID: "route-2", Outbound: "exit", Checks: []routeCheck{v6}},
	}}
	if r.configureSelection(string(privateAdaptiveMarshal(t, selection))) || r.selectionGroup != "" {
		t.Fatal("invalid selection plan acquired native authority")
	}
	selection.Paths[0].Checks = []routeCheck{v4}
	if !r.configureSelection(string(privateAdaptiveMarshal(t, selection))) {
		t.Fatal("compatible selection plan rejected")
	}
}
