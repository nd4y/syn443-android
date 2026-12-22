package bridge

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func TestAdaptiveGroupsEnforceIPv6WithoutLiteralTargets(t *testing.T) {
	for _, tc := range []struct {
		shape, version string
		reject         bool
	}{
		{"single", "4", true}, {"single", "4a", true},
		{"mixed", "4", true}, {"mixed", "4a", true}, {"mixed", "5", false},
		{"last-hop", "4a", true}, {"prefix", "4a", false},
		{"disconnected", "4", false}, {"ineligible", "4a", false}, {"tcp-only", "4", false},
		{"separate", "4a", false}, {"separate-v6", "4a", true},
	} {
		t.Run(tc.shape+"/"+tc.version, func(t *testing.T) {
			raw, _, control := adaptiveRuntimeTestConfig(t, 3)
			root := privateAdaptiveObject(t, raw)
			graph, catalogue, tags := privateAdaptiveWireFixture(t, 3)
			doc := privateAdaptiveObject(t, graph)
			profiles := privateAdaptiveObject(t, catalogue)
			socks := profiles["hop-000"].(map[string]any)
			socks["type"], socks["version"] = "socks", tc.version
			profiles["hop-001"].(map[string]any)["server"] = "192.0.2.2"
			render := func() []byte {
				root["adaptive_routes"] = json.RawMessage(privateAdaptiveEncode(t,
					privateAdaptiveMarshal(t, doc), privateAdaptiveMarshal(t, profiles), tags))
				return privateAdaptiveMarshal(t, root)
			}
			checks := []routeCheck{{Method: "ssh_banner", Target: "probe.example.invalid:22"}}
			rows := root["route_checks"].([]any)
			rows[0].(map[string]any)["checks"] = checks
			tcp := []string{"TCP"}
			features := []string{"TCP", "IPV6"}
			if tc.shape == "tcp-only" {
				features = tcp
			}
			groups := doc["groups"].([]any)
			group := groups[0].(map[string]any)
			group["features"] = features
			hops := doc["hops"].([]any)
			for _, hop := range hops {
				hop.(map[string]any)["features"] = features
			}
			templates := doc["templates"].([]any)
			first := templates[0].(map[string]any)
			switch tc.shape {
			case "single":
				first["slots"] = [][]string{{"hop-000"}}
			case "ineligible":
				hops[0].(map[string]any)["features"] = tcp
			case "prefix", "last-hop", "disconnected":
				entry, exit := "hop-000", "hop-001"
				if tc.shape == "last-hop" {
					entry, exit = exit, entry
				}
				ends := []string{exit}
				if tc.shape == "disconnected" {
					entry = "hop-002"
					ends = append(ends, "hop-000") // Listed, but no incoming edge.
				}
				first["slots"] = [][]string{{entry}, ends}
				doc["edges"] = []any{map[string]any{"from": entry, "to": exit, "features": features}}
			case "separate", "separate-v6":
				first["slots"] = [][]string{{"hop-001"}}
				doc["templates"] = append(templates, map[string]any{"id": "second", "slots": [][]string{{"hop-000"}}})
				if tc.shape == "separate" {
					features = tcp
				}
				group = map[string]any{"id": "extra", "intent": "INTERNAL", "features": features, "templates": []string{"second"}}
				doc["groups"] = append(groups, group)
				tags["extra"] = "managed-extra"
				root["outbounds"] = append(root["outbounds"].([]any), map[string]any{
					"type": privateAdaptiveOutboundType, "group": "extra", "tag": "managed-extra",
				})
				root["route_checks"] = append(rows, map[string]any{"outbound": "managed-extra", "required": true, "checks": checks})
			}
			if tc.reject {
				rejectAdaptiveRuntimeConfig(t, render(), control)
				// The same TCP path must pass without the IPv6 requirement.
				group["features"] = tcp
			}
			if _, input, err := adaptiveRuntimeConfig(string(render()), control); err != nil || input == nil {
				t.Fatal("compatible adaptive group rejected")
			}
		})
	}
}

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
		if !validRouteCheck(c) || !cfg.exits.permits("exit", []routeCheck{c}, nil) || !cfg.exits.permits("default", []routeCheck{c}, nil) {
			t.Fatal("compatible concrete target rejected")
		}
		for _, tag := range []string{"legacy", "mesh", "wrap", "pool", "outer"} {
			if cfg.exits.permits(tag, []routeCheck{v4, c}, nil) {
				t.Fatal("unavailable IPv6 exit accepted")
			}
		}
	}
	domain := routeCheck{Method: "https_exit_ip", Target: "https://a.example.invalid:443/ip:6?q=2001:db8::9", ExpectedIP: "2001:db8::1"}
	if !validRouteCheck(domain) || !cfg.exits.permits("legacy", []routeCheck{domain, v4}, nil) {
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
	r.exits = cfg.exits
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

func TestProbeTCPPayloadNetworks(t *testing.T) {
	check := routeCheck{Method: "ssh_banner", Target: "192.0.2.9:22"}
	for _, kind := range []string{"socks", "vless"} {
		for _, tc := range []struct {
			raw  string
			want bool
		}{
			{"", true}, {`[]`, true}, {`"tcp"`, true}, {`["tcp"]`, true}, {`["udp","tcp"]`, true},
			{`"udp"`, false}, {`["udp"]`, false}, {`["udp","udp"]`, false},
			{`["tcp","other"]`, false}, {`true`, false}, {`null`, false},
		} {
			node := probeOutbound{Tag: "exit", Kind: kind, Network: json.RawMessage(tc.raw)}
			cfg := routeProbeConfig{Outbounds: []probeOutbound{node}}
			if !cfg.admit(nil) || cfg.exits.permits("exit", []routeCheck{check}, nil) != tc.want {
				t.Fatalf("unexpected TCP eligibility for %s with network %s", kind, tc.raw)
			}
		}
	}
}

func TestImplicitURLTestRequiresEveryExit(t *testing.T) {
	for _, tc := range []struct {
		name, member, target string
		ok                   bool
	}{
		{"unusable-default", "packets", "", false},
		{"dual", "last", "https://[2001:db8::1]/", true},
		{"invalid", "last", "https:///no-host", false},
		{"scheme", "last", "ftp://probe.example.invalid/", false},
		{"credentials", "last", "https://name@probe.example.invalid/", false},
		{"fragment", "last", "https://probe.example.invalid/#", false},
		{"empty-port", "last", "https://probe.example.invalid:/", false},
		{"zero-port", "last", "https://[2001:db8::1]:0/", false},
		{"overflow-port", "last", "https://probe.example.invalid:65536/", false},
		{"first-port", "last", "http://probe.example.invalid:1/", true},
		{"last-port", "last", "https://probe.example.invalid:65535/", true},
		{"alias", "alias", "https://[2001:db8::1]/", false},
		{"mapped", "legacy", "https://[::ffff:192.0.2.5]:8443/", false},
		{"query", "alias", "https://probe.example.invalid/log/::1?ip=::2", true},
		{"nested", "mixed", "https://[2001:db8::1]/", false},
		{"v4", "mixed", "https://192.0.2.7/", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := routeProbeConfig{Outbounds: []probeOutbound{
				{Tag: "packets", Kind: "vless", Network: json.RawMessage(`"udp"`)},
				{Tag: "legacy", Kind: "socks", Version: "4a"},
				{Tag: "alias", Kind: "direct", Detour: "legacy"},
				{Tag: "last", Kind: "http", Detour: "legacy"},
				{Tag: "local", Kind: "direct"},
				{Tag: "mixed", Kind: "selector", Members: []string{"alias", "last"}},
				{Tag: "auto", Kind: "urltest", Members: []string{"local", tc.member}, URL: tc.target},
			}}
			if cfg.admit(nil) != tc.ok {
				t.Fatal("unexpected implicit URL test admission")
			}
			if tc.ok {
				return
			}
			p := &checkPlanNoPlatform{}
			encoded := privateAdaptiveMarshal(t, map[string]any{"outbounds": cfg.Outbounds})
			if instance, err := NewRuntime(string(encoded), "", 0, p, "fixture", 1, bootMillis()+60_000); instance != nil || err == nil ||
				err.Error() != "invalid route probe configuration" || p.calls.Load() != 0 {
				t.Fatal("implicit URL test reached SDK construction")
			}
		})
	}
}

func TestProbeTCPPreflightAndLateDispatch(t *testing.T) {
	raw := []byte(`{"outbounds":[
		{"tag":"datagrams","type":"socks","version":"5","network":["udp"]},
		{"tag":"stream","type":"vless","network":"tcp","detour":"datagrams",
		 "transport":{"type":"xhttp"},"tls":{"enabled":true,"alpn":["h3"]}},
		{"tag":"wrap","type":"direct","detour":"datagrams"},
		{"tag":"mixed","type":"selector","outbounds":["stream","datagrams"]},
		{"tag":"outer","type":"selector","outbounds":["mixed","stream"]},
		{"tag":"v4","type":"socks","version":"4a"},
		{"tag":"mesh","type":"netbird"},
		{"tag":"compatible","type":"selector","outbounds":["v4","stream"]}
	]}`)
	var cfg routeProbeConfig
	if json.Unmarshal(raw, &cfg) != nil || !cfg.admit(nil) {
		t.Fatal("unprobed datagram payload must remain available")
	}
	v4 := routeCheck{Method: "tcp", Target: "192.0.2.9:443"}
	v6 := routeCheck{Method: "tls", Target: "https://[2001:db8::9]/"}
	profile := checkPlanProgram(t, []routeCheck{v4}, []string{"l0"}, []routeCheckExpr{}).profile
	// UDP is the h3 carrier. It does not restrict TCP payloads on the VLESS exit.
	if !cfg.exits.permits("stream", []routeCheck{v6}, profile) {
		t.Fatal("carrier incorrectly constrained the exit")
	}
	for _, tag := range []string{"compatible", "v4", "mesh"} {
		if !cfg.exits.permits(tag, nil, profile) || cfg.exits.permits(tag, []routeCheck{v6}, nil) {
			t.Fatal("TCP and IPv6 capabilities were conflated")
		}
	}
	r := newRouteRunner(context.Background(), func(string) (adapter.Outbound, bool) {
		t.Fatal("incompatible TCP request reached outbound lookup")
		return nil, false
	})
	r.exits = cfg.exits
	for _, tag := range []string{"datagrams", "wrap", "mixed", "outer"} {
		for _, plan := range []routePlan{
			{ID: "route-1", Outbound: tag, Checks: []routeCheck{v4}},
			{ID: "route-1", Outbound: tag, Profile: profile},
		} {
			q := routeRequest{Request: "probe", Routes: []routePlan{plan}}
			if !validRouteRequest(q) || r.start(string(privateAdaptiveMarshal(t, q))) || r.busy {
				t.Fatalf("late TCP request not blocked on %s", tag)
			}
		}
	}
	r.nodes = map[string]routeNode{"datagrams": {ID: "route-1", Kind: "socks"}, "stream": {ID: "route-2", Kind: "vless", Detour: "datagrams"}}
	r.selectors = map[string]map[string]bool{"mixed": {"datagrams": true, "stream": true}}
	selection := routeSelectionPlan{Selector: "mixed", Paths: []routePlan{
		{ID: "route-1", Outbound: "datagrams", Checks: []routeCheck{v4}},
		{ID: "route-2", Outbound: "stream", Checks: []routeCheck{v4}},
	}}
	if r.configureSelection(string(privateAdaptiveMarshal(t, selection))) || r.selectionGroup != "" {
		t.Fatal("TCP selection plan accepted datagram-only candidate")
	}
	for _, plan := range []map[string]any{
		{"outbound": "datagrams", "checks": []routeCheck{v4}},
		{"outbound": "datagrams", "required": false, "profile": profile},
	} {
		root := privateAdaptiveObject(t, raw)
		root["route_checks"] = []any{plan}
		p := &checkPlanNoPlatform{}
		if instance, err := NewRuntime(string(privateAdaptiveMarshal(t, root)), "", 0, p, "fixture", 1, bootMillis()+60_000); instance != nil || err == nil ||
			err.Error() != "invalid route probe configuration" || p.calls.Load() != 0 {
			t.Fatal("incompatible TCP plan reached SDK construction")
		}
	}
}

func TestProbeTCPAdaptiveReachableExit(t *testing.T) {
	raw, _, control := adaptiveRuntimeTestConfig(t, 2)
	root := privateAdaptiveObject(t, raw)
	graph, catalogue, groups := privateAdaptiveWireFixture(t, 2)
	profiles := privateAdaptiveObject(t, catalogue)
	node := profiles["hop-000"].(map[string]any)
	node["type"], node["network"] = "vless", "udp"
	render := func() []byte {
		root["adaptive_routes"] = json.RawMessage(privateAdaptiveEncode(t, graph, privateAdaptiveMarshal(t, profiles), groups))
		return privateAdaptiveMarshal(t, root)
	}
	rejectAdaptiveRuntimeConfig(t, render(), control)
	row := root["route_checks"].([]any)[0].(map[string]any)
	delete(row, "checks")
	row["profile"] = checkPlanProgram(t, []routeCheck{{Method: "tcp", Target: "192.0.2.9:443"}}, []string{"l0"}, []routeCheckExpr{}).profile
	rejectAdaptiveRuntimeConfig(t, render(), control)
	node["network"] = "tcp"
	if _, input, err := adaptiveRuntimeConfig(string(render()), control); err != nil || input == nil {
		t.Fatal("compatible adaptive TCP profile rejected")
	}
	// An unselected catalogue entry does not constrain a different exit.
	node["network"] = "udp"
	doc := privateAdaptiveObject(t, graph)
	doc["templates"].([]any)[0].(map[string]any)["slots"] = [][]string{{"hop-001"}}
	graph = privateAdaptiveMarshal(t, doc)
	if _, input, err := adaptiveRuntimeConfig(string(render()), control); err != nil || input == nil {
		t.Fatal("unreachable exit incorrectly constrained the group")
	}
}
