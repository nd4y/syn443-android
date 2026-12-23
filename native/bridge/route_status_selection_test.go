package bridge

import (
	"encoding/json"
	"testing"
)

func TestRequiredRouteStatusCannotBorrowProofAtNativePreflight(t *testing.T) {
	status := routeCheck{Method: "https_status", HTTPMethod: "GET", ExpectedStatus: 200, Target: "https://health.example.invalid/"}
	redirect := status
	redirect.ExpectedStatus = 302
	dial := routeCheck{Method: "tcp", Target: "service.example.invalid:443"}
	empty := routeCheck{Method: "https_204", Target: "https://health.example.invalid/empty"}
	// Emit the actual policy fields. The preflight-only probeOutbound
	// also contains a nil member list that is invalid in a named plan.
	nodes := []map[string]string{{"tag": "primary", "type": "direct"}, {"tag": "other", "type": "direct"}}
	other := map[string]any{"outbound": "other", "required": true, "checks": []routeCheck{empty}}
	check := func(label string, required bool, checks []routeCheck, profile *routeCheckProfile, want bool) {
		t.Helper()
		row := map[string]any{"outbound": "primary", "required": required}
		if profile != nil {
			row["profile"] = profile
		} else {
			row["checks"] = checks
		}
		raw := privateAdaptiveMarshal(t, map[string]any{"outbounds": nodes, "route_checks": []any{row, other}})
		if _, profiles, err := routeProfileMetadata(string(raw)); err != nil || (profile != nil) != (profiles["primary"] != nil) {
			t.Fatal("invalid signed profile metadata", label, err)
		}
		var cfg routeProbeConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal("invalid preflight fixture", label, err)
		}
		if cfg.admit(nil) != want {
			t.Fatal("unexpected status admission", label)
		}
		if !want {
			p := &checkPlanNoPlatform{}
			if instance, err := NewRuntime(string(raw), "", 0, p, "fixture", 1, bootMillis()+60_000); instance != nil || err == nil || err.Error() != "invalid route probe configuration" || p.calls.Load() != 0 {
				t.Fatal("weak status reached engine construction", label)
			}
		}
	}
	check("expected 200", true, []routeCheck{status}, nil, false)
	check("explicit redirect", true, []routeCheck{redirect}, nil, false)
	check("unrelated transport success", true, []routeCheck{dial, status}, nil, false)
	check("optional diagnostic", false, []routeCheck{status}, nil, true)
	check("same path", true, []routeCheck{status, empty}, nil, true)
	check("no status", true, []routeCheck{dial}, nil, true)
	leaves := []routeCheckExpr{{Leaf: "l0"}, {Leaf: "l1"}}
	weak := checkPlanProgram(t, []routeCheck{status, empty}, []string{}, []routeCheckExpr{{Any: leaves}})
	strong := checkPlanProgram(t, []routeCheck{status, empty}, []string{}, []routeCheckExpr{{All: leaves}})
	check("optional alternative", false, nil, weak.profile, true)
	check("status alternative", true, nil, weak.profile, false)
	check("both required", true, nil, strong.profile, true)
}

func TestNativeStatusProofFollowsTheMandatoryStages(t *testing.T) {
	status := routeCheck{Method: "https_status", HTTPMethod: "GET", ExpectedStatus: 200, Target: "https://health.example.invalid/"}
	dial := routeCheck{Method: "tcp", Target: "service.example.invalid:443"}
	empty := routeCheck{Method: "https_204", Target: "https://health.example.invalid/empty"}
	banner := routeCheck{Method: "ssh_banner", Target: "service.example.invalid:22"}
	for _, tc := range []struct {
		name   string
		checks []routeCheck
		gates  []string
		stages []routeCheckExpr
		accept bool
	}{
		{"two-weak", []routeCheck{status, dial, empty}, []string{}, []routeCheckExpr{{Quorum: &routeCheckQuorum{K: 2, Of: []routeCheckExpr{{Leaf: "a"}, {Leaf: "b"}, {Leaf: "c"}}}}}, false},
		{"two-of-three", []routeCheck{status, banner, empty}, []string{}, []routeCheckExpr{{Quorum: &routeCheckQuorum{K: 2, Of: []routeCheckExpr{{Leaf: "a"}, {Leaf: "b"}, {Leaf: "c"}}}}}, true},
		{"nested-alternative", []routeCheck{status, dial, empty}, []string{}, []routeCheckExpr{{Any: []routeCheckExpr{{All: []routeCheckExpr{{Leaf: "a"}, {Leaf: "c"}}}, {Leaf: "b"}}}}, false},
		{"mandatory-gate", []routeCheck{status, dial, empty}, []string{"c"}, []routeCheckExpr{{Any: []routeCheckExpr{{Leaf: "a"}, {Leaf: "b"}}}}, true},
		{"mandatory-stage", []routeCheck{status, dial, empty}, []string{}, []routeCheckExpr{{Any: []routeCheckExpr{{Leaf: "a"}, {Leaf: "b"}}}, {Leaf: "c"}}, true},
		{"no-status", []routeCheck{dial}, []string{}, []routeCheckExpr{{Leaf: "a"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := &routeCheckProfile{SchemaVersion: 2, ID: "health", Revision: 1, DeadlineMS: 4000, Gates: tc.gates, Stages: tc.stages}
			for i, c := range tc.checks {
				profile.Leaves = append(profile.Leaves, routeCheckLeaf{ID: []string{"a", "b", "c"}[i], Check: c})
			}
			plan, err := newRouteCheckProgram(nil, profile)
			if err != nil {
				t.Fatal("invalid diagnostic profile")
			}
			if plan.statusAloneCanPass() == tc.accept {
				t.Fatal("incorrect admission")
			}
		})
	}
}
