package bridge

import "testing"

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
