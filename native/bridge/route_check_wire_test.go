package bridge

import (
	"encoding/json"
	"os"
	"testing"
)

func TestPortableRouteTargetsMatchPolicyDecoder(t *testing.T) {
	raw, err := os.ReadFile("testdata/portable-probe-targets.json")
	var vectors struct{ Valid, Invalid []json.RawMessage }
	if err != nil || json.Unmarshal(raw, &vectors) != nil || len(vectors.Valid) != 12 || len(vectors.Invalid) != 21 {
		t.Fatal("missing portable target vectors")
	}
	for index, item := range append(vectors.Valid, vectors.Invalid...) {
		accept := index < len(vectors.Valid)
		var check routeCheck
		var profile routeCheckProfile
		envelope := append([]byte(`{"schemaVersion":2,"id":"probe","revision":1,"deadlineMs":1000,"leaves":[{"id":"a","check":`), item...)
		envelope = append(envelope, `}],"gates":["a"],"stages":[]}`...)
		if (json.Unmarshal(item, &check) == nil) != accept || (json.Unmarshal(envelope, &profile) == nil) != accept {
			t.Fatalf("target decision differed for case %d", index)
		}
		if accept && (len(profile.Leaves) != 1 || profile.Leaves[0].Check != check) {
			t.Fatalf("V2 changed the signed target at case %d", index)
		}
	}
}

func TestRouteCheckWireCannotDiscardDuplicateCaseOrForeignPredicates(t *testing.T) {
	for _, raw := range []string{
		`{"method":"tcp","target":"example.invalid:443"}`,
		`{"method":"https_exit_ip","target":"https://example.invalid/ip","expected_ip":"192.0.2.9"}`,
		`{"method":"https_exit_country","target":"https://example.invalid/","expected_exit_class":"RU"}`,
		`{"expected_exit_class":"NON_RU","target":"https://example.invalid","method":"https_exit_country"}`,
	} {
		var check routeCheck
		if json.Unmarshal([]byte(raw), &check) != nil || !validRouteCheck(check) {
			t.Fatal("valid exact check lost")
		}
		encoded, err := json.Marshal(check)
		var again routeCheck
		if err != nil || json.Unmarshal(encoded, &again) != nil || again != check {
			t.Fatal("check did not round-trip")
		}
	}
	for _, raw := range []string{
		`{"method":"tcp","target":"example.invalid:443","expected_exit_class":""}`,
		`{"method":"tcp","target":"example.invalid:443","expected_ip":null}`,
		`{"method":"https_exit_country","target":"https://example.invalid/","expected_exit_class":"RU","expected_ip":""}`,
		`{"method":"https_exit_country","target":"https://example.invalid/"}`,
		`{"method":"https_exit_country","target":"https://example.invalid/","expected_exit_class":null}`,
		`{"method":"https_exit_country","target":"https://example.invalid/","expected_exit_class":"RU","expected_exit_class":"NON_RU"}`,
		`{"method":"tcp","Method":"tls","target":"example.invalid:443"}`,
		`{"method":"tcp","method":"tcp","target":"example.invalid:443"}`,
		`{"method":"tcp","m\u0065thod":"tcp","target":"example.invalid:443"}`,
		`{"method":"tcp","target":12}`,
		`{"method":"tcp","target":{"target":"example.invalid:443"}}`,
		`null`, `[]`, `{"method":"tcp","target":"example.invalid:443"} true`,
	} {
		before := routeCheck{Method: "tls", Target: "https://example.invalid/"}
		check := before
		if json.Unmarshal([]byte(raw), &check) == nil || check != before {
			t.Fatal("invalid check accepted or mutated receiver")
		}
	}
}
