package bridge

import (
	"encoding/json"
	"slices"
)

// trialRuntimeConfig renders the static subset of EngineConfig.renderChecked.
// The caller supplies the verified permit's hash and owns the returned buffer.
// Rendering grants neither a lease nor permission to replace a running VPN.
func trialRuntimeConfig(candidate []byte, expectedHash string) ([]byte, error) {
	if len(candidate) == 0 || len(candidate) > privateAdaptiveDecodedLimit {
		return nil, errPrivatePath
	}
	raw := slices.Clone(candidate)
	defer clear(raw)
	profiles, hops, err := trialServiceRoute(raw, expectedHash)
	defer clearTrialProfiles(profiles)
	if err != nil || len(hops) == 0 {
		return nil, errPrivatePath
	}

	// Decode only after the strict duplicate-aware walk of this same snapshot.
	// Its private dial catalogue strips detours and original leaf definitions.
	// The engine instead needs the entire, unmodified outbound inventory.
	var signed struct {
		Outbounds json.RawMessage `json:"outbounds"`
		Route     struct {
			Final               string            `json:"final"`
			Rules               []json.RawMessage `json:"rules"`
			AutoDetectInterface bool              `json:"auto_detect_interface"`
		} `json:"route"`
	}
	err = json.Unmarshal(raw, &signed)
	defer clear(signed.Outbounds)
	for _, rule := range signed.Route.Rules {
		defer clear(rule)
	}
	if err != nil || signed.Route.Final != hops[len(hops)-1] || len(signed.Route.Rules) > 1 {
		return nil, errPrivatePath
	}

	// TransportPaths marks every allowed final IPv6-capable (SOCKS 5 only).
	// A TCP-only HTTP/SSH exit does not synthesize a UDP drop in Android.
	// Preserve the optional signed drop after the local DNS interception.
	signed.Route.Rules = append([]json.RawMessage{json.RawMessage(`{"port":53,"action":"hijack-dns"}`)}, signed.Route.Rules...)
	signed.Route.AutoDetectInterface = true
	route, err := json.Marshal(signed.Route)
	defer clear(route)
	if err != nil {
		return nil, errPrivatePath
	}

	const prefix = `{"dns":` + trialServiceDNS + `,"outbounds":`
	const middle = `,"route":`
	const suffix = `,"log":{"disabled":true},"inbounds":[{"type":"tun","tag":"tun",` +
		`"address":["192.0.2.1/30","fd00:443::1/126"],"udp_timeout":"5m","mtu":1400,"auto_route":false,"stack":"gvisor"}]}`
	// Keep credentials out of additional temporary strings and growing buffers.
	out := make([]byte, 0, len(prefix)+len(signed.Outbounds)+len(middle)+len(route)+len(suffix))
	out = append(out, prefix...)
	out = append(out, signed.Outbounds...)
	out = append(out, middle...)
	out = append(out, route...)
	return append(out, suffix...), nil
}
