// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestWireGuardInboundGuardCannotShadowApplicationTun(t *testing.T) {
	var options option.Options
	options.Endpoints = []option.Endpoint{{Type: "wireguard", Tag: "tun"}}
	options.Inbounds = []option.Inbound{{Type: "tun", Tag: "tun"}}
	if protectWireGuardInbound(&options) || options.Route != nil {
		t.Fatal("ambiguous inbound accepted")
	}
	options.Endpoints[0].Tag = "peer"
	if !protectWireGuardInbound(&options) || len(options.Route.Rules) != 1 {
		t.Fatal("guard absent without an explicit route table")
	}
	guard := options.Route.Rules[0].DefaultOptions
	if guard.Action != "reject" || guard.RejectOptions.Method != "drop" ||
		len(guard.Inbound) != 1 || guard.Inbound[0] != "peer" {
		t.Fatal("guard did not isolate the WireGuard inbound")
	}
}

func TestWireGuardProbeRequiresUDPOnEveryCarrierAndKeepsExistingIDs(t *testing.T) {
	const config = `{"endpoints":[{"type":"wireguard","tag":"tunnel","address":["192.0.2.2/32"],
        "detour":"pool","peers":[{"allowed_ips":["0.0.0.0/0","::/0"]}]}],
        "outbounds":[{"type":"direct","tag":"ordinary"},{"type":"netbird","tag":"overlay"},
        {"type":"vless","tag":"a"},{"type":"vless","tag":"b"},
        {"type":"urltest","tag":"pool","outbounds":["a","b"]}]}`
	read := func(raw string) *routeProbeConfig {
		t.Helper()
		var cfg routeProbeConfig
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatal(err)
		}
		return &cfg
	}
	cfg := read(config)
	if !cfg.admit(nil) || cfg.exits["tunnel"].ipv6 || !cfg.exits["tunnel"].tcp ||
		!cfg.exits["overlay"].tcp || cfg.exits["overlay"].ipv6 || !cfg.exits["ordinary"].ipv6 {
		t.Fatal("wrong endpoint or unrelated exit capability")
	}
	nodes := cfg.allNodes()
	if len(nodes) != 6 || nodes[1].Tag != "overlay" || nodes[4].Tag != "pool" ||
		nodes[5].Tag != "tunnel" || nodes[5].Detour != "pool" || len(cfg.Outbounds) != 5 {
		t.Fatal("endpoint replaced or reordered existing outbounds")
	}
	dual := read(strings.Replace(config, `"192.0.2.2/32"`, `"192.0.2.2/32","2001:db8::1/128"`, 1))
	if !dual.admit(nil) || !dual.exits["tunnel"].ipv6 {
		t.Fatal("dual-stack endpoint rejected")
	}
	for _, pair := range [][2]string{
		{`"wireguard"`, `"http"`},
		{`"tunnel"`, `"ordinary"`},
		{`"detour":"pool"`, `"detour":"missing"`},
		{`"detour":"pool"`, `"detour":"tunnel"`},
		{`"detour":"pool"`, `"detour":"pool","system":true`},
		{`"detour":"pool"`, `"detour":"pool","listen_port":15`},
		{`"detour":"pool"`, `"detour":""`},
		{`"detour":"pool"`, `"detour":"a"`},
		{`"tag":"b"`, `"tag":"b","network":"tcp"`},
		{`"a","b"`, `"a","ordinary"`},
		{`"a","b"`, `"a","overlay"`},
		{`"a","b"`, `"a","pool"`},
		{`"0.0.0.0/0","::/0"`, `"::/0"`},
		{`"192.0.2.2/32"`, `"not-a-prefix"`},
	} {
		if read(strings.Replace(config, pair[0], pair[1], 1)).admit(nil) {
			t.Fatalf("invalid fixture admitted: %s", pair[1])
		}
	}
}
