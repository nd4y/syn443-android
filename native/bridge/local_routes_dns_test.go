// SPDX-License-Identifier: GPL-3.0-or-later
//go:build with_gvisor

package bridge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"
	netbird "io.syn443/engine-netbird"
)

// No tun, system DNS, external sockets, subscriptions or stored peer identity.
// The physical resolver also answers locally so a public fallback is observable.
type localDNSPlatform struct {
	state    atomic.Value // string
	sockets  atomic.Int32
	physical atomic.Int32
	public   atomic.Int32
	private  atomic.Int32
}

func (p *localDNSPlatform) Protect(int32) error {
	p.sockets.Add(1)
	return errors.New("fixture forbids sockets")
}
func (*localDNSPlatform) PhysicalInterfaces() (string, error)                { return "", nil }
func (*localDNSPlatform) OwnerUid(int32, string, int32, string, int32) int32 { return -1 }
func (p *localDNSPlatform) NetworkState(string, int32, bool) (string, error) {
	return p.state.Load().(string), nil
}
func (p *localDNSPlatform) ExchangeDNS(raw []byte) ([]byte, error) {
	p.physical.Add(1)
	request := new(mdns.Msg)
	if err := request.Unpack(raw); err != nil {
		return nil, err
	}
	answer, err := localDNSAnswer(request, 10)
	if err != nil {
		return nil, err
	}
	return answer.Pack()
}

func localDNSAnswer(request *mdns.Msg, id byte) (*mdns.Msg, error) {
	if len(request.Question) != 1 || request.Question[0].Qtype != mdns.TypeA {
		return nil, errors.New("unexpected fixture question")
	}
	answer := new(mdns.Msg).SetReply(request)
	// UDP and HTTPS decode an A record as four bytes. net.IPv4 alone
	// returns a 16-byte mapped address, a different reverse-cache key.
	answer.Answer = []mdns.RR{&mdns.A{
		Hdr: mdns.RR_Header{Name: request.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
		A:   net.IPv4(192, 0, 2, id).To4(),
	}}
	return answer, nil
}

type localDNSAnswerTransport struct {
	dns.TransportAdapter
	id       byte
	platform *localDNSPlatform
}

func (*localDNSAnswerTransport) Start(adapter.StartStage) error { return nil }
func (*localDNSAnswerTransport) Close() error                   { return nil }
func (*localDNSAnswerTransport) Reset()                         {}
func (d *localDNSAnswerTransport) Exchange(_ context.Context, request *mdns.Msg) (*mdns.Msg, error) {
	// Count even a failed exchange, including AAAA, before decoding a reply.
	d.platform.public.Add(1)
	for _, question := range request.Question {
		if mdns.IsSubDomain("private.example.invalid.", question.Name) {
			d.platform.private.Add(1)
		}
	}
	return localDNSAnswer(request, d.id)
}

func localDNSRuntime(t *testing.T, state string, change func([]map[string]any)) (*Runtime, *localDNSPlatform, error) {
	t.Helper()
	key := func(seed byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{seed}, 32)) }
	resolver := func(tag string) map[string]any { return map[string]any{"server": tag, "strategy": "ipv4_only"} }
	// Android drops a verified, empty direct detour only from legacy local.
	// The two legacy HTTPS dialers must retain their different default paths.
	servers := []map[string]any{
		{"tag": "empty", "address": "rcode://success"},
		{"tag": "physical", "address": "local"},
		{"tag": "legacy-direct", "address": "https://192.0.2.56/dns-query", "address_resolver": "physical", "detour": "direct", "strategy": "ipv4_only"},
		{"tag": "legacy-default", "address": "https://fallback.example.invalid/dns-query", "address_resolver": "legacy-direct", "strategy": "prefer_ipv4"},
		{"tag": "plain", "type": "udp", "server": "192.0.2.53", "server_port": 53},
		{"tag": "wire", "type": "udp", "server": "198.51.100.53", "server_port": 53, "detour": "tunnel"},
		{"tag": "first", "type": "https", "server": "192.0.2.54", "detour": "choice"},
		{"tag": "second", "type": "https", "server": "192.0.2.55", "path": "/dns-query", "detour": "choice"},
		{"tag": "named", "type": "https", "server": "lookup.example.invalid", "server_port": 443, "path": "/resolve",
			"domain_resolver": resolver("legacy-direct"), "detour": "choice"},
		{"tag": "mesh-dns", "type": "netbird", "outbound": "mesh"},
	}
	if change != nil {
		change(servers)
	}
	rules := []map[string]any{
		{"domain_suffix": []string{"private.example.invalid"}, "server": "mesh-dns"},
		{"domain": []string{"network.example.invalid"}, "network_type": []string{"wifi"}, "wifi_ssid": []string{"DNS fixture"}, "server": "wire"},
		{"domain": []string{"network.example.invalid"}, "server": "legacy-default"},
		{"domain_suffix": []string{"area.example.invalid"}, "network_type": []string{"wifi"}, "wifi_ssid": []string{"DNS fixture"}, "server": "first", "strategy": "ipv4_only"},
		{"domain_suffix": []string{"area.example.invalid"}, "server": "second", "strategy": "ipv4_only"},
		{"domain": []string{"blocked.example.invalid"}, "server": "empty", "strategy": "ipv4_only"},
		{"outbound": []string{"any"}, "server": "legacy-direct", "strategy": "ipv4_only"},
		{"rule_set": []string{"names"}, "server": "named", "strategy": "ipv4_only"},
	}
	// No explicit route.final. Legacy remote DNS without a detour inherits
	// the first WebSocket VLESS outbound, carried by a six-member URLTest.
	outbounds := []map[string]any{
		{"type": "vless", "tag": "primary", "server": "192.0.2.7", "server_port": 443, "detour": "pool",
			"uuid": "00000000-0000-4000-8000-000000000007", "packet_encoding": "",
			"tls":       map[string]any{"enabled": true, "server_name": "proxy.example.invalid"},
			"transport": map[string]any{"type": "ws", "path": "/fixture", "headers": map[string]string{"Host": "proxy.example.invalid"}}},
		{"type": "direct", "tag": "direct"},
	}
	members := make([]string, 0, 6)
	for i := 1; i <= 6; i++ {
		tag := fmt.Sprintf("hop-%d", i)
		members = append(members, tag)
		outbounds = append(outbounds, map[string]any{
			"type": "vless", "tag": tag, "server": fmt.Sprintf("192.0.2.%d", i), "server_port": 443,
			"uuid": fmt.Sprintf("00000000-0000-4000-8000-%012d", i), "packet_encoding": "",
			"tls": map[string]any{"enabled": true, "server_name": "proxy.example.invalid"},
		})
	}
	outbounds = append(outbounds,
		map[string]any{"type": "urltest", "tag": "pool", "outbounds": members, "url": "https://probe.example.invalid/ok",
			"udp_url": "udp://192.0.2.53:53?name=probe.example.invalid", "interval": "1m", "idle_timeout": "10m", "tolerance": 50},
		map[string]any{"type": "selector", "tag": "choice", "outbounds": []string{"pool", "primary"}, "default": "pool"},
		map[string]any{"type": "selector", "tag": "egress", "outbounds": []string{"choice", "direct"}, "default": "choice"},
		map[string]any{"type": "selector", "tag": "internal", "outbounds": []string{"mesh", "tunnel"}, "default": "mesh"},
		map[string]any{"type": "netbird", "tag": "mesh", "management_url": "https://mesh.example.invalid",
			"state_directory": t.TempDir(), "connection_mode": "vless", "detour": "pool"},
	)
	raw, err := json.Marshal(map[string]any{
		"log":       map[string]any{"disabled": true},
		"outbounds": outbounds,
		"endpoints": []map[string]any{{
			"type": "wireguard", "tag": "tunnel", "detour": "pool", "domain_resolver": resolver("named"),
			"address": []string{"192.0.2.100/24"}, "private_key": key(1), "mtu": 1420,
			"peers": []map[string]any{{"address": "peer.example.invalid", "port": 51820, "public_key": key(2),
				"pre_shared_key": key(3), "persistent_keepalive_interval": 25, "allowed_ips": []string{"0.0.0.0/0", "::/0"}}},
		}},
		"route": map[string]any{"auto_detect_interface": true,
			"rule_set": []map[string]any{{"type": "inline", "tag": "names", "rules": []map[string]any{{"domain": "list.example.invalid"}}}}},
		"dns": map[string]any{"servers": servers, "rules": rules, "final": "plain",
			"reverse_mapping": true, "independent_cache": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	p := &localDNSPlatform{}
	p.state.Store(state)
	allowed, physical := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() {
		netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, physical
		if p.private.Load() != 0 {
			t.Error("internal DNS question reached a public transport")
		}
		if p.sockets.Load() != 0 {
			t.Error("DNS preflight or routing attempted an external socket")
		}
	})
	r, err := NewRoutedRuntime(string(raw), "", 0, p, p, "test0", 1, 0, true)
	if err != nil {
		return nil, p, err
	}
	t.Cleanup(func() { _ = r.Close() })
	// PreStart validates real dependencies, including the WireGuard detour and
	// the peer behind NetBird DNS. PostStart would start the live URL probes.
	return r, p, r.box.PreStart()
}

func TestLocalRoutesMixedDNSRouting(t *testing.T) {
	for _, network := range []struct {
		name, state   string
		exact, suffix byte
	}{
		{"home", "wifi\nDNS fixture", 14, 16},
		{"other", "wifi\nDifferent fixture", 12, 17},
		{"mobile", "cellular", 12, 17},
	} {
		t.Run(network.name, func(t *testing.T) {
			r, p, err := localDNSRuntime(t, network.state, nil)
			if err != nil {
				t.Fatal(err)
			}
			ctx := r.routes.ctx
			manager := service.FromContext[adapter.DNSTransportManager](ctx)
			registry, ok := service.FromContext[adapter.DNSTransportRegistry](ctx).(*dns.TransportRegistry)
			if !ok || manager == nil || len(manager.Transports()) != 9 || manager.Default().Tag() != "plain" {
				t.Fatal("mixed DNS transport inventory or final changed")
			}
			if _, found := manager.Transport("empty"); found {
				t.Fatal("legacy rcode was not lowered to a predefined action")
			}
			first := r.box.Outbound().Default()
			if first.Tag() != "primary" || first.Type() != "vless" || !slices.Equal(first.Dependencies(), []string{"pool"}) {
				t.Fatal("implicit first VLESS outbound or its URLTest carrier was not preserved")
			}
			for tag, kind := range map[string]string{"tunnel": "wireguard", "choice": "selector", "pool": "urltest", "mesh": "netbird"} {
				if node, found := r.box.Outbound().Outbound(tag); !found || node.Type() != kind {
					t.Fatal("missing DNS path", tag)
				}
			}
			// Only after the actual transports were constructed and started,
			// replace external exchanges with distinct local answers by tag.
			// DNS rules, tokenized SSIDs, rule sets and the real caches stay live.
			dns.RegisterTransport[byte](registry, "fixture", func(_ context.Context, _ log.ContextLogger, tag string, id byte) (adapter.DNSTransport, error) {
				return &localDNSAnswerTransport{dns.NewTransportAdapter("fixture", tag, nil), id, p}, nil
			})
			for _, row := range []struct {
				tag, kind, dependency string
				id                    byte
			}{
				{"physical", "local", "", 0},
				{"mesh-dns", "netbird", "", 0},
				{"legacy-direct", "https", "physical", 11},
				{"legacy-default", "https", "legacy-direct", 12},
				{"plain", "udp", "", 13},
				{"wire", "udp", "", 14},
				{"named", "https", "legacy-direct", 15},
				{"first", "https", "", 16},
				{"second", "https", "", 17},
			} {
				current, found := manager.Transport(row.tag)
				if !found || current.Type() != row.kind ||
					row.dependency != "" && !slices.Contains(current.Dependencies(), row.dependency) {
					t.Fatal("missing DNS binding", row.tag)
				}
				if row.id != 0 {
					if err := manager.Create(ctx, r.box.LogFactory().NewLogger("fixture"), row.tag, "fixture", &row.id); err != nil {
						t.Fatal(err)
					}
				}
			}
			exchange := func(host, outbound string, kind uint16) (*mdns.Msg, error) {
				return exchangeLocalDNS(r, host, outbound, kind, adapter.DNSQueryOptions{})
			}
			for _, query := range []struct {
				name, outbound string
				want           byte
			}{
				{"network", "", network.exact},
				{"sub.area", "", network.suffix},
				{"list", "", 15},
				// Exact and suffix rules take precedence over outbound:any.
				{"network", "primary", network.exact},
				{"sub.area", "primary", network.suffix},
				// Same question, different selected transport. A shared
				// cache would incorrectly return the first answer twice.
				{"default", "", 13},
				{"default", "primary", 11},
				{"default", "", 13},
			} {
				reply, err := exchange(query.name+".example.invalid", query.outbound, mdns.TypeA)
				if err != nil || reply == nil || len(reply.Answer) != 1 {
					t.Fatal("unexpected DNS result", query.name, err)
				}
				address, ok := reply.Answer[0].(*mdns.A)
				if !ok || len(address.A) != net.IPv4len || !address.A.Equal(net.IPv4(192, 0, 2, query.want)) {
					t.Fatal("wrong DNS transport", query.name)
				}
			}
			if host, found := r.dnsRouter.LookupReverseMapping(netip.MustParseAddr("192.0.2.15")); !found || host != "list.example.invalid" {
				t.Fatal("DNS reverse mapping lost")
			}
			for _, kind := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
				host := "blocked.example.invalid"
				if kind == mdns.TypeAAAA {
					host = "family.area.example.invalid"
				}
				reply, err := exchange(host, "", kind)
				if err != nil || reply == nil || reply.Rcode != mdns.RcodeSuccess || len(reply.Answer) != 0 {
					t.Fatal("rcode or IPv4-only policy lost")
				}
			}
			// The physical transport is only used when requested explicitly.
			// A failed private query must never fall back to it.
			physical, found := manager.Transport("physical")
			if !found || p.physical.Load() != 0 {
				t.Fatal("unexpected physical DNS use")
			}
			query := new(mdns.Msg).SetQuestion("physical.example.invalid.", mdns.TypeA)
			if reply, err := r.dnsRouter.Exchange(ctx, query, adapter.DNSQueryOptions{Transport: physical}); err != nil ||
				reply == nil || len(reply.Answer) != 1 || p.physical.Load() != 1 {
				t.Fatal("physical resolver unavailable")
			}
			if network.name != "home" {
				checkLocalNetBirdDNS(t, r, p, network.exact)
				return
			}
			t.Run("before_refresh", func(t *testing.T) {
				checkLocalNetBirdDNS(t, r, p, network.exact)
			})
			p.state.Store("wifi\nDifferent fixture")
			r.RefreshRouteIdentity()
			t.Run("after_refresh", func(t *testing.T) {
				checkLocalNetBirdDNS(t, r, p, 12)
			})
		})
	}
}

func exchangeLocalDNS(r *Runtime, host, outbound string, kind uint16, options adapter.DNSQueryOptions) (*mdns.Msg, error) {
	ctx, cancel := context.WithTimeout(r.routes.ctx, time.Second)
	defer cancel()
	ctx = adapter.WithContext(ctx, &adapter.InboundContext{Outbound: outbound})
	q := new(mdns.Msg).SetQuestion(mdns.Fqdn(host), kind)
	return r.dnsRouter.Exchange(ctx, q, options)
}

func checkLocalNetBirdDNS(t *testing.T, r *Runtime, p *localDNSPlatform, networkID byte) {
	t.Helper()
	// A repeated question must reach a transport even after an SSID change.
	uncached := adapter.DNSQueryOptions{DisableCache: true}
	for _, control := range []struct {
		host, outbound string
		want           byte
	}{
		{"network.example.invalid", "", networkID}, // wire at home, legacy-default away
		{"default.example.invalid", "", 13},        // dns.final: plain
		{"default.example.invalid", "primary", 11}, // outbound:any: legacy-direct
	} {
		before := p.public.Load()
		reply, err := exchangeLocalDNS(r, control.host, control.outbound, mdns.TypeA, uncached)
		if err != nil || reply == nil || len(reply.Answer) != 1 || p.public.Load() != before+1 {
			t.Fatal("public DNS control did not reach exactly one transport", control.want)
		}
		record, ok := reply.Answer[0].(*mdns.A)
		if !ok || !record.A.Equal(net.IPv4(192, 0, 2, control.want)) {
			t.Fatal("wrong public DNS control transport", control.want)
		}
	}
	before := p.public.Load()
	for _, host := range []string{"private.example.invalid", "host.private.example.invalid"} {
		for _, outbound := range []string{"", "primary"} {
			for _, kind := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
				reply, err := exchangeLocalDNS(r, host, outbound, kind, uncached)
				if reply != nil || err == nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
					t.Fatal("inactive NetBird DNS did not fail closed", host, outbound, kind)
				}
				if p.public.Load() != before || p.private.Load() != 0 || p.physical.Load() != 1 {
					t.Fatal("inactive NetBird DNS attempted fallback", host, outbound, kind)
				}
			}
		}
	}
}

func TestLocalRoutesMixedDNSRejectsInvalidBindings(t *testing.T) {
	for name, change := range map[string]func([]map[string]any){
		"raw-local-detour":         func(s []map[string]any) { s[1]["detour"] = "direct" },
		"legacy-forward-bootstrap": func(s []map[string]any) { s[1], s[3] = s[3], s[1] },
		"wireguard-missing":        func(s []map[string]any) { s[5]["detour"] = "missing" },
		"netbird-alias":            func(s []map[string]any) { s[9]["outbound"] = "choice" },
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := localDNSRuntime(t, "wifi\nDNS fixture", change); err == nil {
				t.Fatal("invalid mixed DNS routing was admitted")
			}
		})
	}
}
