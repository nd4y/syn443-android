// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	N "github.com/sagernet/sing/common/network"
)

// The same assigned IP must match the explicit /32 while cold, then the
// higher-priority assigned name after the TUN DNS answer. No reverse mapping.
func hostedManagedNetwork(t *testing.T, dns *hostedPeerDNS, peer netip.Addr, root string) map[string]any {
	t.Helper()
	if !peer.Is4() || !peer.IsGlobalUnicast() {
		t.Fatal("invalid managed peer route")
	}
	network := dns.network()
	settings := network["dns"].(map[string]any)
	cert, err := os.ReadFile(filepath.Join(root, "resolver.crt"))
	if err != nil || len(cert) > 4096 || !strings.HasPrefix(string(cert), "-----BEGIN CERTIFICATE-----") {
		t.Fatal("managed DNS transport unavailable")
	}
	servers := settings["servers"].([]any)
	rules := make([]any, 0, len(hostedResolvers))
	for i, protocol := range hostedResolvers {
		tag := "numeric-" + protocol
		server := map[string]any{"type": protocol, "tag": tag, "server": peer.String(), "server_port": hostedResolverPort(i), "detour": "outer"}
		if protocol != "tcp" && protocol != "udp" {
			server["tls"] = map[string]any{"enabled": true, "server_name": "wire.example.invalid", "certificate": []string{string(cert)}}
		}
		if protocol == "h3" || protocol == "https" {
			server["path"] = "/dns-query"
		}
		servers = append(servers, server)
		rules = append(rules, map[string]any{"inbound": []string{"tun-" + tag}, "domain": []string{dns.name}, "action": "route", "server": tag})
	}
	settings["servers"] = servers
	// Preserve the SDK rule for the original TUN and the unassigned zone.
	settings["rules"] = append(rules, settings["rules"].([]any)...)
	network["route"] = map[string]any{
		"final": "exit",
		"rules": []map[string]any{
			{"domain": []string{dns.name}, "outbound": "mesh"},
			{"ip_cidr": []string{netip.PrefixFrom(peer, 32).String()}, "outbound": "mesh"},
			{"network": []string{"tcp", "udp"}, "action": "reject"},
		},
	}
	return network
}

// A routing decision precedes the dial. Independent receiver counts and
// challenge echoes below are required even when both decisions are correct.
type hostedManagedRoute struct {
	router       adapter.Router
	byName, byIP adapter.Rule
	mesh         adapter.Outbound
	peer         netip.Addr
	name         string
	routed       [hostedRouteCount]atomic.Int32 // TCP and UDP after /32, SDK name, then numeric DNS
	wrong        atomic.Bool
}

func trackHostedManagedRoute(t *testing.T, router adapter.Router, mesh adapter.Outbound, peer netip.Addr, name string) *hostedManagedRoute {
	t.Helper()
	rules := router.Rules()
	if len(rules) != 3 || rules[0] == nil || rules[1] == nil || rules[2] == nil ||
		rules[0] == rules[1] || rules[0] == rules[2] || rules[1] == rules[2] ||
		name == "" || hostedDNSName(name) != name {
		t.Fatal("invalid managed peer route")
	}
	r := &hostedManagedRoute{router: router, byName: rules[0], byIP: rules[1], mesh: mesh, peer: peer, name: name}
	// The sender box has no listeners. Register before its first TUN input.
	router.AppendTracker(r)
	return r
}

func (r *hostedManagedRoute) record(m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound, udp bool) {
	pair, domain, index := hostedRouted, "", 0
	if rule == r.byName {
		pair, domain, index = hostedNamed, r.name, 2
		for i := range hostedResolvers {
			candidate := hostedNumericPair(i)
			if int(m.Destination.Port) == candidate.tcpPort || int(m.Destination.Port) == candidate.udpPort {
				pair, index = candidate, 4+2*i
				break
			}
		}
	} else if rule != r.byIP {
		r.wrong.Store(true)
		return
	}
	port := pair.tcpPort
	if udp {
		port = pair.udpPort
		index++
	}
	if m.InboundType != C.TypeTun || m.Inbound != "tun-in" || m.Domain != domain ||
		m.Destination.Fqdn != "" || m.Destination.Addr != r.peer || int(m.Destination.Port) != port ||
		out != r.mesh || r.routed[index].Add(1) != 1 {
		r.wrong.Store(true)
	}
}

func (r *hostedManagedRoute) RoutedConnection(_ context.Context, conn net.Conn, m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) net.Conn {
	r.record(m, rule, out, false)
	return conn
}

func (r *hostedManagedRoute) RoutedPacketConnection(_ context.Context, conn N.PacketConn, m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) N.PacketConn {
	r.record(m, rule, out, true)
	return conn
}

func (r *hostedManagedRoute) counts(root string, completed int) bool {
	deliveries := func(id int, want int32) bool {
		if want == 0 {
			_, err := os.Lstat(filepath.Join(root, "endpoint."+strconv.Itoa(id)+".deliveries"))
			return os.IsNotExist(err)
		}
		return hostedDeliveryCount(root, id) == int(want)
	}
	if completed < 0 || completed > len(r.routed) || !deliveries(3, 0) {
		return false
	}
	for index := range r.routed {
		id := index + 4
		if index >= 4 {
			pair := hostedNumericPair((index - 4) / 2)
			id = int(pair.tcpID) + index%2
		}
		var want int32
		if index < completed {
			want = 1
		}
		if r.routed[index].Load() != want || !deliveries(id, want) {
			return false
		}
	}
	return !r.wrong.Load()
}

func (r *hostedManagedRoute) check(t *testing.T, ctx context.Context, root string, sender, address netip.Addr, dns *hostedPeerDNS, ingress *hostedIngress, pair hostedRoutedPair) {
	t.Helper()
	completed, second, controls := 0, 1, int32(0)
	switch pair {
	case hostedRouted:
	case hostedNamed:
		completed, second, controls = 2, 2, 1
	default:
		completed = -1
		for i := range hostedResolvers {
			if pair == hostedNumericPair(i) {
				completed, second, controls = 4+2*i, 2, 1
				break
			}
		}
		if completed == -1 {
			t.Fatal("invalid managed peer route")
		}
	}
	if !sender.Is4() || !sender.IsGlobalUnicast() || sender == address || address != r.peer || !r.counts(root, completed) {
		t.Fatal("invalid managed peer route")
	}
	live := func() bool {
		return ctx.Err() == nil && hostedDeliveryCount(root, 1) == 1 && hostedDeliveryCount(root, 2) == second &&
			dns.controls.Load() == controls && dns.unexpected.Load() == 0 &&
			hostedPeerAssignment(address, "vless", "exit", true, dns.name)
	}
	// The sender's own assigned address is outside the permitted /32. Refuse
	// both protocols before consuming bytes, even though VLESS is still live.
	for _, udp := range []bool{false, true} {
		if !live() || hostedRouterChallenge(ctx, r.router, sender, pair, udp, false) != "" || !r.counts(root, completed) {
			t.Fatal("managed router did not reject another assigned address")
		}
	}
	start := ingress.forwarded.Load()
	if !live() || hostedRouterChallenge(ctx, r.router, address, pair, false, true) != "" ||
		!r.counts(root, completed+1) || ingress.forwarded.Load() <= start || !live() {
		t.Fatal("managed TCP route did not reach the assigned peer over VLESS")
	}
	start = ingress.forwarded.Load()
	if hostedRouterChallenge(ctx, r.router, address, pair, true, true) != "" ||
		!r.counts(root, completed+2) || ingress.forwarded.Load() <= start || !live() {
		t.Fatal("managed UDP route did not reach the assigned peer over VLESS")
	}
}
