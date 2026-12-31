// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	N "github.com/sagernet/sing/common/network"
)

// Use the address advertised by the second SDK. Neither reverse DNS nor
// a default mesh outbound can stand in for this one assigned host route.
func hostedManagedNetwork(t *testing.T, dns *hostedPeerDNS, peer netip.Addr) map[string]any {
	t.Helper()
	if !peer.Is4() || !peer.IsGlobalUnicast() {
		t.Fatal("invalid managed peer route")
	}
	network := dns.network()
	network["route"] = map[string]any{
		"final": "exit",
		"rules": []map[string]any{
			{"ip_cidr": []string{netip.PrefixFrom(peer, 32).String()}, "outbound": "mesh"},
			{"network": []string{"tcp", "udp"}, "action": "reject"},
		},
	}
	return network
}

// A routing decision precedes the dial. Independent receiver counts and
// challenge echoes below are required even when both decisions are correct.
type hostedManagedRoute struct {
	router adapter.Router
	rule   adapter.Rule
	mesh   adapter.Outbound
	peer   netip.Addr
	tcp    atomic.Int32
	udp    atomic.Int32
	wrong  atomic.Bool
}

func trackHostedManagedRoute(t *testing.T, router adapter.Router, mesh adapter.Outbound, peer netip.Addr) *hostedManagedRoute {
	t.Helper()
	rules := router.Rules()
	if len(rules) != 2 || rules[0] == nil || rules[1] == nil || rules[0] == rules[1] {
		t.Fatal("invalid managed peer route")
	}
	r := &hostedManagedRoute{router: router, rule: rules[0], mesh: mesh, peer: peer}
	// The sender box has no listeners. Register before its first TUN input.
	router.AppendTracker(r)
	return r
}

func (r *hostedManagedRoute) record(m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound, port uint16, count *atomic.Int32) {
	if m.InboundType != C.TypeTun || m.Inbound != "tun-in" || m.Domain != "" ||
		m.Destination.Fqdn != "" || m.Destination.Addr != r.peer || m.Destination.Port != port ||
		rule != r.rule || out != r.mesh || count.Add(1) != 1 {
		r.wrong.Store(true)
	}
}

func (r *hostedManagedRoute) RoutedConnection(_ context.Context, conn net.Conn, m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) net.Conn {
	r.record(m, rule, out, hostedRoutedTCPPort, &r.tcp)
	return conn
}

func (r *hostedManagedRoute) RoutedPacketConnection(_ context.Context, conn N.PacketConn, m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) N.PacketConn {
	r.record(m, rule, out, hostedRoutedUDPPort, &r.udp)
	return conn
}

func (r *hostedManagedRoute) counts(root string, tcp, udp int32) bool {
	deliveries := func(id int, want int32) bool {
		if want == 0 {
			_, err := os.Lstat(filepath.Join(root, "endpoint."+strconv.Itoa(id)+".deliveries"))
			return os.IsNotExist(err)
		}
		return hostedDeliveryCount(root, id) == int(want)
	}
	return !r.wrong.Load() && r.tcp.Load() == tcp && r.udp.Load() == udp &&
		deliveries(3, 0) && deliveries(4, tcp) &&
		deliveries(5, udp)
}

func (r *hostedManagedRoute) check(t *testing.T, ctx context.Context, root string, sender, resolved netip.Addr, dns *hostedPeerDNS, ingress *hostedIngress) {
	t.Helper()
	if !sender.Is4() || !sender.IsGlobalUnicast() || sender == resolved || resolved != r.peer || !r.counts(root, 0, 0) {
		t.Fatal("invalid managed peer route")
	}
	// The routed UDP listener independently compares the observed sender
	// with the source of the preceding, authenticated overlay TCP stream.
	writeHostedPrivate(t, filepath.Join(root, "accepted"), []byte(sender.String()))
	// The sender's own assigned address is outside the permitted /32. Refuse
	// both protocols before consuming bytes, even though VLESS is still live.
	for _, udp := range []bool{false, true} {
		if hostedRouterChallenge(ctx, r.router, sender, udp, false) != "" || !r.counts(root, 0, 0) {
			t.Fatal("managed router did not reject another assigned address")
		}
	}
	live := func() bool {
		return ctx.Err() == nil && hostedDeliveryCount(root, 1) == 1 && hostedDeliveryCount(root, 2) == 2 &&
			dns.controls.Load() == 1 && dns.unexpected.Load() == 0 &&
			hostedPeerAssignment(resolved, "vless", "exit", true, dns.name)
	}
	start := ingress.forwarded.Load()
	if !live() || hostedRouterChallenge(ctx, r.router, resolved, false, true) != "" ||
		!r.counts(root, 1, 0) || ingress.forwarded.Load() <= start || !live() {
		t.Fatal("managed TCP route did not reach the assigned peer over VLESS")
	}
	start = ingress.forwarded.Load()
	if hostedRouterChallenge(ctx, r.router, resolved, true, true) != "" ||
		!r.counts(root, 1, 1) || ingress.forwarded.Load() <= start || !live() {
		t.Fatal("managed UDP route did not reach the assigned peer over VLESS")
	}
}
