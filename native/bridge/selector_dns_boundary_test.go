// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/service"
)

// The resolver and its outer detour keep the same tags. Only the nested
// selector moves. Both CONNECT proxies can reach exactly one loopback DoH
// endpoint, so a question on an old HTTP/2 connection cannot prove a new exit.
func TestSelectorDNSRouteBoundary(t *testing.T) {
	const routed = "probe.example.invalid"
	const independent = "stable.example.invalid"
	routedIP := netip.MustParseAddr("198.51.100.9")
	stableIP := netip.MustParseAddr("192.0.2.77")

	doh, questions := dnsWire(t, "https")
	doh["detour"] = "outer"
	endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(doh["server_port"].(int)))
	first := httpWire(t, endpoint, "", "")
	second := httpWire(t, endpoint, "", "")

	var udpCalls atomic.Int32
	udp := splitDNSWire(t, "independent", func(w mdns.ResponseWriter, q *mdns.Msg) {
		udpCalls.Add(1)
		if len(q.Question) != 1 || q.Question[0].Name != mdns.Fqdn(independent) ||
			q.Question[0].Qclass != mdns.ClassINET || q.Question[0].Qtype != mdns.TypeA {
			t.Error("unexpected question on the independent resolver")
			return
		}
		reply := new(mdns.Msg).SetReply(q)
		reply.Answer = []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
			A:   net.IP(stableIP.AsSlice()),
		}}
		if err := w.WriteMsg(reply); err != nil {
			t.Error("independent DNS answer failed", err)
		}
	})
	instance, ctx := wireNetworkBox(t, nil, []map[string]any{
		{"type": "direct", "tag": "direct"},
		first.node("http", "first"),
		second.node("http", "second"),
		{"type": "selector", "tag": "choice", "outbounds": []string{"first", "second"}, "default": "first"},
		{"type": "selector", "tag": "outer", "outbounds": []string{"choice"}},
	}, map[string]any{"dns": map[string]any{
		"servers": []any{doh, udp}, "final": "resolver", "reverse_mapping": true, "independent_cache": true,
		"rules": []any{map[string]any{"domain": []string{independent}, "action": "route", "server": "independent"}},
	}})
	router := service.FromContext[adapter.DNSRouter](ctx)
	out, found := instance.Outbound().Outbound("choice")
	selector, ok := out.(*group.Selector)
	if router == nil || !found || !ok || selector.Now() != "first" {
		t.Fatal("missing initial DNS route")
	}

	query := func(name string, want netip.Addr) {
		t.Helper()
		request := new(mdns.Msg).SetQuestion(mdns.Fqdn(name), mdns.TypeA)
		deadline, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		reply, err := router.Exchange(deadline, request, adapter.DNSQueryOptions{})
		if err != nil || reply == nil || reply.Id != request.Id || reply.Rcode != mdns.RcodeSuccess || len(reply.Answer) != 1 {
			t.Fatal("DNS exchange failed", name, err)
		}
		answer, ok := reply.Answer[0].(*mdns.A)
		if !ok || answer.Hdr.Name != mdns.Fqdn(name) || answer.Hdr.Ttl == 0 || !answer.A.Equal(net.IP(want.AsSlice())) {
			t.Fatal("unexpected or non-cacheable DNS answer", name)
		}
	}
	reverse := func(routedPresent bool) {
		t.Helper()
		if name, ok := router.LookupReverseMapping(stableIP); !ok || name != independent {
			t.Fatal("a selector change evicted the independent reverse mapping")
		}
		if name, ok := router.LookupReverseMapping(routedIP); ok != routedPresent || ok && name != routed {
			t.Fatal("reverse mapping does not belong to the current selector generation")
		}
	}
	check := func(a, b int32) {
		t.Helper()
		query(routed, routedIP)
		query(independent, stableIP)
		reverse(true)
		if questions.Load() != a+b || first.calls.Load() != a || second.calls.Load() != b || udpCalls.Load() != 1 {
			t.Fatalf("got DoH/first/second/UDP counts %d/%d/%d/%d, want %d/%d/%d/1",
				questions.Load(), first.calls.Load(), second.calls.Load(), udpCalls.Load(), a+b, a, b)
		}
	}
	choose := func(tag string) {
		t.Helper()
		if !selector.SelectOutbound(tag) || selector.Now() != tag {
			t.Fatal("selector did not commit requested member", tag)
		}
	}

	check(1, 0)
	check(1, 0) // Both positive answers must be served from cache.
	choose("first")
	reverse(true)
	check(1, 0)
	choose("second")
	reverse(false) // Check before any new question can overwrite the mapping.
	check(1, 1)
	check(1, 1)
	choose("first")
	reverse(false)
	check(2, 1)

	// No question, reverse lookup or cache reset between these two commits.
	choose("second")
	choose("first")
	reverse(false)
	check(3, 1)
	check(3, 1)
}
