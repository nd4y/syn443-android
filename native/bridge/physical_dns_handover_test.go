// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
)

// Use the real DNS router with caching enabled. A transport-only exchange
// cannot detect a stale reply served before the local resolver is called.
func TestPhysicalDNSNetworkHandover(t *testing.T) {
	const host = "endpoint.home.example.invalid."
	const remoteHost = "remote.example.invalid."
	const ttl = 120

	for _, tc := range []struct {
		name          string
		kind          uint16
		first, second string
	}{
		{"A", mdns.TypeA, "192.0.2.21", "198.51.100.21"},
		{"AAAA", mdns.TypeAAAA, "2001:db8::21", "2001:db8::22"},
		{"NXDOMAIN", mdns.TypeA, "", "198.51.100.22"},
		{"remote", mdns.TypeA, "192.0.2.23", "198.51.100.23"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var switched atomic.Bool
			var localCalls, remoteCalls atomic.Int32
			answer := func(q *mdns.Msg) *mdns.Msg {
				r := new(mdns.Msg).SetReply(q)
				address := tc.first
				if switched.Load() {
					address = tc.second
				}
				if address == "" {
					r.Rcode = mdns.RcodeNameError
					r.Ns = []mdns.RR{&mdns.SOA{
						Hdr: mdns.RR_Header{Name: "home.example.invalid.", Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: ttl},
						Ns:  "ns.home.example.invalid.", Mbox: "admin.home.example.invalid.", Minttl: ttl,
					}}
					return r
				}
				h := mdns.RR_Header{Name: q.Question[0].Name, Rrtype: tc.kind, Class: mdns.ClassINET, Ttl: ttl}
				if tc.kind == mdns.TypeA {
					r.Answer = []mdns.RR{&mdns.A{Hdr: h, A: net.ParseIP(address).To4()}}
				} else {
					r.Answer = []mdns.RR{&mdns.AAAA{Hdr: h, AAAA: net.ParseIP(address)}}
				}
				return r
			}
			physical := dnsProtector{exchange: func(raw []byte) ([]byte, error) {
				localCalls.Add(1)
				q := new(mdns.Msg)
				if q.Unpack(raw) != nil || len(q.Question) != 1 || q.Question[0].Name != host || q.Question[0].Qtype != tc.kind {
					t.Error("unexpected question sent to physical resolver")
					return nil, errors.New("wrong physical DNS question")
				}
				return answer(q).Pack()
			}}
			remote := splitDNSWire(t, "remote", func(w mdns.ResponseWriter, q *mdns.Msg) {
				remoteCalls.Add(1)
				if len(q.Question) != 1 || q.Question[0].Name != remoteHost || q.Question[0].Qtype != tc.kind {
					t.Error("unexpected question sent to remote resolver")
					return
				}
				if err := w.WriteMsg(answer(q)); err != nil {
					t.Error(err)
				}
			})
			local := map[string]any{"type": "local", "tag": "physical"}
			instance, ctx := wireNetworkBoxWithResolver(t, nil, []map[string]any{{"type": "direct", "tag": "direct"}}, map[string]any{"dns": map[string]any{
				"servers": []any{local, remote},
				"rules":   []any{map[string]any{"domain_suffix": []string{"home.example.invalid"}, "action": "route", "server": "physical"}},
				"final":   "remote",
			}}, physical)
			router := service.FromContext[adapter.DNSRouter](ctx)
			if router == nil {
				t.Fatal("missing DNS router")
			}
			name := host
			if tc.name == "remote" {
				name = remoteHost
			}
			check := func(want string) {
				t.Helper()
				q := new(mdns.Msg).SetQuestion(name, tc.kind)
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				reply, err := router.Exchange(ctx, q, adapter.DNSQueryOptions{})
				if err != nil || reply == nil {
					t.Fatal("DNS exchange failed", err)
				}
				if want == "" {
					if reply.Rcode != mdns.RcodeNameError || len(reply.Answer) != 0 || len(reply.Ns) != 1 {
						t.Fatal("negative response or authority lost")
					}
					soa, ok := reply.Ns[0].(*mdns.SOA)
					if !ok || soa.Hdr.Ttl != 0 {
						t.Fatal("physical negative response remains cacheable")
					}
					return
				}
				if reply.Rcode != mdns.RcodeSuccess || len(reply.Answer) != 1 {
					t.Fatal("expected a single address")
				}
				rr := reply.Answer[0]
				if rr.Header().Rrtype != tc.kind || rr.Header().Name != name {
					t.Fatal("unexpected DNS record")
				}
				var got net.IP
				switch v := rr.(type) {
				case *mdns.A:
					got = v.A
				case *mdns.AAAA:
					got = v.AAAA
				}
				if !got.Equal(net.ParseIP(want)) {
					t.Fatal("wrong network's address")
				}
				if name == host && rr.Header().Ttl != 0 {
					t.Fatal("physical response remains cacheable")
				}
				if name == remoteHost && rr.Header().Ttl == 0 {
					t.Fatal("remote DNS cache was disabled")
				}
			}
			check(tc.first)
			// Exercise both directions and a second change to the same new path.
			// An NXDOMAIN must neither survive the first switch nor lose its
			// authority when the original resolver comes back.
			previous := tc.first
			for i, want := range []string{tc.second, tc.first, tc.second} {
				switched.Store(i%2 == 0)
				if name == remoteHost {
					// The old answer is cached until a network reset.
					check(previous)
					if remoteCalls.Load() != int32(i+1) {
						t.Fatal("remote response was not cached")
					}
				}
				// The wire fixture has no platform monitor. Exercise the
				// production callback order explicitly in this fixture.
				router.ResetNetwork()
				instance.Network().ResetNetwork()
				check(want)
				if name == remoteHost {
					if localCalls.Load() != 0 || remoteCalls.Load() != int32(i+2) {
						t.Fatal("remote refresh took the wrong DNS path")
					}
				} else if localCalls.Load() != int32(i+2) || remoteCalls.Load() != 0 {
					t.Fatal("local answer was reused or the question escaped the split DNS rule")
				}
				previous = want
			}
		})
	}
}
