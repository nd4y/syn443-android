// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	boxdns "github.com/sagernet/sing-box/dns"
)

// Keep the SDK's structural method signature. The wire responder can finish
// a packet even when the owner or the caller has retired in the meantime.
type managedTransportClient struct {
	*changingDNSOwner
	guard assignmentGuard
	after func()
}

func (c *managedTransportClient) DNSAssignment() interface{ Current() bool } {
	return c.guard
}

func (c *managedTransportClient) ExchangeDNS(ctx context.Context, b []byte) ([]byte, error) {
	raw, err := c.changingDNSOwner.ExchangeDNS(ctx, b)
	if f := c.after; f != nil && err == nil {
		c.after = nil
		f()
	}
	return raw, err
}

func managedTransportPair(t *testing.T, client peerClient, local bool) (*Deferred, *dnsTransport, *dnsTransport) {
	t.Helper()
	options := OutboundOptions{ConnectionMode: "direct"}
	if local {
		options.LocalNamespace = "netbird/" + strings.Repeat("a", 64)
	} else {
		options.ManagedNamespace = "managed-netbird/" + strings.Repeat("A", 43)
	}
	out := &Outbound{ctx: t.Context(), options: options, client: client, ready: true}
	peer := &Deferred{Outbound: out, current: out, ctx: t.Context(), options: options}
	manager := graphManager{nodes: map[string]adapter.Outbound{"mesh": peer}}
	start := func(tag string) *dnsTransport {
		tr := &dnsTransport{TransportAdapter: boxdns.NewTransportAdapter(Type, tag, nil), manager: manager, outboundTag: "mesh"}
		if tr.Start(adapter.StartStateStart) != nil || tr.peer != peer {
			t.Fatal("DNS alias did not bind the deferred peer")
		}
		return tr
	}
	return peer, start("primary"), start("alias")
}

func managedTransportTUN(ctx context.Context) context.Context {
	return adapter.WithContext(ctx, &adapter.InboundContext{InboundType: C.TypeTun, Inbound: "tun-in"})
}

// A zero expectation requires a refused exchange with no usable reply.
func requireManagedExchange(t *testing.T, tr *dnsTransport, ctx context.Context, want byte) {
	t.Helper()
	q := new(dns.Msg).SetQuestion(liveDNSQuestion.Name, liveDNSQuestion.Qtype)
	r, err := tr.Exchange(ctx, q)
	if want == 0 {
		if r != nil || !errors.Is(err, errAssignment) {
			t.Fatal("unowned managed DNS answer was not refused")
		}
		return
	}
	if err != nil || r == nil || !r.Response || r.Id != q.Id || r.Rcode != dns.RcodeSuccess ||
		len(r.Question) != 1 || r.Question[0] != liveDNSQuestion || len(r.Answer) != 1 {
		t.Fatal("missing peer DNS answer")
	}
	a, ok := r.Answer[0].(*dns.A)
	if !ok || a.Hdr.Name != liveDNSQuestion.Name || a.Hdr.Ttl != 300 {
		t.Fatal("peer DNS record changed")
	}
	ip, ok := netip.AddrFromSlice(a.A)
	if !ok || ip.Unmap() != assignmentIP(want) {
		t.Fatal("wrong peer DNS address")
	}
}

func requireManagedLookup(t *testing.T, tr *dnsTransport, last byte, name string, allowed bool) {
	t.Helper()
	if got, ok := tr.LookupAssignedDomain(assignmentIP(last)); got != name || ok != allowed {
		t.Fatal("incorrect managed DNS route or permission")
	}
}

const managedTransportName = "resource.mesh.invalid"

func TestManagedTransportSharesOnlyPeerAssignments(t *testing.T) {
	ctx := managedTransportTUN(t.Context())
	client := &managedTransportClient{changingDNSOwner: &changingDNSOwner{last: 8}, guard: new(fakeOwner)}
	_, primary, alias := managedTransportPair(t, client, false)
	// A second runtime may use the same namespace and tags.
	other := &managedTransportClient{changingDNSOwner: &changingDNSOwner{last: 9}, guard: new(fakeOwner)}
	_, independent, _ := managedTransportPair(t, other, false)
	requireManagedLookup(t, alias, 8, "", true)
	requireManagedExchange(t, primary, ctx, 8)
	requireManagedLookup(t, primary, 8, managedTransportName, true)
	requireManagedLookup(t, alias, 8, managedTransportName, true)
	requireManagedLookup(t, independent, 8, "", true)
	requireManagedExchange(t, independent, ctx, 9)
	requireManagedLookup(t, primary, 9, "", true)
	client.last = 10
	requireManagedExchange(t, alias, ctx, 10)
	requireManagedLookup(t, primary, 8, "", false)
	requireManagedLookup(t, primary, 10, managedTransportName, true)
	requireManagedLookup(t, independent, 9, managedTransportName, true)
	requireManagedLookup(t, independent, 10, "", true)
	if client.packets != 2 || other.packets != 1 {
		t.Fatal("peer refresh did not use independent live exchanges")
	}
}

func TestManagedTransportFencesInterruptedExchange(t *testing.T) {
	for _, step := range []string{"interface", "reset", "close", "replace", "cancel"} {
		t.Run(step, func(t *testing.T) {
			guard := new(fakeOwner)
			client := &managedTransportClient{changingDNSOwner: &changingDNSOwner{last: 8}, guard: guard}
			peer, primary, alias := managedTransportPair(t, client, false)
			live := managedTransportTUN(t.Context())
			requireManagedExchange(t, primary, live, 8)
			requireManagedLookup(t, alias, 8, managedTransportName, true)
			ctx, cancel := context.WithCancel(live)
			defer cancel()
			client.last = 9
			// Interleave the transition after packet serialization and before
			// Exchange can commit. No scheduler timing or retries are needed.
			client.after = func() {
				switch step {
				case "interface":
					peer.InterfaceUpdated()
				case "reset":
					alias.Reset()
				case "close":
					if primary.Close() != nil {
						t.Fatal("DNS transport did not close")
					}
				case "replace":
					guard.retired.Store(true)
					client.guard = new(fakeOwner)
				case "cancel":
					cancel()
				}
			}
			requireManagedExchange(t, primary, ctx, 0)
			if client.after != nil || client.packets != 2 {
				t.Fatal("late packet never reached the exchange boundary")
			}
			requireManagedLookup(t, alias, 9, "", true)
			if step == "cancel" {
				// Cancelling one caller must not revoke a previous live answer.
				requireManagedLookup(t, alias, 8, managedTransportName, true)
			} else {
				requireManagedLookup(t, alias, 8, "", false)
			}
			client.last = 10
			requireManagedExchange(t, alias, live, 10)
			requireManagedLookup(t, alias, 10, managedTransportName, true)
			requireManagedLookup(t, alias, 8, "", false)
			requireManagedLookup(t, alias, 9, "", true)
		})
	}
}

func TestManagedTransportIgnoresServiceAndLocalQueries(t *testing.T) {
	client := &managedTransportClient{changingDNSOwner: &changingDNSOwner{last: 8}, guard: new(fakeOwner)}
	_, primary, alias := managedTransportPair(t, client, false)
	requireManagedExchange(t, primary, t.Context(), 8)
	requireManagedLookup(t, alias, 8, "", true)
	ctx := managedTransportTUN(t.Context())
	requireManagedExchange(t, primary, ctx, 8)
	client.last = 9
	service := adapter.WithContext(t.Context(), &adapter.InboundContext{InboundType: "socks"})
	requireManagedExchange(t, alias, service, 9)
	requireManagedLookup(t, primary, 8, managedTransportName, true)
	requireManagedLookup(t, primary, 9, "", true)
	local, source, sibling := managedTransportPair(t, client, true)
	requireManagedExchange(t, source, ctx, 9)
	requireManagedLookup(t, sibling, 9, "", true)
	expectAssignment(t, &local.assigned, 9, time.Now(), "", true)
	if client.packets != 4 {
		t.Fatal("missing service or local DNS response")
	}
}

func TestManagedTransportRequiresLiveAssignmentGuard(t *testing.T) {
	old := new(fakeOwner)
	old.retired.Store(true)
	for _, step := range []string{"unsupported", "missing", "retired"} {
		t.Run(step, func(t *testing.T) {
			wire := &changingDNSOwner{last: 8}
			var client peerClient = wire
			if step == "missing" {
				client = &managedTransportClient{changingDNSOwner: wire}
			} else if step == "retired" {
				client = &managedTransportClient{changingDNSOwner: wire, guard: old}
			}
			_, primary, alias := managedTransportPair(t, client, false)
			requireManagedExchange(t, primary, managedTransportTUN(t.Context()), 0)
			requireManagedLookup(t, alias, 8, "", true)
			if wire.packets != 0 {
				t.Fatal("managed query reached a peer without a current assignment")
			}
			requireManagedExchange(t, primary, t.Context(), 8)
			requireManagedLookup(t, alias, 8, "", true)
		})
	}
}
