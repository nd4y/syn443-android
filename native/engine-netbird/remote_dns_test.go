// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	boxdns "github.com/sagernet/sing-box/dns"
)

// Only the upstream wire exchange is synthetic. Model a DoH answer with a
// zero ID before the outer sing-box DNS client restores the application's ID.
type remoteDNSFixture struct {
	boxdns.TransportAdapter
	stages                    []adapter.StartStage
	resets, closes, exchanges int
	last                      byte
	beforeReply               func(*dns.Msg)
	startErr, closeErr        error
}

func newRemoteDNSFixture() *remoteDNSFixture {
	return &remoteDNSFixture{TransportAdapter: boxdns.NewTransportAdapter("https", "private-upstream", nil), last: 8}
}

func (*remoteDNSFixture) Dependencies() []string { return []string{"bootstrap", "secondary"} }
func (*remoteDNSFixture) LegacyStrategy() C.DomainStrategy {
	return C.DomainStrategyIPv4Only
}
func (*remoteDNSFixture) LegacyClientSubnet() netip.Prefix {
	return netip.MustParsePrefix("192.0.2.0/24")
}
func (b *remoteDNSFixture) Start(stage adapter.StartStage) error {
	b.stages = append(b.stages, stage)
	return b.startErr
}
func (b *remoteDNSFixture) Reset() { b.resets++ }
func (b *remoteDNSFixture) Close() error {
	b.closes++
	return b.closeErr
}
func (b *remoteDNSFixture) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	b.exchanges++
	reply := liveDNSResponse(q, b.last)
	reply.Id = 0
	if f := b.beforeReply; f != nil {
		b.beforeReply = nil
		f(reply)
	}
	return reply, nil
}

type remoteDNSView interface {
	adapter.DNSTransport
	RequiresLiveDNS() bool
	LookupAssignedDomain(netip.Addr) (string, bool)
}

func bindRemoteFixture(t *testing.T, peer *Deferred, base *remoteDNSFixture) remoteDNSView {
	t.Helper()
	manager := graphManager{nodes: make(map[string]adapter.Outbound)}
	if peer != nil {
		manager.nodes["mesh"] = peer
	}
	tr, err := BindRemoteDNS(manager, "mesh", base)
	view, ok := tr.(remoteDNSView)
	if err != nil || !ok || !view.RequiresLiveDNS() {
		t.Fatal("remote DNS wrapper missing live assignment contract")
	}
	return view
}

func requireRemoteAnswer(t *testing.T, tr remoteDNSView, ctx context.Context, last byte) {
	t.Helper()
	q := new(dns.Msg).SetQuestion(liveDNSQuestion.Name, liveDNSQuestion.Qtype)
	q.Id = 31337
	r, err := tr.Exchange(ctx, q)
	if last == 0 {
		if err == nil || r != nil {
			t.Fatal("invalid remote DNS answer escaped")
		}
		return
	}
	if err != nil || r == nil || !r.Response || r.Id != 0 || r.Rcode != dns.RcodeSuccess ||
		len(r.Question) != 1 || r.Question[0] != liveDNSQuestion || len(r.Answer) != 1 {
		t.Fatal("missing remote DNS answer")
	}
	a, ok := r.Answer[0].(*dns.A)
	if !ok || a.Hdr.Name != liveDNSQuestion.Name || a.Hdr.Ttl != 300 {
		t.Fatal("remote DNS record changed")
	}
	ip, ok := netip.AddrFromSlice(a.A)
	if !ok || ip.Unmap() != assignmentIP(last) {
		t.Fatal("wrong remote DNS address")
	}
}

func requireRemoteRoute(t *testing.T, tr remoteDNSView, last byte, name string, allowed bool) {
	t.Helper()
	if got, ok := tr.LookupAssignedDomain(assignmentIP(last)); got != name || ok != allowed {
		t.Fatal("incorrect remote DNS assignment")
	}
}

func TestRemoteDNSPreservesTransportLifecycle(t *testing.T) {
	client := &managedTransportClient{changingDNSOwner: &changingDNSOwner{last: 9}, guard: new(fakeOwner)}
	peer, sdk, _ := managedTransportPair(t, client, false)
	base := newRemoteDNSFixture()
	tr := bindRemoteFixture(t, peer, base)
	legacy, ok := tr.(adapter.LegacyDNSTransport)
	if !ok || legacy.LegacyStrategy() != base.LegacyStrategy() || legacy.LegacyClientSubnet() != base.LegacyClientSubnet() ||
		tr.Type() != base.Type() || tr.Tag() != base.Tag() || !slices.Equal(tr.Dependencies(), base.Dependencies()) {
		t.Fatal("remote DNS metadata did not survive wrapping")
	}
	stages := []adapter.StartStage{adapter.StartStateInitialize, adapter.StartStateStart, adapter.StartStatePostStart, adapter.StartStateStarted}
	for _, stage := range stages {
		if tr.Start(stage) != nil {
			t.Fatal("remote DNS stage failed")
		}
	}
	if !slices.Equal(base.stages, stages) {
		t.Fatal("remote DNS stages skipped, repeated or reordered")
	}
	ctx := managedTransportTUN(t.Context())
	requireRemoteAnswer(t, tr, ctx, 8)
	requireManagedLookup(t, sdk, 8, managedTransportName, true)
	tr.Reset()
	if base.resets != 1 || base.closes != 0 {
		t.Fatal("remote DNS reset not forwarded exactly once")
	}
	requireManagedLookup(t, sdk, 8, "", false)
	requireManagedExchange(t, sdk, ctx, 9)
	requireRemoteRoute(t, tr, 9, managedTransportName, true)
	base.closeErr = errors.New("fixture close failure")
	if !errors.Is(tr.Close(), base.closeErr) || base.closes != 1 {
		t.Fatal("remote DNS close failure not forwarded")
	}
	requireManagedLookup(t, sdk, 9, "", false)
	requireRemoteAnswer(t, tr, ctx, 0)
	if tr.Start(adapter.StartStateStart) == nil || tr.Close() != nil ||
		base.closes != 1 || base.exchanges != 1 || !slices.Equal(base.stages, stages) {
		t.Fatal("closed remote resolver was reused")
	}
	failing := newRemoteDNSFixture()
	failing.startErr = errors.New("fixture start failure")
	if !errors.Is(bindRemoteFixture(t, peer, failing).Start(adapter.StartStateStart), failing.startErr) {
		t.Fatal("remote DNS start failure not forwarded")
	}
}

func TestRemoteDNSPublishesOnlyTUNAnswersAcrossAliases(t *testing.T) {
	client := &managedTransportClient{changingDNSOwner: &changingDNSOwner{last: 9}, guard: new(fakeOwner)}
	peer, sdk, alias := managedTransportPair(t, client, false)
	base := newRemoteDNSFixture()
	tr := bindRemoteFixture(t, peer, base)
	if tr.Start(adapter.StartStateStart) != nil {
		t.Fatal("remote DNS failed to start")
	}
	requireRemoteAnswer(t, tr, t.Context(), 8)
	requireRemoteRoute(t, tr, 8, "", true)
	requireManagedLookup(t, alias, 8, "", true)
	ctx := managedTransportTUN(t.Context())
	requireRemoteAnswer(t, tr, ctx, 8)
	requireRemoteRoute(t, tr, 8, managedTransportName, true)
	requireManagedLookup(t, sdk, 8, managedTransportName, true)
	requireManagedLookup(t, alias, 8, managedTransportName, true)
	base.last = 10
	service := adapter.WithContext(t.Context(), &adapter.InboundContext{InboundType: "socks"})
	requireRemoteAnswer(t, tr, service, 10)
	requireRemoteRoute(t, tr, 10, "", true)
	requireManagedLookup(t, alias, 8, managedTransportName, true)
	requireManagedExchange(t, alias, ctx, 9)
	requireRemoteRoute(t, tr, 8, "", false)
	requireRemoteRoute(t, tr, 9, managedTransportName, true)
	if base.exchanges != 3 || client.packets != 1 {
		t.Fatal("DNS query reached the wrong resolver")
	}
	sdk.Reset()
	requireRemoteRoute(t, tr, 9, "", false)
}

func TestRemoteDNSRejectsInterruptedAnswers(t *testing.T) {
	for _, step := range []string{"cancel", "replace", "reset", "sdk-reset", "close", "wrong-name", "wrong-type"} {
		t.Run(step, func(t *testing.T) {
			guard := new(fakeOwner)
			client := &managedTransportClient{changingDNSOwner: &changingDNSOwner{last: 9}, guard: guard}
			peer, sdk, alias := managedTransportPair(t, client, false)
			base := newRemoteDNSFixture()
			tr := bindRemoteFixture(t, peer, base)
			if tr.Start(adapter.StartStateStart) != nil {
				t.Fatal("remote DNS failed to start")
			}
			live := managedTransportTUN(t.Context())
			requireManagedExchange(t, sdk, live, 9)
			ctx, cancel := context.WithCancel(live)
			defer cancel()
			base.beforeReply = func(reply *dns.Msg) {
				switch step {
				case "cancel":
					cancel()
				case "replace":
					guard.retired.Store(true)
					client.guard = new(fakeOwner)
				case "reset":
					tr.Reset()
				case "sdk-reset":
					alias.Reset()
				case "close":
					if tr.Close() != nil {
						t.Fatal("remote DNS close failed during exchange")
					}
				case "wrong-name":
					reply.Question = []dns.Question{assignmentQuestion("other.mesh.invalid.")}
					reply.Answer[0].Header().Name = reply.Question[0].Name
				case "wrong-type":
					q := liveDNSQuestion
					q.Qtype = dns.TypeAAAA
					reply.Question = []dns.Question{q}
					reply.Answer = nil
				}
			}
			requireRemoteAnswer(t, tr, ctx, 0)
			if base.beforeReply != nil || base.exchanges != 1 {
				t.Fatal("missing or repeated late remote DNS reply")
			}
			requireManagedLookup(t, alias, 8, "", true)
			requireRemoteRoute(t, tr, 8, "", true)
			if step == "replace" || step == "reset" || step == "sdk-reset" || step == "close" {
				requireManagedLookup(t, alias, 9, "", false)
			} else {
				requireManagedLookup(t, alias, 9, managedTransportName, true)
			}
			if step == "close" {
				requireRemoteAnswer(t, tr, live, 0)
				if base.closes != 1 || base.exchanges != 1 {
					t.Fatal("retired upstream handled a new request")
				}
				return
			}
			base.last = 10
			requireRemoteAnswer(t, tr, live, 10)
			requireManagedLookup(t, sdk, 10, managedTransportName, true)
			requireRemoteRoute(t, tr, 9, "", false)
		})
	}
}

func TestRemoteDNSRejectsMissingOrLocalOwner(t *testing.T) {
	client := &managedTransportClient{changingDNSOwner: &changingDNSOwner{last: 9}, guard: new(fakeOwner)}
	local, _, _ := managedTransportPair(t, client, true)
	for _, peer := range []*Deferred{nil, local} {
		base := newRemoteDNSFixture()
		tr := bindRemoteFixture(t, peer, base)
		if tr.Start(adapter.StartStateStart) == nil || len(base.stages) != 0 {
			t.Fatal("remote managed DNS accepted a missing or local peer")
		}
		requireRemoteAnswer(t, tr, managedTransportTUN(t.Context()), 0)
		if base.exchanges != 0 {
			t.Fatal("unbound resolver attempted a managed query")
		}
	}
}
