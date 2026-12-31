// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	boxdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
)

// The transport and the sing-box DNS client are the production types. Only
// the peer's wire response and the independent physical control are synthetic.
type changingDNSOwner struct {
	peerClient
	last           byte
	retired        bool
	calls, packets int
}

var errTestGone = errors.New("retired test DNS owner")

func (o *changingDNSOwner) getClient() (peerClient, error) {
	o.calls++
	if o.retired {
		return nil, errTestGone
	}
	return o, nil
}

func (o *changingDNSOwner) ExchangeDNS(_ context.Context, b []byte) ([]byte, error) {
	o.packets++
	var q dns.Msg
	if q.Unpack(b) != nil || len(q.Question) != 1 || q.Question[0] != liveDNSQuestion {
		return nil, errors.New("unexpected peer question")
	}
	return liveDNSResponse(&q, o.last).Pack()
}

var liveDNSQuestion = dns.Question{Name: "resource.mesh.invalid.", Qclass: dns.ClassINET, Qtype: dns.TypeA}

func liveDNSResponse(q *dns.Msg, last byte) *dns.Msg {
	r := new(dns.Msg).SetReply(q)
	hdr := dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}
	if last != 0 {
		r.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(192, 0, 2, last)}}
	} else {
		r.Rcode = dns.RcodeNameError
		hdr.Name = "mesh.invalid."
		hdr.Rrtype = dns.TypeSOA
		r.Ns = []dns.RR{&dns.SOA{Hdr: hdr, Ns: "ns.mesh.invalid.", Mbox: "hostmaster.mesh.invalid.", Serial: 1, Minttl: 300}}
	}
	return r
}

type ordinaryCacheControl struct {
	adapter.DNSTransport
	calls int
}

func (*ordinaryCacheControl) Tag() string  { return "ordinary" }
func (*ordinaryCacheControl) Type() string { return "local" }
func (c *ordinaryCacheControl) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	c.calls++
	return liveDNSResponse(q, 19), nil
}

func TestOverlayExchangeUsesCurrentAssignment(t *testing.T) {
	verifyLiveDNSAssignments(t, false)
}

func TestOverlayLookupUsesCurrentAssignment(t *testing.T) {
	verifyLiveDNSAssignments(t, true)
}

func verifyLiveDNSAssignments(t *testing.T, lookup bool) {
	t.Helper()
	for _, independent := range []bool{false, true} {
		client := boxdns.NewClient(boxdns.ClientOptions{IndependentCache: independent, Logger: log.NewNOPFactory().Logger()})
		client.Start()
		ctx := context.Background()
		opt := adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}
		owner := &changingDNSOwner{}
		transport := &dnsTransport{TransportAdapter: boxdns.NewTransportAdapter(Type, "mesh", nil), peer: owner}
		control := new(ordinaryCacheControl)
		read := func(tr adapter.DNSTransport) (netip.Addr, error) {
			if lookup {
				addresses, err := client.Lookup(ctx, tr, liveDNSQuestion.Name, opt, nil)
				if err != nil && len(addresses) == 0 {
					return netip.Addr{}, err
				}
				if err != nil || len(addresses) != 1 {
					t.Fatal("unexpected lookup result")
				}
				return addresses[0].Unmap(), nil
			}
			q := new(dns.Msg).SetQuestion(liveDNSQuestion.Name, liveDNSQuestion.Qtype)
			r, err := client.Exchange(ctx, tr, q, opt, nil)
			if err != nil && r == nil {
				return netip.Addr{}, err
			}
			if err != nil || r == nil || !r.Response || len(r.Question) != 1 || r.Question[0] != liveDNSQuestion {
				t.Fatal("unexpected wire reply")
			}
			if r.Rcode == dns.RcodeNameError && len(r.Answer) == 0 && len(r.Ns) == 1 {
				return netip.Addr{}, boxdns.RcodeError(r.Rcode)
			}
			if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
				t.Fatal("unexpected address count")
			}
			record, ok := r.Answer[0].(*dns.A)
			if !ok || (tr == transport && record.Hdr.Ttl != 300) {
				t.Fatal("unexpected address or changed owner TTL")
			}
			ip, ok := netip.AddrFromSlice(record.A)
			if !ok {
				t.Fatal("invalid address")
			}
			return ip.Unmap(), nil
		}
		expect := func(tr adapter.DNSTransport, last byte) {
			t.Helper()
			ip, err := read(tr)
			if err != nil || ip != netip.AddrFrom4([4]byte{192, 0, 2, last}) {
				t.Fatalf("incorrect live answer for shared=%v lookup=%v", !independent, lookup)
			}
		}

		// Seed the same question through a different transport. Even the shared
		// cache must not answer a private query or receive a private response.
		expect(control, 19)
		expect(control, 19)
		if control.calls != 1 {
			t.Fatal("positive cache control failed")
		}
		owner.last = 8
		expect(transport, 8)
		owner.last = 9
		expect(transport, 9)
		owner.last = 0
		if ip, err := read(transport); ip.IsValid() || !errors.Is(err, boxdns.RcodeError(dns.RcodeNameError)) {
			t.Fatal("withdrawn zone returned a stale address")
		}
		owner.retired = true
		if ip, err := read(transport); ip.IsValid() || !errors.Is(err, errTestGone) {
			t.Fatal("negative cache masked owner retirement")
		}
		owner.retired = false
		owner.last = 11
		expect(transport, 11)
		expect(control, 19)
		if owner.calls != 5 || owner.packets != 4 || control.calls != 1 {
			t.Fatal("wrong number of resolver calls")
		}
	}
}
