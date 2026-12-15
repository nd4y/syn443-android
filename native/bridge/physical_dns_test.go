package bridge

import (
	"context"
	"errors"
	mdns "github.com/miekg/dns"
	"net"
	"testing"
	"time"
)

type dnsProtector struct{ exchange func([]byte) ([]byte, error) }

func (d dnsProtector) PhysicalInterfaces() (string, error) { return "", nil }

func (d dnsProtector) Protect(int32) error                  { return nil }
func (d dnsProtector) ExchangeDNS(q []byte) ([]byte, error) { return d.exchange(q) }
func TestPhysicalDNSPreservesQuestionAndRejectsMismatchedReplies(t *testing.T) {
	q := new(mdns.Msg)
	q.SetQuestion("example.invalid.", mdns.TypeA)
	mismatch := false
	transport := physicalDNS{resolver: dnsProtector{func(raw []byte) ([]byte, error) {
		request := new(mdns.Msg)
		if err := request.Unpack(raw); err != nil {
			return nil, err
		}
		response := new(mdns.Msg)
		response.SetReply(request)
		if mismatch {
			response.Id++
		}
		return response.Pack()
	}}}
	response, err := transport.Exchange(context.Background(), q)
	if err != nil || response.Id != q.Id || response.Question[0] != q.Question[0] {
		t.Fatal("valid response lost")
	}
	mismatch = true
	if _, err = transport.Exchange(context.Background(), q); err == nil {
		t.Fatal("mismatched response accepted")
	}
}
func TestPhysicalDNSCancellationAndFailuresFailClosed(t *testing.T) {
	calls := 0
	transport := physicalDNS{resolver: dnsProtector{func([]byte) ([]byte, error) { calls++; return nil, errors.New("unavailable") }}}
	q := new(mdns.Msg)
	q.SetQuestion("example.invalid.", mdns.TypeAAAA)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := transport.Exchange(ctx, q); err == nil || calls != 0 {
		t.Fatal("cancelled query crossed platform")
	}
	if _, err := transport.Exchange(context.Background(), q); err == nil || calls != 1 {
		t.Fatal("platform failure ignored")
	}
	q.Question = nil
	if _, err := transport.Exchange(context.Background(), q); err == nil || calls != 1 {
		t.Fatal("empty query crossed platform")
	}
}
func TestPhysicalDNSRejectsMalformedAndOversizedPlatformAnswers(t *testing.T) {
	for _, answer := range [][]byte{{1, 2, 3}, make([]byte, 65536)} {
		transport := physicalDNS{resolver: dnsProtector{func([]byte) ([]byte, error) { return answer, nil }}}
		q := new(mdns.Msg)
		q.SetQuestion("example.invalid.", mdns.TypeA)
		if _, err := transport.Exchange(context.Background(), q); err == nil {
			t.Fatal("invalid answer accepted")
		}
	}
}

func TestPhysicalDNSRejectsReplyAfterReset(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	transport := &physicalDNS{resolver: dnsProtector{func(raw []byte) ([]byte, error) {
		q := new(mdns.Msg)
		if err := q.Unpack(raw); err != nil {
			return nil, err
		}
		close(entered)
		<-release
		return new(mdns.Msg).SetReply(q).Pack()
	}}}
	go func() {
		_, err := transport.Exchange(context.Background(), new(mdns.Msg).SetQuestion("delayed.example.invalid.", mdns.TypeA))
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("resolver was never called")
	}
	transport.Reset()
	close(release)
	select {
	case err := <-done:
		if err == nil || err.Error() != "physical network changed during DNS query" {
			t.Fatal("late reply was accepted or failed for a different reason", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("exchange did not finish after network reset")
	}
}

func TestPhysicalDNSScopePreservesRecordData(t *testing.T) {
	q := new(mdns.Msg).SetQuestion("test.example.invalid.", mdns.TypeA)
	old := new(mdns.Msg).SetReply(q)
	h := func(kind uint16) mdns.RR_Header {
		return mdns.RR_Header{Name: q.Question[0].Name, Rrtype: kind, Class: mdns.ClassINET, Ttl: 90}
	}
	old.Answer = []mdns.RR{&mdns.A{Hdr: h(mdns.TypeA), A: net.IPv4(192, 0, 2, 20)}}
	old.Ns = []mdns.RR{&mdns.SOA{Hdr: h(mdns.TypeSOA), Ns: "ns.example.invalid.", Mbox: "hostmaster.example.invalid.", Minttl: 70}}
	old.Extra = []mdns.RR{&mdns.AAAA{Hdr: h(mdns.TypeAAAA), AAAA: net.ParseIP("2001:db8::19")}}
	old.SetEdns0(1232, true)
	packet, err := old.Pack()
	if err != nil {
		t.Fatal(err)
	}
	d := &physicalDNS{resolver: dnsProtector{func([]byte) ([]byte, error) { return packet, nil }}}
	r, err := d.Exchange(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if r.Answer[0].Header().Ttl != 0 || r.Ns[0].Header().Ttl != 0 || r.Extra[0].Header().Ttl != 0 ||
		r.Ns[0].(*mdns.SOA).Minttl != 70 || r.IsEdns0() == nil || !r.IsEdns0().Do() || r.IsEdns0().UDPSize() != 1232 ||
		r.Answer[0].(*mdns.A).A.String() != "192.0.2.20" {
		t.Fatal("physical reply leaked network lifetime or corrupted DNS data")
	}
	if signedDNSMessage(r) {
		t.Fatal("EDNS was treated as a message signature")
	}
	for _, record := range []mdns.RR{&mdns.TSIG{Hdr: h(mdns.TypeTSIG)}, &mdns.SIG{RRSIG: mdns.RRSIG{Hdr: h(mdns.TypeSIG)}}} {
		signed := &mdns.Msg{Extra: []mdns.RR{record}}
		if !signedDNSMessage(signed) {
			t.Fatal("signature marker missed")
		}
	}
}
