package bridge

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/common/urltest"
)

const udpProbeQuestion = "probe.example.invalid."

// Reply to the actual datagram so even a negative case must match the query
// ID and traverse the selected SOCKS association in both directions.
func serveUDPProbeAnswer(target *net.UDPConn, fill func(*dns.Msg)) error {
	buf := make([]byte, 2048)
	n, remote, err := target.ReadFromUDP(buf)
	if err != nil {
		return err
	}
	var query dns.Msg
	if err = query.Unpack(buf[:n]); err != nil {
		return err
	}
	want := dns.Question{Name: udpProbeQuestion, Qtype: dns.TypeA, Qclass: dns.ClassINET}
	if query.Response || query.Opcode != dns.OpcodeQuery || len(query.Question) != 1 || query.Question[0] != want {
		return errors.New("unexpected UDP probe question")
	}
	reply := new(dns.Msg).SetReply(&query)
	fill(reply)
	packet, err := reply.Pack()
	if err != nil {
		return err
	}
	_, err = target.WriteToUDP(packet, remote)
	return err
}

func TestURLTestUDPDNSAnswer(t *testing.T) {
	const (
		q     = udpProbeQuestion
		alias = "edge.example.invalid."
		leaf  = "last.example.invalid."
	)
	header := func(owner string, kind uint16) dns.RR_Header {
		return dns.RR_Header{Name: owner, Rrtype: kind, Class: dns.ClassINET, Ttl: 30}
	}
	a := func(owner string) *dns.A {
		return &dns.A{Hdr: header(owner, dns.TypeA), A: net.IPv4(198, 51, 100, 9)}
	}
	cname := func(owner, target string) *dns.CNAME {
		return &dns.CNAME{Hdr: header(owner, dns.TypeCNAME), Target: target}
	}
	answer := func(rr ...dns.RR) func(*dns.Msg) {
		return func(m *dns.Msg) { m.Answer = rr }
	}
	for _, tc := range []struct {
		name  string
		fill  func(*dns.Msg)
		valid bool
	}{
		{"direct", answer(a(q)), true},
		{"cname_chain", answer(a(leaf), cname(alias, "LaSt.example.invalid."), cname("PROBE.example.invalid.", alias)), true},
		{"duplicate_alias", answer(cname(q, alias), cname(q, "EDGE.example.invalid."), a(alias)), true},
		{"aaaa_only", answer(&dns.AAAA{Hdr: header(q, dns.TypeAAAA), AAAA: net.ParseIP("2001:db8::9")}), false},
		{"txt_only", answer(&dns.TXT{Hdr: header(q, dns.TypeTXT), Txt: []string{"x"}}), false},
		{"unrelated_a", answer(a(leaf)), false},
		{"wrong_class", func(m *dns.Msg) {
			record := a(q)
			record.Hdr.Class = dns.ClassCHAOS
			m.Answer = []dns.RR{record}
		}, false},
		{"missing_target", answer(cname(q, alias)), false},
		{"additional_only", func(m *dns.Msg) {
			m.Answer = []dns.RR{cname(q, alias)}
			m.Extra = []dns.RR{a(alias)}
		}, false},
		{"cycle", answer(cname(q, alias), cname(alias, q), a(leaf)), false},
		{"conflicting_aliases", answer(cname(q, alias), cname(q, leaf), a(alias), a(leaf)), false},
		{"alias_and_a", answer(a(q), cname(q, alias), a(alias)), false},
		{"wrong_opcode", func(m *dns.Msg) {
			m.Opcode = dns.OpcodeNotify
			m.Answer = []dns.RR{a(q)}
		}, false},
		{"truncated", func(m *dns.Msg) {
			m.Truncated = true
			m.Answer = []dns.RR{a(q)}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			addr := target.LocalAddr().(*net.UDPAddr)
			relay, forwarded := socksUDPWire(t, addr)
			box := wireBox(t, relay.node("socks", "exit"))
			proxy, ok := box.Outbound().Outbound("exit")
			if !ok {
				t.Fatal("missing UDP exit")
			}

			deadline := time.Now().Add(3 * time.Second)
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			if err := target.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			served := make(chan error, 1)
			go func() { served <- serveUDPProbeAnswer(target, tc.fill) }()
			delay, probeErr := urltest.UDPTest(ctx, "udp://"+addr.String()+"?name="+q, proxy)
			if err := <-served; err != nil {
				t.Fatal(err)
			}
			if forwarded.Load() != 1 {
				t.Fatal("expected exactly one DNS datagram via the selected exit")
			}
			if tc.valid {
				if probeErr != nil || delay == 0 {
					t.Fatalf("valid DNS answer rejected: delay=%d err=%v", delay, probeErr)
				}
			} else if delay != 0 || probeErr == nil || probeErr.Error() != "invalid UDP probe DNS response" {
				t.Fatalf("expected DNS validation failure: delay=%d err=%v", delay, probeErr)
			}
		})
	}
}
