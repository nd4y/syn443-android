package bridge

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/common/urltest"
)

const udpProbeQuestion = "probe.example.invalid."

func udpProbeA(owner string) *dns.A {
	return &dns.A{
		Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
		A:   net.IPv4(198, 51, 100, 9),
	}
}

// Reply to the actual datagram so even a negative answer must match the
// query ID and traverse the selected path in both directions.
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

func TestURLTestUDPDNSOverIPv6ThroughHTTPToVLESS(t *testing.T) {
	for _, tc := range []struct {
		name               string
		wantVLESS, wantDNS int32
	}{
		{"valid", 1, 1},
		{"wrong-entry-auth", 0, 0},
		{"wrong-uuid", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
			if err != nil {
				t.Fatal(err)
			}
			var entry, ingress *wireFixture
			var questions atomic.Int32
			done := make(chan error, 1)
			go func() {
				for {
					err := serveUDPProbeAnswer(target, func(m *dns.Msg) {
						questions.Add(1)
						// IPv6 is the transport. UDPTest still asks for an A record.
						m.Answer = []dns.RR{udpProbeA(udpProbeQuestion)}
					})
					if err != nil {
						done <- err
						return
					}
				}
			}()
			// Run after both boxes and both TCP listeners have retired. Drain
			// any queued datagrams before checking for bypasses and late retries.
			t.Cleanup(func() {
				defer target.Close()
				if err := target.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
					t.Error(err)
					return
				}
				select {
				case err := <-done:
					if !errors.Is(err, os.ErrDeadlineExceeded) {
						t.Error("unexpected IPv6 DNS exchange", err)
					}
				case <-time.After(2 * time.Second):
					t.Error("IPv6 DNS responder did not retire")
				}
				if entry == nil || ingress == nil {
					t.Error("incomplete proxy chain")
					return
				}
				httpCalls, vlessCalls, dnsCalls := entry.calls.Load(), ingress.calls.Load(), questions.Load()
				if httpCalls != 1 || vlessCalls != tc.wantVLESS || dnsCalls != tc.wantDNS {
					t.Errorf("unexpected IPv6 probe counts: HTTP=%d VLESS=%d DNS=%d", httpCalls, vlessCalls, dnsCalls)
				}
			})

			exit, _ := vlessWire(t, "tls")
			endpoint := net.JoinHostPort(exit["server"].(string), strconv.Itoa(exit["server_port"].(int)))
			ingress = listenWire(t, func(c net.Conn) { relayWire(c, c, endpoint) })
			exit["server_port"], exit["detour"] = ingress.listener.Addr().(*net.TCPAddr).Port, "entry"
			auth := newWireCredentials(t)
			entry = httpWire(t, ingress.listener.Addr().String(), auth.user, auth.password)
			node := entry.node("http", "entry")
			switch tc.name {
			case "wrong-entry-auth":
				auth.sentPassword = wireUUID(t)
			case "wrong-uuid":
				exit["uuid"] = wireUUID(t)
			}
			auth.configure(node)
			client := wireBox(t, exit, node)
			proxy, ok := client.Outbound().Outbound("exit")
			if !ok {
				t.Fatal("missing VLESS exit")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			delay, probeErr := urltest.UDPTest(ctx, "udp://"+target.LocalAddr().String()+"?name="+udpProbeQuestion, proxy)
			if tc.wantDNS == 1 {
				if probeErr != nil || delay == 0 {
					t.Fatal("IPv6 DNS probe failed through HTTP and VLESS", probeErr)
				}
			} else if probeErr == nil || delay != 0 {
				t.Fatal("rejected proxy path returned a UDP measurement")
			}
		})
	}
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
	a := udpProbeA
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
