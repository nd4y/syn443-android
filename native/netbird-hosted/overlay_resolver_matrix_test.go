// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/service"
)

// Each transport has its own numeric resolver and a fresh pair of application
// listeners. The receiver writes one count for every DNS query, including
// malformed packets. A delivery to an unused listener invalidates the run.
var hostedResolvers = [...]string{"tcp", "udp", "tls", "https", "quic", "h3"}

const hostedRouteCount = 4 + 2*len(hostedResolvers)

func hostedResolverID(index int) int   { return 10 + 3*index }
func hostedResolverPort(index int) int { return 18100 + hostedResolverID(index) }

func hostedNumericPair(index int) hostedRoutedPair {
	id, port := hostedResolverID(index), hostedResolverPort(index)
	return hostedRoutedPair{port - 2, port - 1, byte(id - 2), byte(id - 1)}
}

func hostedResolverCounts(root string, index, step int) bool {
	for i := range hostedResolvers {
		id := hostedResolverID(i)
		switch {
		case i < index:
			if hostedDeliveryCount(root, id) != 3 {
				return false
			}
		case i == index && step > 0:
			if hostedDeliveryCount(root, id) != step {
				return false
			}
		default:
			if _, err := os.Lstat(filepath.Join(root, "endpoint."+strconv.Itoa(id)+".deliveries")); !os.IsNotExist(err) {
				return false
			}
		}
	}
	return true
}

func hostedResolutionComplete(root string) bool {
	return hostedResolverCounts(root, len(hostedResolvers), 0)
}

func hostedResolverReply(index int, name string, address netip.Addr) func(net.Addr, []byte) []byte {
	var mu sync.Mutex
	queries := 0
	file := "endpoint." + strconv.Itoa(hostedResolverID(index)) + ".deliveries"
	return func(from net.Addr, raw []byte) []byte {
		mu.Lock()
		defer mu.Unlock()
		queries++
		var q mdns.Msg
		if os.WriteFile(file, []byte(strconv.Itoa(queries)), 0o600) != nil || queries > 3 ||
			!hostedNumericSender(from) || len(raw) > 4096 || q.Unpack(raw) != nil || q.Response || q.Truncated ||
			q.Opcode != mdns.OpcodeQuery || len(q.Question) != 1 ||
			q.Question[0] != (mdns.Question{Name: mdns.Fqdn(name), Qclass: mdns.ClassINET, Qtype: mdns.TypeA}) {
			return nil
		}
		response := new(mdns.Msg).SetReply(&q)
		response.Authoritative = true
		if queries != 2 {
			response.Answer = []mdns.RR{&mdns.A{
				Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: hostedNumericTTL},
				A:   net.IP(address.AsSlice()),
			}}
		}
		b, err := response.Pack()
		if err != nil {
			return nil
		}
		return b
	}
}

func serveHostedNumericTCP(listener net.Listener, reply func(net.Addr, []byte) []byte) {
	server := &mdns.Server{Net: "tcp", Listener: listener, ReadTimeout: 4 * time.Second, WriteTimeout: 4 * time.Second,
		Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, q *mdns.Msg) {
			raw, err := q.Pack()
			if err != nil {
				return
			}
			response := reply(w.RemoteAddr(), raw)
			if len(response) > 0 {
				_, _ = w.Write(response)
			}
		})}
	_ = server.ActivateAndServe()
}

// The userspace peer supplies a generic PacketConn, not an OS UDP socket.
func serveHostedNumericUDP(packet net.PacketConn, reply func(net.Addr, []byte) []byte) {
	buf := make([]byte, 4097)
	for {
		n, addr, err := packet.ReadFrom(buf)
		if err != nil {
			return
		}
		b := reply(addr, buf[:n])
		if len(b) == 0 || packet.SetWriteDeadline(time.Now().Add(4*time.Second)) != nil {
			return
		}
		if sent, err := packet.WriteTo(b, addr); err != nil || sent != len(b) {
			return
		}
	}
}

func (r *hostedManagedRoute) verifyNumericDNS(t *testing.T, parent, boxCtx context.Context, root string, sender netip.Addr, d *hostedPeerDNS, ingress *hostedIngress) {
	t.Helper()
	for i, protocol := range hostedResolvers {
		if !t.Run("resolver_"+protocol, func(t *testing.T) {
			r.verifyResolver(t, parent, boxCtx, root, sender, d, ingress, i)
		}) {
			t.FailNow()
		}
	}
}

// After cutting the only carrier, a repeat of each successful question
// must not reuse a positive answer or deliver a fourth query to any peer.
func (r *hostedManagedRoute) requireNumericCut(t *testing.T, parent, boxCtx context.Context, root string, d *hostedPeerDNS) {
	t.Helper()
	router := service.FromContext[adapter.DNSRouter](boxCtx)
	if router == nil {
		t.Fatal("managed DNS transport unavailable")
	}
	for _, protocol := range hostedResolvers {
		if parent.Err() != nil {
			t.Fatal("managed numeric DNS cut was not verified")
		}
		q := new(mdns.Msg).SetQuestion(mdns.Fqdn(d.name), mdns.TypeA)
		id, question := q.Id, q.Question[0]
		ctx, cancel := context.WithTimeout(parent, 2*time.Second)
		ctx = adapter.WithContext(ctx, &adapter.InboundContext{InboundType: C.TypeTun, Inbound: "tun-numeric-" + protocol})
		reply, err := router.Exchange(ctx, q, adapter.DNSQueryOptions{})
		cancel()
		failedClosed := reply == nil && err != nil || reply != nil && hostedDNSMatches(reply, id, question) &&
			(reply.Rcode == mdns.RcodeServerFailure || reply.Rcode == mdns.RcodeRefused) && len(reply.Answer) == 0
		if !failedClosed || parent.Err() != nil || d.controls.Load() != 1 || d.unexpected.Load() != 0 ||
			!hostedResolutionComplete(root) || !r.counts(root, hostedRouteCount) {
			t.Fatal("managed numeric DNS cut was not verified")
		}
	}
}
