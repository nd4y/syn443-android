// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/service"
)

const hostedNumericTTL = 120

// Use the same source pinned by the independent TCP echo for DNS and for
// the post-refresh application connection. UDP checks it in hostedUDPEcho.
func hostedNumericSender(source net.Addr) bool {
	var observed netip.AddrPort
	switch a := source.(type) {
	case *net.TCPAddr:
		if a == nil || a.Zone != "" || a.Port <= 0 || a.Port > 65535 {
			return false
		}
		observed = a.AddrPort()
	case *net.UDPAddr:
		if a == nil || a.Zone != "" || a.Port <= 0 || a.Port > 65535 {
			return false
		}
		observed = a.AddrPort()
	default:
		return false
	}
	raw, err := os.ReadFile("accepted")
	sender, parseErr := netip.ParseAddr(string(raw))
	return err == nil && parseErr == nil && sender.Is4() && sender.IsGlobalUnicast() &&
		observed.Addr().Unmap() == sender
}

// Keep the real SDK assignment and the numeric resolver on the same name.
// A second live name for the same IP must be rejected by the managed owner.
func (r *hostedManagedRoute) verifyResolver(t *testing.T, parent, boxCtx context.Context,
	root string, sender netip.Addr, d *hostedPeerDNS, ingress *hostedIngress, index int) {
	t.Helper()
	manager := service.FromContext[adapter.DNSTransportManager](boxCtx)
	router := service.FromContext[adapter.DNSRouter](boxCtx)
	if manager == nil || router == nil || d.assigned == nil {
		t.Fatal("managed DNS transport unavailable")
	}
	protocol := hostedResolvers[index]
	defer func() {
		if t.Failed() {
			hostedReadStage(t, root, protocol)
		}
	}()
	pair := hostedNumericPair(index)
	completed := 4 + 2*index
	transport, found := manager.Transport("numeric-" + protocol)
	remote, ok := transport.(interface {
		hostedAssignedNames
		RequiresLiveDNS() bool
	})
	if !found || !ok || !remote.RequiresLiveDNS() {
		t.Fatal("managed DNS transport unavailable")
	}
	check := func(want string, allowed bool) {
		t.Helper()
		for _, resolver := range []hostedAssignedNames{d.assigned, remote} {
			if name, live := resolver.LookupAssignedDomain(r.peer); name != want || live != allowed {
				t.Fatal("managed numeric DNS assignment mismatch")
			}
		}
	}
	stable := func() bool {
		return parent.Err() == nil && d.controls.Load() == 1 && d.unexpected.Load() == 0 &&
			hostedDeliveryCount(root, 1) == 1 && hostedDeliveryCount(root, 2) == 2 &&
			hostedPeerAssignment(r.peer, "vless", "exit", true, d.name)
	}
	if !hostedResolverCounts(root, index, 0) ||
		!r.counts(root, completed) || !stable() {
		t.Fatal("managed numeric DNS route changed delivery counts")
	}
	check(d.name, true)
	var resolved netip.Addr
	for step := 1; step <= 3; step++ {
		q := new(mdns.Msg).SetQuestion(mdns.Fqdn(d.name), mdns.TypeA)
		id, question := q.Id, q.Question[0]
		before := ingress.forwarded.Load()
		ctx, cancel := context.WithTimeout(parent, 5*time.Second)
		ctx = adapter.WithContext(ctx, &adapter.InboundContext{InboundType: C.TypeTun, Inbound: "tun-numeric-" + protocol})
		// The production transport must bypass the cache without a caller override.
		reply, err := router.Exchange(ctx, q, adapter.DNSQueryOptions{})
		expired := ctx.Err() != nil
		cancel()
		// Keep the first cause. A raw SDK or TLS error can include the
		// hostname or payload and must never enter a public report.
		switch {
		case expired:
			t.Fatal("numeric DNS deadline")
		case err != nil:
			var certificate *tls.CertificateVerificationError
			var block *net.OpError
			var timeout net.Error
			switch {
			case errors.Is(err, syscall.EMSGSIZE):
				t.Fatal("numeric DNS packet too large")
			case errors.As(err, &certificate):
				t.Fatal("numeric DNS certificate error")
			case errors.As(err, &timeout) && timeout.Timeout():
				t.Fatal("numeric DNS transport timeout")
			case errors.As(err, &block):
				t.Fatal("numeric DNS socket error")
			default:
				t.Fatal("numeric DNS transport error")
			}
		case reply == nil || reply.Id != id:
			t.Fatal("numeric DNS response identity")
		case !hostedDNSMatches(reply, id, question) || reply.Rcode != mdns.RcodeSuccess:
			t.Fatal("numeric DNS response rejected")
		case !hostedResolverCounts(root, index, step):
			t.Fatal("numeric DNS peer counts")
		case ingress.forwarded.Load() <= before:
			t.Fatal("numeric DNS inactive carrier")
		case !stable():
			t.Fatal("numeric DNS network changed")
		}
		if step == 2 {
			if len(reply.Answer) != 0 {
				t.Fatal("managed numeric DNS exchange failed")
			}
			check("", false)
			// A stale address must not fall through to the otherwise valid /32.
			for _, udp := range []bool{false, true} {
				drop := func(err error) bool { return errors.Is(err, tun.ErrDrop) }
				if hostedRouterExchange(parent, r.router, resolved, pair, udp, drop) != "" ||
					!r.counts(root, completed) || !stable() {
					t.Fatal("managed numeric DNS withdrawal did not stop routing")
				}
			}
			check("", false)
			continue
		}
		if !hostedDNSRecord(reply, question, r.peer) || reply.Answer[0].Header().Ttl == 0 {
			t.Fatal("managed numeric DNS exchange failed")
		}
		ip, valid := netip.AddrFromSlice(reply.Answer[0].(*mdns.A).A)
		if !valid || ip.Unmap() != r.peer {
			t.Fatal("managed numeric DNS exchange failed")
		}
		resolved = ip.Unmap()
		check(d.name, true)
	}
	r.check(t, parent, root, sender, resolved, d, ingress, pair)
	check(d.name, true)
	if !stable() || !r.counts(root, completed+2) || !hostedResolverCounts(root, index, 3) {
		t.Fatal("managed numeric DNS route changed delivery counts")
	}
}
