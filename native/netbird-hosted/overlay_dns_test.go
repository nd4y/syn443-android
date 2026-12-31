// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/service"
)

// The two TCP endpoints, optional UDP listener and DNS record must identify
// the same receiver. This handoff stays in the fixture's private directory.
type hostedPeerReady struct {
	Endpoints [2]netip.AddrPort
	Name      string
	UDP       netip.AddrPort `json:",omitzero"`
}

const hostedControlName = "physical-control.example.invalid"
const hostedUnassignedName = "withdrawn.no-assignment.invalid"

var hostedDNSLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func hostedDNSName(raw string) string {
	name := strings.ToLower(strings.TrimSuffix(raw, "."))
	// Match the complete name visible in the sender's bounded status.
	if len(name) > 96 || name == hostedControlName || name == hostedUnassignedName || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return ""
	}
	for _, label := range strings.Split(name, ".") {
		if !hostedDNSLabel.MatchString(label) {
			return ""
		}
	}
	return name
}

type hostedAssignedNames interface {
	LookupAssignedDomain(netip.Addr) (string, bool)
}

type hostedPeerDNS struct {
	name       string
	controls   atomic.Int32
	unexpected atomic.Int32
	assigned   hostedAssignedNames
}

func (d *hostedPeerDNS) requireAssignment(t *testing.T, address netip.Addr, name string, allowed bool) {
	t.Helper()
	if d.assigned == nil {
		t.Fatal("managed DNS transport unavailable")
	}
	if got, ok := d.assigned.LookupAssignedDomain(address); got != name || ok != allowed {
		t.Fatal("managed DNS peer identity did not match")
	}
}

func newHostedPeerDNS(t *testing.T, name string) *hostedPeerDNS {
	t.Helper()
	if name == "" || hostedDNSName(name) != name {
		t.Fatal("second SDK peer did not supply a valid DNS name")
	}
	d := &hostedPeerDNS{name: name}
	// Registered before the box. Count late lookups even on failure or
	// after disabling the only VLESS ingress and retiring its owner.
	t.Cleanup(func() {
		if d.unexpected.Load() != 0 || d.controls.Load() > 1 {
			t.Error("unexpected physical DNS exchange")
		}
	})
	return d
}

func (d *hostedPeerDNS) network() map[string]any {
	return map[string]any{"dns": map[string]any{
		"servers": []any{
			map[string]any{"type": "local", "tag": "physical"},
			map[string]any{"type": "netbird", "tag": "mesh-dns", "outbound": "mesh"},
		},
		"rules": []any{map[string]any{"domain": []string{d.name, hostedUnassignedName}, "action": "route", "server": "mesh-dns"}},
		"final": "physical",
	}}
}

// The physical resolver has exactly one positive control. Never forward a
// question to the host or retain its contents, including on malformed input.
func (d *hostedPeerDNS) physical(packet []byte) ([]byte, error) {
	var q mdns.Msg
	if q.Unpack(packet) != nil || q.Response || q.Opcode != mdns.OpcodeQuery ||
		len(q.Question) != 1 || q.Question[0] != (mdns.Question{Name: mdns.Fqdn(hostedControlName), Qtype: mdns.TypeA, Qclass: mdns.ClassINET}) {
		d.unexpected.Add(1)
		return nil, net.ErrClosed
	}
	d.controls.Add(1)
	r := new(mdns.Msg).SetReply(&q)
	r.Answer = []mdns.RR{&mdns.A{
		Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET},
		A:   net.IPv4(192, 0, 2, 19),
	}}
	return r.Pack()
}

func hostedDNSAnswer(ctx context.Context, exchange func(context.Context, *mdns.Msg) (*mdns.Msg, error),
	name string, kind uint16, address netip.Addr) bool {
	return hostedDNSReply(ctx, exchange, name, kind, address) != nil
}

func hostedDNSReply(ctx context.Context, exchange func(context.Context, *mdns.Msg) (*mdns.Msg, error),
	name string, kind uint16, address netip.Addr) *mdns.Msg {
	q := new(mdns.Msg).SetQuestion(mdns.Fqdn(name), kind)
	id, question := q.Id, q.Question[0]
	r, err := exchange(ctx, q)
	if err != nil || ctx.Err() != nil || !hostedDNSMatches(r, id, question) || !hostedDNSRecord(r, question, address) {
		return nil
	}
	return r
}

func hostedDNSMatches(r *mdns.Msg, id uint16, question mdns.Question) bool {
	return r != nil && r.Response && !r.Truncated && r.Id == id && r.Opcode == mdns.OpcodeQuery &&
		len(r.Question) == 1 && r.Question[0] == question
}

func hostedDNSRecord(r *mdns.Msg, question mdns.Question, address netip.Addr) bool {
	if r.Rcode != mdns.RcodeSuccess {
		return false
	}
	if question.Qtype == mdns.TypeAAAA {
		// Both SDK peers are IPv4-only. An existing peer must return NODATA.
		return len(r.Answer) == 0
	}
	if question.Qtype != mdns.TypeA || len(r.Answer) != 1 {
		return false
	}
	record, ok := r.Answer[0].(*mdns.A)
	return ok && record.Hdr.Name == question.Name && record.Hdr.Rrtype == question.Qtype &&
		record.Hdr.Class == mdns.ClassINET && record.A.Equal(net.IP(address.AsSlice()))
}

func (d *hostedPeerDNS) verify(t *testing.T, parent, boxCtx context.Context, address netip.Addr) netip.Addr {
	t.Helper()
	return d.verifyForPath(t, parent, boxCtx, address, "vless", "exit", true)
}

func (d *hostedPeerDNS) verifyForPath(t *testing.T, parent, boxCtx context.Context, address netip.Addr, mode, proxy string, relayed bool) netip.Addr {
	t.Helper()
	if !hostedPeerAssignment(address, mode, proxy, relayed, d.name) {
		t.Fatal("managed DNS peer identity did not match")
	}
	manager := service.FromContext[adapter.DNSTransportManager](boxCtx)
	router := service.FromContext[adapter.DNSRouter](boxCtx)
	if manager == nil || router == nil || manager.Default() == nil || manager.Default().Tag() != "physical" {
		t.Fatal("managed DNS transport unavailable")
	}
	mesh, found := manager.Transport("mesh-dns")
	if !found || mesh.Type() != "netbird" {
		t.Fatal("managed DNS transport unavailable")
	}
	if mode == "vless" {
		d.assigned, _ = mesh.(hostedAssignedNames)
		d.requireAssignment(t, address, "", true)
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	routed := func(ctx context.Context, q *mdns.Msg) (*mdns.Msg, error) {
		// Only the app's routed query owns TUN metadata. Keep the independent
		// SDK exchanges below on their original, unannotated context.
		ctx = adapter.WithContext(ctx, &adapter.InboundContext{InboundType: C.TypeTun, Inbound: "tun-in"})
		return router.Exchange(ctx, q, adapter.DNSQueryOptions{})
	}
	if d.controls.Load() != 0 || d.unexpected.Load() != 0 {
		t.Fatal("unexpected physical DNS exchange before control")
	}
	if !hostedDNSAnswer(ctx, routed, hostedControlName, mdns.TypeA, netip.AddrFrom4([4]byte{192, 0, 2, 19})) ||
		d.controls.Load() != 1 {
		t.Fatal("physical DNS control failed")
	}
	d.requireZoneBoundary(t, ctx, mesh.Exchange)
	d.requireZoneBoundary(t, ctx, routed)
	// Ask the real SDK adapter independently so a locally synthesized AAAA
	// response cannot stand in for the overlay's answer. Then use normal rules.
	if !hostedDNSAnswer(ctx, mesh.Exchange, d.name, mdns.TypeA, address) {
		t.Fatal("SDK peer DNS A mismatch")
	}
	if mode == "vless" {
		d.requireAssignment(t, address, "", true)
	}
	if !hostedDNSAnswer(ctx, mesh.Exchange, d.name, mdns.TypeAAAA, address) {
		t.Fatal("SDK peer DNS AAAA mismatch")
	}
	if mode == "vless" {
		d.requireAssignment(t, address, "", true)
	}
	positive := hostedDNSReply(ctx, routed, d.name, mdns.TypeA, address)
	if positive == nil {
		t.Fatal("routed peer DNS A mismatch")
	}
	resolved, ok := netip.AddrFromSlice(positive.Answer[0].(*mdns.A).A)
	if !ok || resolved.Unmap() != address {
		t.Fatal("routed peer DNS A mismatch")
	}
	if mode == "vless" {
		d.requireAssignment(t, address, d.name, true)
	}
	if !hostedDNSAnswer(ctx, routed, d.name, mdns.TypeAAAA, address) {
		t.Fatal("routed peer DNS AAAA mismatch")
	}
	if mode == "vless" {
		// An empty AAAA response must not retire the live A assignment.
		d.requireAssignment(t, address, d.name, true)
	}
	if d.controls.Load() != 1 || d.unexpected.Load() != 0 {
		t.Fatal("unexpected physical DNS exchange")
	}
	if !hostedPeerAssignment(address, mode, proxy, relayed, d.name) {
		t.Fatal("managed DNS peer identity did not match")
	}
	return resolved.Unmap()
}

// This name is covered by the private DNS rule but absent from the SDK's
// assigned zones. Use the same enabled cache and physical control in both
// modes. A lookup error or an empty successful answer is not a refusal.
func (d *hostedPeerDNS) requireZoneBoundary(t *testing.T, ctx context.Context, exchange func(context.Context, *mdns.Msg) (*mdns.Msg, error)) {
	t.Helper()
	for _, kind := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
		q := new(mdns.Msg).SetQuestion(mdns.Fqdn(hostedUnassignedName), kind)
		id, question := q.Id, q.Question[0]
		r, err := exchange(ctx, q)
		if err != nil || ctx.Err() != nil || !hostedDNSMatches(r, id, question) || r.Rcode != mdns.RcodeRefused || len(r.Answer) != 0 {
			t.Fatal("unassigned private DNS did not return a matching refusal")
		}
		if d.controls.Load() != 1 || d.unexpected.Load() != 0 {
			t.Fatal("unexpected physical DNS exchange")
		}
	}
}

// Closing the VLESS entry can leave a local record in the SDK peer map.
// One fresh router query checks DNS isolation only. Reachability still
// requires the independent nonce exchange.
func (d *hostedPeerDNS) verifyAfterCut(t *testing.T, parent, boxCtx context.Context, address netip.Addr) {
	t.Helper()
	router := service.FromContext[adapter.DNSRouter](boxCtx)
	if router == nil {
		t.Fatal("managed DNS transport unavailable")
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	q := new(mdns.Msg).SetQuestion(mdns.Fqdn(d.name), mdns.TypeA)
	id, question := q.Id, q.Question[0]
	r, err := router.Exchange(ctx, q, adapter.DNSQueryOptions{DisableCache: true})
	if d.controls.Load() != 1 || d.unexpected.Load() != 0 {
		t.Fatal("unexpected physical DNS exchange")
	}
	if ctx.Err() == nil {
		if r == nil && errors.Is(err, net.ErrClosed) {
			return
		}
		if err == nil && hostedDNSMatches(r, id, question) {
			refused := r.Rcode == mdns.RcodeRefused || r.Rcode == mdns.RcodeServerFailure
			if hostedDNSRecord(r, question, address) || refused && len(r.Answer) == 0 {
				return
			}
		}
	}
	t.Fatal("closed VLESS peer DNS check failed")
}
