// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
)

// BindRemoteDNS wraps only a resolver whose signed detour always terminates
// at the same managed peer. The original resolver still dials, negotiates
// its protocol, validates the response and owns all transport resources.
func BindRemoteDNS(manager adapter.OutboundManager, tag string, base adapter.DNSTransport) (adapter.DNSTransport, error) {
	if manager == nil || tag == "" || base == nil {
		return nil, errAssignment
	}
	resolver := &remoteDNS{DNSTransport: base, manager: manager, owner: tag}
	if legacy, ok := base.(adapter.LegacyDNSTransport); ok {
		return &legacyRemoteDNS{resolver, legacy}, nil
	}
	return resolver, nil
}

type legacyRemoteDNS struct {
	*remoteDNS
	adapter.LegacyDNSTransport
}

type remoteDNS struct {
	adapter.DNSTransport
	manager adapter.OutboundManager
	owner   string
	peer    atomic.Pointer[Deferred]
	closed  atomic.Bool
}

func (r *remoteDNS) Start(stage adapter.StartStage) error {
	if r.closed.Load() {
		return errAssignment
	}
	if stage != adapter.StartStateStart {
		return r.DNSTransport.Start(stage)
	}
	// The DNS manager is constructed before outbounds. Resolve just the
	// proven leaf once all outbound objects exist, as for the SDK transport.
	out, found := r.manager.Outbound(r.owner)
	peer, ok := out.(*Deferred)
	if !found || !ok || peer == nil || peer.options.ManagedNamespace == "" || peer.options.LocalNamespace != "" {
		return errAssignment
	}
	if err := r.DNSTransport.Start(stage); err != nil {
		return err
	}
	r.peer.Store(peer)
	return nil
}

func (*remoteDNS) RequiresLiveDNS() bool { return true }

func (r *remoteDNS) LookupAssignedDomain(ip netip.Addr) (string, bool) {
	if peer := r.peer.Load(); peer != nil {
		return peer.assigned.lookup(ip, time.Now())
	}
	return "", true
}

func (r *remoteDNS) Reset() {
	if peer := r.peer.Load(); peer != nil {
		peer.assigned.reset()
		defer peer.assigned.reset()
	}
	r.DNSTransport.Reset()
}

func (r *remoteDNS) Close() error {
	if r.closed.Swap(true) {
		return nil
	}
	if peer := r.peer.Load(); peer != nil {
		peer.assigned.reset()
		defer peer.assigned.reset()
	}
	return r.DNSTransport.Close()
}

func (r *remoteDNS) Exchange(ctx context.Context, message *dns.Msg) (*dns.Msg, error) {
	if r.closed.Load() || message == nil || len(message.Question) != 1 || message.Response {
		return nil, errAssignment
	}
	if !assignedAddressQuery(ctx, message) {
		return r.DNSTransport.Exchange(ctx, message)
	}
	peer := r.peer.Load()
	if peer == nil {
		return nil, errAssignment
	}
	client, err := peer.getClient()
	if err != nil {
		return nil, err
	}
	return recordAssignedAnswer(ctx, &peer.assigned, client, message.Question[0], func() (*dns.Msg, error) {
		if r.closed.Load() {
			return nil, errAssignment
		}
		return r.DNSTransport.Exchange(ctx, message)
	})
}
