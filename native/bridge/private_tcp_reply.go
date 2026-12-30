// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"math"
	"net"
	"slices"
	"sort"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	N "github.com/sagernet/sing/common/network"
)

// Only routed TCP from the actual TUN directly to this box's managed group
// qualifies. A probe, resolver, control channel or enclosing static proxy
// must not lend its traffic to a selected route.
type privateReplyTracker struct{ ref *privateAdaptiveReference }
type privateReplyRoute struct{ node *privateAdaptiveOutbound }

var _ adapter.RoutedFlowTracker = (*privateReplyTracker)(nil)

func (t *privateReplyTracker) ObserveRoutedFlow(inbound string, _ adapter.Rule, outbound adapter.Outbound, udp bool) adapter.RoutedFlow {
	o, _ := outbound.(*privateAdaptiveOutbound)
	if udp || inbound != C.TypeTun || o == nil || o.ref == nil || o.ref != t.ref {
		return nil
	}
	return &privateReplyRoute{node: o}
}

func (*privateReplyTracker) RoutedConnection(_ context.Context, conn net.Conn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	return conn
}

func (*privateReplyTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	return conn
}

// An unknown wrapper cannot establish the exact socket. Group selection and
// outgoing bytes alone are never evidence of a reply.
func (*privateReplyRoute) Selected(adapter.Outbound, adapter.Outbound) {}
func (*privateReplyRoute) Reply(int64)                                 {}

// The connection manager binds only the outer dial's winning stream. A failed
// parallel dial or a child transport can never write a counter through it.
func (f *privateSelectedTCPFlow) BindRoutedReply(flow adapter.RoutedFlow) N.CountFunc {
	route, _ := flow.(*privateReplyRoute)
	if route == nil || route.node == nil || f == nil || f.selector == nil || route.node.group != f.selector.group {
		return nil
	}
	s := f.selector
	p := s.pool
	if route.node.ref == nil || p.ctx.Value(privateAdaptiveReferenceKey{}) != route.node.ref {
		return nil
	}
	inner, _ := f.Conn.(*privateTCPFlow)
	if inner == nil || inner.owner == nil || inner.owner.hold == nil {
		return nil
	}
	var counted atomic.Bool
	return func(n int64) {
		if n <= 0 || !counted.CompareAndSwap(false, true) {
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		base := inner.owner
		pin := &base.hint
		if !s.validLocked() || f.closed.Load() || base.closed.Load() || f.epoch != s.flowEpoch ||
			base.hold.pool != p || base.hold.entry != s.active || s.active == nil ||
			pin.selector != s || pin.entry != s.active || pin.token == 0 || pin.token != s.hint.token ||
			pin.lifetime == nil || pin.lifetime.Err() != nil || s.hint.disabled {
			return
		}
		now := p.lease.clock()
		r := &s.hint.replies
		if now <= 0 || now < s.hint.lastBootMS || now < r.last {
			return
		}
		if r.answered < math.MaxInt32 {
			r.answered++
		}
		r.last = now
	}
}

// Bounded to one pair per selector. clearLocked resets both fields even on
// same-path reconfirmation. No address, bytes, payload or request is retained.
type privateReplyCount struct {
	answered int32
	last     int64
}

type privateTCPReply struct {
	Dial            routeAdaptiveDial `json:"dial"`
	Answered        int32             `json:"answered"`
	CompletedBootMS int64             `json:"completedBootMs"`
}

func (privateTCPReply) String() string     { return "PrivateTCPReply([redacted])" }
func (r privateTCPReply) GoString() string { return r.String() }

// Diagnostic only: this observation must never extend a lease, probe or
// selection lifetime. The age starts at the first response of the last session.
func (p *privatePathPool) tcpRepliesLocked(now int64) []privateTCPReply {
	var rows []privateTCPReply
	if len(p.selectors) > privateGroupLimit {
		return nil
	}
	for _, s := range p.selectors {
		r := s.hint.replies
		e := s.active
		if r.answered <= 0 || r.last <= 0 || now < r.last || now-r.last > 60_000 || !s.validLocked() ||
			s.hint.disabled || s.hint.token == 0 || now < s.hint.lastBootMS || e == nil || p.entries[e.id] != e ||
			e.scope != s.scope || e.closed || e.retained || e.draining || e.queued || e.path == nil || e.path.ctx.Err() != nil {
			continue
		}
		rows = append(rows, privateTCPReply{Dial: routeAdaptiveDial{SchemaVersion: 1, Group: s.group,
			Hops: slices.Clone(e.path.hops), Scope: s.scope, SelectionToken: s.hint.token},
			Answered: r.answered, CompletedBootMS: r.last})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Dial.Group < rows[j].Dial.Group })
	return rows
}
