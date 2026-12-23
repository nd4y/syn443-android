package bridge

import (
	"context"
	"net"
	"slices"
	"sync/atomic"

	N "github.com/sagernet/sing/common/network"
)

// Optional diagnostics for an ordinary check that reached a private group through
// selectors only. Never a selection receipt, readiness vote, or exit assertion.
type routeAdaptiveDial struct {
	SchemaVersion  int      `json:"schemaVersion"`
	Group          string   `json:"group"`
	Hops           []string `json:"hops"`
	Scope          string   `json:"scope"`
	SelectionToken uint64   `json:"selectionToken"`
}

func (*routeAdaptiveDial) String() string     { return "RouteAdaptiveDial([redacted])" }
func (a *routeAdaptiveDial) GoString() string { return a.String() }

// One witness per actual call. An independent dial by a resolver or a re-used
// stream from another attempt may have exactly the same path and token.
type routeAdaptiveDialKey struct{}
type routeAdaptiveWitness struct {
	expected  *privateAdaptiveOutbound
	seen      atomic.Bool
	ambiguous atomic.Bool
	stream    atomic.Pointer[privateSelectedTCPFlow]
}

func (w *routeAdaptiveWitness) observe(o *privateAdaptiveOutbound, conn net.Conn, err error) {
	f, _ := conn.(*privateSelectedTCPFlow)
	if !w.seen.CompareAndSwap(false, true) || o != w.expected || err != nil || f == nil {
		w.ambiguous.Store(true)
		return
	}
	w.stream.Store(f)
}

// The pin lives only for the duration of runPlan. No report owns a socket,
// callback, private adapter or pool entry.
type routeAdaptivePin struct {
	node     *privateAdaptiveOutbound
	selector *privatePathSelector
	entry    *privatePoolEntry
	epoch    uint64
	dial     routeAdaptiveDial
	checks   []*routeAdaptiveWitness // at most four, until the whole result is known
}

func (r *routeRunner) adaptivePin(tag string, path []string, options map[string]string) *routeAdaptivePin {
	// Mixed static proxy layers can replace, multiplex or split the socket.
	// Do not infer the actual prefix through an opaque parent.
	if len(options) == 0 || len(path) != len(options)+1 {
		return nil
	}
	for _, id := range path[:len(path)-1] {
		node := r.nodes[tag]
		if node.Kind != "selector" || node.ID != id || node.Detour != "" || options[tag] == "" {
			return nil
		}
		tag = options[tag]
	}
	terminal := r.nodes[tag]
	if terminal.Kind != privateAdaptiveOutboundType || terminal.ID != path[len(path)-1] || terminal.Detour != "" {
		return nil
	}
	target, ok := r.lookup(tag)
	o, managed := target.(*privateAdaptiveOutbound)
	if !ok || !managed || o == nil || o.Tag() != tag {
		return nil
	}
	h, err := o.currentHub()
	if err != nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.groups[o.group]
	if h.closed || s == nil || s.pool != h.pool || s.group != o.group || s.scope != h.scope {
		return nil
	}
	s.pool.mu.Lock()
	defer s.pool.mu.Unlock()
	if s.active == nil || s.active.path == nil {
		return nil
	}
	p := &routeAdaptivePin{node: o, selector: s, entry: s.active, epoch: s.flowEpoch,
		dial: routeAdaptiveDial{SchemaVersion: 1, Group: s.group, Hops: slices.Clone(s.active.path.hops),
			Scope: s.scope, SelectionToken: s.hint.token}}
	if !p.currentLocked() {
		return nil
	}
	return p
}

func (p *routeAdaptivePin) currentLocked() bool {
	s, e, d := p.selector, p.entry, &p.dial
	return s.validLocked() && s.flowEpoch == p.epoch && s.active == e &&
		s.pool.entries[e.id] == e && !e.draining && !e.queued && !e.closed && !e.retained &&
		e.path != nil && e.path.ctx.Err() == nil && e.scope == d.Scope && s.scope == d.Scope &&
		s.group == d.Group && !s.hint.disabled && s.hint.token == d.SelectionToken &&
		d.SelectionToken > 0 && d.SelectionToken <= privateHintIntegerLimit &&
		s.pool.lease.clock() >= s.hint.lastBootMS && privateScopeID.MatchString(d.Scope) &&
		privateGroupID.MatchString(d.Group) && len(d.Hops) >= 1 && len(d.Hops) <= 4 &&
		slices.Equal(e.path.hops, d.Hops)
}

func (p *routeAdaptivePin) current() bool {
	for _, w := range p.checks {
		if w.ambiguous.Load() {
			return false
		}
	}
	p.selector.pool.mu.Lock()
	defer p.selector.pool.mu.Unlock()
	return p.currentLocked()
}

func (p *routeAdaptivePin) witness(ctx context.Context) (context.Context, *routeAdaptiveWitness) {
	w := &routeAdaptiveWitness{expected: p.node}
	p.checks = append(p.checks, w)
	return context.WithValue(ctx, routeAdaptiveDialKey{}, w), w
}

func (p *routeAdaptivePin) confirmed(w *routeAdaptiveWitness, conn net.Conn) bool {
	stream := w.stream.Swap(nil)
	if stream == nil || conn == nil || w.ambiguous.Load() || stream.selector != p.selector {
		return false
	}
	// sing's selector wraps a stream in a transparent interrupt.Conn. Both
	// directions must lead to the very same object returned to this witness.
	reader, _ := N.UnwrapReader(conn).(*privateSelectedTCPFlow)
	writer, _ := N.UnwrapWriter(conn).(*privateSelectedTCPFlow)
	if reader != stream || writer != stream {
		return false
	}
	f, _ := stream.Conn.(*privateTCPFlow)
	if f == nil || f.owner == nil || f.owner.hold == nil {
		return false
	}
	pool := p.selector.pool
	pool.mu.Lock()
	defer pool.mu.Unlock()
	hint := &f.owner.hint
	return p.currentLocked() && !stream.closed.Load() && stream.epoch == p.epoch &&
		f.owner.hold.pool == pool && f.owner.hold.entry == p.entry && !f.owner.closed.Load() &&
		hint.selector == p.selector && hint.entry == p.entry && hint.token == p.dial.SelectionToken &&
		hint.lifetime != nil && hint.lifetime.Err() == nil
}

// Recheck the selected path on read, without retaining live owner references
// in the public report or joining observations from separate probe requests.
func (r *routeRunner) currentAdaptiveDial(row routeResult) bool {
	reported := row.AdaptiveDial
	if reported == nil || !row.Complete || !row.OK || row.Code != "ok" || r.ctx == nil || r.ctx.Err() != nil || !r.allowed() {
		return false
	}
	options := map[string]string{}
	path, _ := r.path(row.outbound, options)
	if !slices.Equal(row.Path, path) {
		return false
	}
	pin := r.adaptivePin(row.outbound, path, options)
	return pin != nil && reported.SchemaVersion == 1 && reported.Scope == pin.dial.Scope &&
		reported.Group == pin.dial.Group && reported.SelectionToken == pin.dial.SelectionToken &&
		slices.Equal(reported.Hops, pin.dial.Hops)
}
