// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

var _ adapter.RoutedFlowTracker = (*localActivity)(nil)

// One-based local ordinals, zero for "no detour". Only the group membership
// mask and fixed detours are needed once the SDK has built the exit objects.
type localReplyNode struct {
	members uint64
	via     int32
	direct  bool
	vless   bool
}

type localReplyGraph [65]localReplyNode

func localReplyNodes(nodes []probeOutbound, rendered []option.Outbound) *localReplyGraph {
	if len(nodes) == 0 || len(nodes) > 64 || len(rendered) > len(nodes) {
		return nil
	}
	index := make(map[string]int32, len(nodes))
	for i, node := range nodes {
		if node.Tag == "" || index[node.Tag] != 0 {
			return nil
		}
		index[node.Tag] = int32(i + 1)
	}
	graph := new(localReplyGraph)
	for i, out := range rendered {
		node := nodes[i]
		if node.Kind != out.Type || node.Tag != out.Tag {
			return nil
		}
		item := &graph[i+1]
		switch node.Kind {
		case "selector", "urltest":
			if node.Detour != "" || len(node.Members) == 0 || len(node.Members) > 64 {
				return nil
			}
			for _, name := range node.Members {
				id := index[name]
				if id == 0 || item.members&(1<<(id-1)) != 0 {
					return nil
				}
				item.members |= 1 << (id - 1)
			}
		case "direct":
			item.direct = node.Detour == ""
		case "vless":
			if node.Detour != "" {
				// A multiplexed or split carrier can predate this flow. Its
				// current group selection is not evidence about that carrier.
				v, ok := out.Options.(*option.VLESSOutboundOptions)
				if !ok || v == nil || v.Detour != node.Detour || v.Multiplex != nil && v.Multiplex.Enabled ||
					v.Transport != nil && v.Transport.Type != C.V2RayTransportTypeWebsocket {
					continue
				}
				item.via = index[node.Detour]
				if item.via == 0 {
					return nil
				}
			}
			item.vless = true
		}
	}
	return graph
}

// A trace lives in one dial context. A group can delegate through another
// group, or the chosen exit can itself dial through a group. Follow exactly
// those edges, once each. No lookups of mutable selector state are involved.
type localReplyTrace struct {
	done   atomic.Bool
	mu     sync.Mutex
	nodes  *localReplyGraph
	ids    map[adapter.Outbound]int32
	target *atomic.Uint64
	next   int32
	seen   uint64
	path   uint64
	depth  int
	hops   int
}

func (a *localActivity) ObserveRoutedFlow(inbound string, rule adapter.Rule, exit adapter.Outbound, udp bool) adapter.RoutedFlow {
	if inbound != C.TypeTun {
		return nil
	}
	row := a.record(rule, exit, udp)
	if row == nil || a.replies == nil {
		return nil
	}
	target := &row.tcpReply
	if udp {
		target = &row.udpReply
	}
	trace := &localReplyTrace{nodes: a.replies, ids: a.exits, target: target}
	trace.advance(row.exit.Load())
	if trace.next < 0 {
		return nil // An unsupported top-level exit can never have a confirmed path.
	}
	return trace
}

func (t *localReplyTrace) advance(id int32) {
	for id > 0 && id <= 64 && t.depth <= 16 {
		mask := uint64(1) << (id - 1)
		if t.seen&mask != 0 {
			break
		}
		t.seen |= mask
		t.depth++
		node := t.nodes[id]
		if node.members != 0 {
			t.next = id
			return
		}
		if node.vless {
			t.hops++
		}
		if t.hops > 4 || !(node.direct || node.vless) {
			break
		}
		// Traverse exit to entry. The least significant field is the
		// entry, so the reader emits the application-facing path in order.
		t.path = t.path<<7 | uint64(id)
		id = node.via
		if id == 0 {
			t.next = 0
			return
		}
	}
	t.next = -1
}

func (t *localReplyTrace) Selected(group, member adapter.Outbound) {
	if t.done.Load() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done.Load() {
		return
	}
	id := t.ids[member]
	if t.next <= 0 || t.ids[group] != t.next || id <= 0 || id > 64 ||
		t.nodes[t.next].members&(1<<(id-1)) == 0 {
		// Foreign, repeated or competing dials cannot identify the winner.
		t.next = -1
		return
	}
	t.advance(id)
}

func (t *localReplyTrace) Reply(bytes int64) {
	if bytes <= 0 || t.done.Load() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done.Load() {
		return
	}
	t.done.Store(true)
	if t.next != 0 {
		t.path = 0 // An ambiguous new reply must not reaffirm an earlier path.
	}
	t.target.Store(t.path)
	// Long-lived or pooled carriers need only the atomic fast path now.
	t.nodes, t.ids, t.target = nil, nil, nil
}

func localReplyIndices(path uint64) []int {
	var result []int
	for path != 0 {
		result = append(result, int(path&127)-1)
		path >>= 7
	}
	return result
}
