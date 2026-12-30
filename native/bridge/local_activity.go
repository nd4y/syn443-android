// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"math"
	"net"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	N "github.com/sagernet/sing/common/network"
)

// The pinned router passes the same rule and outbound objects that it
// registered at construction. Only those identities and ordinals are needed.
// Neither the connection nor the inbound metadata is retained.
type localActivity struct {
	rules   map[adapter.Rule]int
	exits   map[adapter.Outbound]int32
	replies *localReplyGraph
	lease   *leaseGuard
	done    <-chan struct{}
	retired bool // routes.mu, shared with Start and local owner retirement
	window  atomic.Pointer[localActivityWindow]
}

type localActivityWindow struct {
	id   string
	rows []localActivityCount
}

type localActivityCount struct {
	exit               atomic.Int32 // outbound index + 1, zero until the first match
	tcp, udp           atomic.Int32
	tcpReply, udpReply atomic.Uint64
}

func newLocalActivity(rules []adapter.Rule, count int, cfg *routeProbeConfig, routes *routeRunner, lease *leaseGuard) *localActivity {
	// protectWireGuardInbound prepends exactly one reject for a WG endpoint.
	// Its rule must neither acquire an application index nor become the default.
	guards := len(cfg.Endpoints)
	if count < 0 || count > 512 || guards > 1 || len(rules) != guards+count {
		return nil
	}
	nodes := cfg.allNodes()
	if len(nodes) == 0 || len(nodes) > 64 {
		return nil
	}
	a := &localActivity{
		rules: map[adapter.Rule]int{nil: 0}, // slot zero is route.final
		exits: make(map[adapter.Outbound]int32, len(nodes)),
		lease: lease, done: routes.ctx.Done(),
	}
	for i, rule := range rules[guards:] {
		if _, exists := a.rules[rule]; exists {
			return nil
		}
		a.rules[rule] = i + 1
	}
	for i, node := range nodes {
		exit, found := routes.lookup(node.Tag)
		if !found || exit == nil {
			return nil
		}
		if _, exists := a.exits[exit]; exists {
			return nil
		}
		a.exits[exit] = int32(i + 1)
	}
	return a
}

func (a *localActivity) freshWindow() *localActivityWindow {
	// Generate once per counter window, including same-interface Wi-Fi changes.
	// The marker has no relationship to a device, network or engine session.
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil
	}
	return &localActivityWindow{id: hex.EncodeToString(nonce[:]), rows: make([]localActivityCount, len(a.rules))}
}

func (a *localActivity) reset() {
	if a == nil {
		return
	}
	if old := a.window.Load(); old != nil {
		// A racing Stop must never publish another live window.
		a.window.CompareAndSwap(old, a.freshWindow())
	}
}

func (a *localActivity) current() *localActivityWindow {
	if a == nil {
		return nil
	}
	w := a.window.Load()
	if w == nil {
		return nil
	}
	state := a.lease.state.Load()
	if state == nil || state.expired || state.deadline != 0 {
		return nil
	}
	select {
	case <-a.done:
		return nil
	default:
		return w
	}
}

// This callback runs before the SDK delegates to a group or dials a socket.
// It records a routing decision only, without locking the route control path.
func (a *localActivity) record(rule adapter.Rule, outbound adapter.Outbound, udp bool) *localActivityCount {
	window := a.current()
	if window == nil {
		return nil
	}
	slot, known := a.rules[rule]
	exit := a.exits[outbound]
	if !known || exit == 0 {
		return nil
	}
	row := &window.rows[slot]
	if row.exit.Load() == 0 {
		row.exit.CompareAndSwap(0, exit)
	}
	if row.exit.Load() != exit {
		return nil // A local rule has one fixed top-level exit.
	}
	counter := &row.tcp
	if udp {
		counter = &row.udp
	}
	for {
		n := counter.Load()
		if n == math.MaxInt32 || counter.CompareAndSwap(n, n+1) {
			return row
		}
	}
}

func (a *localActivity) RoutedConnection(_ context.Context, conn net.Conn, m adapter.InboundContext, rule adapter.Rule, exit adapter.Outbound) net.Conn {
	if m.InboundType == C.TypeTun {
		a.record(rule, exit, false)
	}
	return conn
}

func (a *localActivity) RoutedPacketConnection(_ context.Context, conn N.PacketConn, m adapter.InboundContext, rule adapter.Rule, exit adapter.Outbound) N.PacketConn {
	if m.InboundType == C.TypeTun {
		a.record(rule, exit, true)
	}
	return conn
}

type localActivityFlow struct {
	Rule        int   `json:"rule"`
	Outbound    int32 `json:"outbound"`
	TCP         int32 `json:"tcp"`
	UDP         int32 `json:"udp"`
	TCPReply    []int `json:"tcpReply,omitempty"`
	UDPReply    []int `json:"udpReply,omitempty"`
	TCPAnswered int32 `json:"tcpAnswered,omitempty"`
	UDPAnswered int32 `json:"udpAnswered,omitempty"`
}

// LocalActivity reports TUN decisions in Android's rendered rule order. A
// group index identifies a decision. Optional paths identify the first
// nonempty replies observed most recently for that rule and transport.
// Answered counts cover all confirmed paths since the window opened.
func (e *Runtime) LocalActivity() string {
	if e == nil {
		return ""
	}
	a := e.activity
	window := a.current()
	if window == nil {
		return ""
	}
	report := struct {
		Rules  int                 `json:"rules"`
		Flows  []localActivityFlow `json:"flows"`
		Window string              `json:"window"`
	}{len(window.rows) - 1, []localActivityFlow{}, window.id}
	for i := range window.rows {
		row := &window.rows[i]
		// Each first reply follows its decision. Read the packed pairs
		// first so the observed totals cannot exceed the decision counts.
		tcpReply, udpReply := row.tcpReply.Load(), row.udpReply.Load()
		tcp, udp := row.tcp.Load(), row.udp.Load()
		if tcp != 0 || udp != 0 {
			flow := localActivityFlow{Rule: i - 1, Outbound: row.exit.Load() - 1, TCP: tcp, UDP: udp}
			flow.TCPReply, flow.TCPAnswered = localReplySummary(tcpReply, tcp)
			flow.UDPReply, flow.UDPAnswered = localReplySummary(udpReply, udp)
			report.Flows = append(report.Flows, flow)
		}
	}
	data, err := json.Marshal(report)
	if err != nil || a.current() != window {
		return ""
	}
	return string(data)
}
