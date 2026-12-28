// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"encoding/json"
	"strconv"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

func replyTestRuntime(t *testing.T, nodes []probeOutbound, rendered []option.Outbound) (*Runtime, []adapter.Outbound) {
	t.Helper()
	cfg := &routeProbeConfig{Outbounds: nodes}
	runner := activityTestRunner(cfg)
	lease := &leaseGuard{}
	if err := lease.set(0); err != nil {
		t.Fatal(err)
	}
	a := newLocalActivity(nil, 0, cfg, runner, lease)
	if a == nil {
		t.Fatal("invalid fixture")
	}
	var exits []adapter.Outbound
	for _, node := range nodes {
		exit, ok := runner.lookup(node.Tag)
		if !ok {
			t.Fatal("fixture exit missing")
		}
		exits = append(exits, exit)
	}
	if rendered == nil {
		for _, node := range nodes {
			typed := option.Outbound{Tag: node.Tag, Type: node.Kind}
			if node.Kind == "vless" {
				options := &option.VLESSOutboundOptions{}
				options.Detour = node.Detour
				typed.Options = options
			}
			rendered = append(rendered, typed)
		}
	}
	a.replies = localReplyNodes(nodes, rendered)
	if a.replies == nil {
		t.Fatal("missing reply graph")
	}
	a.window.Store(a.freshWindow())
	return &Runtime{activity: a}, exits
}

func replyChoiceFixture(t *testing.T) (*Runtime, []adapter.Outbound) {
	t.Helper()
	return replyTestRuntime(t, []probeOutbound{
		{Tag: "choice", Kind: "selector", Members: []string{"proxy", "bypass"}},
		{Tag: "proxy", Kind: "vless", Detour: "pool"},
		{Tag: "pool", Kind: "urltest", Members: []string{"entry"}},
		{Tag: "entry", Kind: "vless"},
		{Tag: "bypass", Kind: "direct"},
	}, nil)
}

func TestLocalReplyIgnoresIncompleteAndAmbiguousChoices(t *testing.T) {
	r, exits := replyChoiceFixture(t)
	start := func() adapter.RoutedFlow {
		flow := r.activity.ObserveRoutedFlow(C.TypeTun, nil, exits[0], false)
		if flow == nil {
			t.Fatal("missing trace")
		}
		return flow
	}
	read := func() uint64 { return r.activity.window.Load().rows[0].tcpReply.Load() }
	if r.activity.ObserveRoutedFlow("internal", nil, exits[0], true) != nil ||
		r.activity.ObserveRoutedFlow(C.TypeTun, &activityTestRule{}, exits[0], false) != nil ||
		r.LocalActivity() != `{"rules":0,"flows":[]}` {
		t.Fatal("non-application data acquired a trace")
	}
	for i, choices := range [][][2]int{
		nil, {{0, 1}}, {{0, 3}}, {{2, 3}, {0, 1}},
		{{0, 1}, {2, 3}, {2, 3}}, {{0, 1}, {0, 4}}, {{0, 4}, {0, 4}}, {{0, 1}, {2, 4}},
	} {
		prior := start()
		prior.Selected(exits[0], exits[4])
		prior.Reply(3)
		if read() != 5 {
			t.Fatal("failed to publish the previous path")
		}
		flow := start()
		for _, choice := range choices {
			flow.Selected(exits[choice[0]], exits[choice[1]])
		}
		flow.Reply(0)
		flow.Reply(-1)
		if read() != 5 {
			t.Fatal("attempt with no payload changed a confirmed observation")
		}
		flow.Reply(1)
		if read() != 0 {
			t.Fatalf("ambiguous response attributed in case %d", i)
		}
	}
}

func TestLocalReplyRetiresWithWindowAndKeepsTransportsSeparate(t *testing.T) {
	r, exits := replyChoiceFixture(t)
	a := r.activity
	start := func(udp bool, chain bool) adapter.RoutedFlow {
		f := a.ObserveRoutedFlow(C.TypeTun, nil, exits[0], udp)
		if chain {
			f.Selected(exits[0], exits[1])
			f.Selected(exits[2], exits[3])
		} else {
			f.Selected(exits[0], exits[4])
		}
		return f
	}
	old := start(false, false)
	a.reset()
	tcp := start(false, true)
	udp := start(true, false)
	old.Reply(1)
	tcp.Reply(4)
	udp.Reply(8)
	if r.LocalActivity() != `{"rules":0,"flows":[{"rule":-1,"outbound":0,"tcp":1,"udp":1,"tcpReply":[3,1],"udpReply":[4]}]}` {
		t.Fatal("stale path, lost projection or crossed protocols")
	}
	start(false, false).Reply(5)
	tcp.Reply(9)
	tcp.Selected(exits[0], exits[4])
	if r.LocalActivity() != `{"rules":0,"flows":[{"rule":-1,"outbound":0,"tcp":2,"udp":1,"tcpReply":[4],"udpReply":[4]}]}` {
		t.Fatal("extra bytes of an older stream republished a previous path")
	}
	// Order by the observation of a first reply, not the order of the
	// dials. Both attempts use the same rule and the same transport.
	early, later := start(false, true), start(false, false)
	later.Reply(3)
	early.Reply(2)
	later.Reply(4)
	if r.LocalActivity() != `{"rules":0,"flows":[{"rule":-1,"outbound":0,"tcp":4,"udp":1,"tcpReply":[3,1],"udpReply":[4]}]}` {
		t.Fatal("late first reply followed a selector snapshot instead of its own flow")
	}
	stopped := start(true, true)
	a.window.Store(nil)
	stopped.Reply(1)
	if r.LocalActivity() != "" {
		t.Fatal("late packet reactivated a stopped owner")
	}
}

func TestLocalReplyExcludesNestedDialAndSharedCarrier(t *testing.T) {
	r, exits := replyChoiceFixture(t)
	first := r.activity.ObserveRoutedFlow(C.TypeTun, nil, exits[0], true)
	ctx := adapter.WithRoutedFlow(context.Background(), first)
	dial, reply := adapter.TakeRoutedReply(ctx)
	if reply == nil {
		t.Fatal("no application reply callback")
	}
	if _, child := adapter.TakeRoutedReply(dial); child != nil {
		t.Fatal("a child connection could count its own handshake")
	}
	adapter.ObserveRouteChoice(dial, exits[0], exits[1])
	adapter.ObserveRouteChoice(dial, exits[2], exits[3])
	if r.activity.window.Load().rows[0].udpReply.Load() != 0 {
		t.Fatal("selected members claimed an unobserved reply")
	}
	reply(5)
	if r.LocalActivity() != `{"rules":0,"flows":[{"rule":-1,"outbound":0,"tcp":0,"udp":1,"udpReply":[3,1]}]}` {
		t.Fatal("nested selection was not associated with its application")
	}
	nodes := []probeOutbound{
		{Tag: "shared", Kind: "vless", Detour: "group"},
		{Tag: "group", Kind: "selector", Members: []string{"next"}},
		{Tag: "next", Kind: "direct"},
	}
	for _, mode := range []string{"multiplex", "disabled", "xhttp", "ws"} {
		v := &option.VLESSOutboundOptions{}
		v.Detour = "group"
		if mode == "multiplex" || mode == "disabled" {
			v.Multiplex = &option.OutboundMultiplexOptions{Enabled: mode == "multiplex"}
		} else {
			v.Transport = &option.V2RayTransportOptions{Type: mode}
		}
		live, ids := replyTestRuntime(t, nodes, []option.Outbound{
			{Type: "vless", Tag: "shared", Options: v},
			{Type: "selector", Tag: "group"},
			{Type: "direct", Tag: "next"},
		})
		f := live.activity.ObserveRoutedFlow(C.TypeTun, nil, ids[0], false)
		if (f != nil) != (mode == "ws" || mode == "disabled") {
			t.Fatal("could not separate per-flow and shared carriers")
		}
		if f != nil {
			f.Selected(ids[1], ids[2])
			f.Reply(1)
			if live.LocalActivity() != `{"rules":0,"flows":[{"rule":-1,"outbound":0,"tcp":1,"udp":0,"tcpReply":[2,0]}]}` {
				t.Fatal("a per-flow carrier lost its direct entry")
			}
		}
	}
}

func TestLocalReplyBoundsAndConcurrentObservation(t *testing.T) {
	nodes := make([]probeOutbound, 64)
	for i := range nodes {
		nodes[i] = probeOutbound{Tag: strconv.Itoa(i), Kind: "direct"}
	}
	for i := 59; i <= 62; i++ {
		nodes[i].Kind, nodes[i].Detour = "vless", nodes[i+1].Tag
	}
	nodes[58].Kind, nodes[58].Detour = "vless", nodes[59].Tag
	nodes[57].Kind, nodes[57].Detour = "vless", nodes[57].Tag
	nodes[56].Kind = "netbird"
	nodes[55].Kind = "wireguard"
	r, exits := replyTestRuntime(t, nodes, nil)
	start := func(index int) adapter.RoutedFlow {
		r.activity.reset()
		return r.activity.ObserveRoutedFlow(C.TypeTun, nil, exits[index], false)
	}
	for i := 55; i < 59; i++ {
		if start(i) != nil {
			t.Fatal("unsupported endpoint, cycle or fifth proxy acquired a trace")
		}
	}
	start(59).Reply(1)
	if r.LocalActivity() != `{"rules":0,"flows":[{"rule":-1,"outbound":59,"tcp":1,"udp":0,"tcpReply":[63,62,61,60,59]}]}` {
		t.Fatal("incorrect maximum-length path")
	}
	r, exits = replyChoiceFixture(t)
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 96 {
				f := r.activity.ObserveRoutedFlow(C.TypeTun, nil, exits[0], i%2 == 0)
				f.Selected(exits[0], exits[4])
				wg.Add(1)
				go func() {
					defer wg.Done()
					f.Selected(exits[2], exits[3])
					f.Reply(7)
				}()
				f.Reply(42)
				if i%13 == 0 {
					r.activity.reset()
				}
				raw := r.LocalActivity()
				if raw != "" && !json.Valid([]byte(raw)) {
					t.Error("torn activity snapshot")
				}
			}
		}()
	}
	wg.Wait()
}
