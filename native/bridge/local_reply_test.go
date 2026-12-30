// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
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
		activityPayload(r) != `{"rules":0,"flows":[]}` {
		t.Fatal("non-application data acquired a trace")
	}
	for i, choices := range [][][2]int{
		nil, {{0, 1}}, {{0, 3}}, {{2, 3}, {0, 1}},
		{{0, 1}, {2, 3}, {2, 3}}, {{0, 1}, {0, 4}}, {{0, 4}, {0, 4}}, {{0, 1}, {2, 4}},
	} {
		prior := start()
		prior.Selected(exits[0], exits[4])
		prior.Reply(3)
		confirmed := uint64(i+1)<<35 | 5
		if read() != confirmed || activityPayload(r) != fmt.Sprintf(`{"rules":0,"flows":[{"rule":-1,"outbound":0,"tcp":%d,"udp":0,"tcpReply":[4],"tcpAnswered":%d}]}`, 2*i+1, i+1) {
			t.Fatal("failed to restore the path and its cumulative count")
		}
		flow := start()
		for _, choice := range choices {
			flow.Selected(exits[choice[0]], exits[choice[1]])
		}
		flow.Reply(0)
		flow.Reply(-1)
		if read() != confirmed {
			t.Fatal("attempt with no payload changed a confirmed observation")
		}
		flow.Reply(1)
		flow.Reply(2)
		if read() != uint64(i+1)<<35 || activityPayload(r) != fmt.Sprintf(`{"rules":0,"flows":[{"rule":-1,"outbound":0,"tcp":%d,"udp":0}]}`, 2*i+2) {
			t.Fatalf("ambiguous response changed the count or exposed a path in case %d", i)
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
	// Recreate the same nonzero totals in another window. A late first
	// response from the old session must leave that new snapshot untouched.
	late := start(false, false)
	before, previous := splitActivitySnapshot(r.LocalActivity())
	a.reset()
	current := start(false, false)
	late.Reply(3)
	after, next := splitActivitySnapshot(r.LocalActivity())
	if before != `{"rules":0,"flows":[{"rule":-1,"outbound":0,"tcp":1,"udp":0}]}` ||
		after != before || previous == next {
		t.Fatal("equal totals concealed a reset or acquired a retired reply")
	}
	// A new runtime with the same plan must not restart a predictable sequence.
	other, targets := replyChoiceFixture(t)
	other.activity.ObserveRoutedFlow(C.TypeTun, nil, targets[0], false)
	if payload, id := splitActivitySnapshot(other.LocalActivity()); payload != before || id == previous || id == next {
		t.Fatal("independent runtimes shared a counter window")
	}
	current.Reply(3)
	start(true, true).Reply(5)
	old := start(false, false)
	a.reset()
	tcp := start(false, true)
	udp := start(true, false)
	old.Reply(1)
	tcp.Reply(4)
	udp.Reply(8)
	if activityPayload(r) != `{"rules":0,"flows":[{"rule":-1,"outbound":0,"tcp":1,"udp":1,"tcpReply":[3,1],"udpReply":[4],"tcpAnswered":1,"udpAnswered":1}]}` {
		t.Fatal("stale path, lost projection or crossed protocols")
	}
	start(false, false).Reply(5)
	tcp.Reply(9)
	udp.Reply(12)
	tcp.Selected(exits[0], exits[4])
	if activityPayload(r) != `{"rules":0,"flows":[{"rule":-1,"outbound":0,"tcp":2,"udp":1,"tcpReply":[4],"udpReply":[4],"tcpAnswered":2,"udpAnswered":1}]}` {
		t.Fatal("extra bytes of an older stream republished a previous path")
	}
	// Order by the observation of a first reply, not the order of the
	// dials. Both attempts use the same rule and the same transport.
	early, later := start(false, true), start(false, false)
	later.Reply(3)
	early.Reply(2)
	later.Reply(4)
	if activityPayload(r) != `{"rules":0,"flows":[{"rule":-1,"outbound":0,"tcp":4,"udp":1,"tcpReply":[3,1],"udpReply":[4],"tcpAnswered":4,"udpAnswered":1}]}` {
		t.Fatal("late first reply followed a selector snapshot instead of its own flow")
	}
	// Saturation must not freeze the selected path.
	row := &a.window.Load().rows[0]
	row.udp.Store(536870911)
	row.udpReply.Store(uint64(536870911)<<35 | 5)
	start(true, true).Reply(1)
	if activityPayload(r) != `{"rules":0,"flows":[{"rule":-1,"outbound":0,"tcp":4,"udp":536870912,"tcpReply":[3,1],"udpReply":[3,1],"tcpAnswered":4,"udpAnswered":536870911}]}` {
		t.Fatal("saturated count prevented publication of a new path")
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
	if activityPayload(r) != `{"rules":0,"flows":[{"rule":-1,"outbound":0,"tcp":0,"udp":1,"udpReply":[3,1],"udpAnswered":1}]}` {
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
			if activityPayload(live) != `{"rules":0,"flows":[{"rule":-1,"outbound":0,"tcp":1,"udp":0,"tcpReply":[2,0],"tcpAnswered":1}]}` {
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
	if activityPayload(r) != `{"rules":0,"flows":[{"rule":-1,"outbound":59,"tcp":1,"udp":0,"tcpReply":[63,62,61,60,59],"tcpAnswered":1}]}` {
		t.Fatal("incorrect maximum-length path")
	}
	// Put ordinal 64 in the highest hop field and seed the counter one
	// below saturation. Both high bits must survive further replies.
	nodes[63].Kind, nodes[63].Detour = "vless", nodes[59].Tag
	nodes[62].Kind, nodes[62].Detour = "direct", ""
	r, exits = replyTestRuntime(t, nodes, nil)
	start(63).Reply(1)
	row := &r.activity.window.Load().rows[0]
	row.tcp.Store(math.MaxInt32 - 1)
	row.tcpReply.Store(uint64(536870910)<<35 | row.tcpReply.Load()&localReplyPathMask)
	for range 2 {
		r.activity.ObserveRoutedFlow(C.TypeTun, nil, exits[63], false).Reply(2)
		if activityPayload(r) != `{"rules":0,"flows":[{"rule":-1,"outbound":63,"tcp":2147483647,"udp":0,"tcpReply":[62,61,60,59,63],"tcpAnswered":536870911}]}` {
			t.Fatal("answer or decision counter overflowed into the path")
		}
	}
	// A count without a path, a path without a count, excess answers and
	// invalid ordinals must all suppress both fields.
	row.tcp.Store(1)
	for _, word := range []uint64{1 << 35, 1, 2<<35 | 1, 1<<35 | 65, 1<<35 | 128, 1<<35 | 129} {
		row.tcpReply.Store(word)
		if activityPayload(r) != `{"rules":0,"flows":[{"rule":-1,"outbound":63,"tcp":1,"udp":0}]}` {
			t.Fatal("invalid reply pair reached the snapshot")
		}
	}

	r, exits = replyChoiceFixture(t)
	var wg sync.WaitGroup
	// Two callbacks race for the same first bytes while many distinct
	// traces publish to the same rule. Each must count exactly once.
	ready := make(chan struct{})
	for i := range 128 {
		f := r.activity.ObserveRoutedFlow(C.TypeTun, nil, exits[0], i%2 == 0)
		f.Selected(exits[0], exits[4])
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-ready
				f.Reply(7)
			}()
		}
	}
	close(ready)
	wg.Wait()
	if activityPayload(r) != `{"rules":0,"flows":[{"rule":-1,"outbound":0,"tcp":64,"udp":64,"tcpReply":[4],"udpReply":[4],"tcpAnswered":64,"udpAnswered":64}]}` {
		t.Fatal("concurrent first replies lost or duplicated a session")
	}
	r.activity.reset()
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
				if _, id := splitActivitySnapshot(raw); raw != "" && (id == "" || !json.Valid([]byte(raw))) {
					t.Error("torn activity snapshot")
				}
			}
		}()
	}
	wg.Wait()
}
