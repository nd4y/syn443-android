// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

// Use the actual box router with TUN metadata. Hold the server's first
// application byte until the path has been inspected or replaced.
func TestPrivateTCPReplyRequiresWinningRoutedStream(t *testing.T) {
	type gate struct{ send chan struct{} }
	requests := make(chan gate)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	target := listenWire(t, func(c net.Conn) {
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return
		} // TCP-only probe
		next := gate{make(chan struct{})}
		select {
		case requests <- next:
		case <-ctx.Done():
			return
		}
		select {
		case <-next.send:
		case <-ctx.Done():
			return
		}
		if _, err := c.Write(b[:]); err == nil {
			_, _ = io.Copy(c, c)
		}
	})
	address := target.listener.Addr().String()
	exitA, exitB := httpWire(t, address, "", ""), httpWire(t, address, "", "")
	entryA, entryB := socksWire(t, exitA.listener.Addr().String()), socksWire(t, exitB.listener.Addr().String())
	ref, instance := privateAdaptiveOutboundFixture(t, map[string]string{"managed": "inside"}, nil)
	catalogue := privateAdaptiveOutboundCatalogue(t, ref.ctx, instance.Router(), map[string]map[string]any{
		"a1": entryA.node("socks", "a1"), "a2": exitA.node("http", "a2"),
		"b1": entryB.node("socks", "b1"), "b2": exitB.node("http", "b2"),
	})
	a, b := []string{"a1", "a2"}, []string{"b1", "b2"}
	metadata := privateAdaptiveMetadata(t, [][]string{a, b}, "INTERNAL", []string{"TCP", "IPV4"})
	h, now := privateAdaptiveNewHub(t, catalogue, metadata, map[string][]routeCheck{"inside": {{Method: "tcp", Target: address}}}, 12)
	if !ref.initialize(h) {
		t.Fatal("missing adaptive reference")
	}
	owner, err := newPrivateAdaptiveOwner(ref, strings.Repeat("b", 64), "WIFI", strings.Repeat("c", 64), func(bool) (func(), bool) { return func() {}, true })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	instance.Router().AppendTracker(&privateReplyTracker{ref: ref})
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	epoch, scope, _ := owner.context()
	commit := func(request string, path []string) uint64 {
		t.Helper()
		if !owner.start(request, epoch, scope, "inside", path) {
			t.Fatal("probe not admitted")
		}
		proof := awaitPrivateAdaptiveOwner(t, owner)
		if proof.Code != "verified" || !owner.commit(request, proof.Receipt, epoch, scope, 60_000) {
			t.Fatal("could not select verified chain")
		}
		report := readPrivateAdaptiveOwner(t, owner)
		if report.SelectionToken == 0 || len(report.TCPReplies) != 0 {
			t.Fatal("selection alone reported a reply")
		}
		return report.SelectionToken
	}
	check := func(path []string, token uint64, want int32, at int64) {
		t.Helper()
		rows := readPrivateAdaptiveOwner(t, owner).TCPReplies
		if want == 0 {
			if len(rows) != 0 {
				t.Fatal("stale or ineligible connection was counted")
			}
			return
		}
		if len(rows) != 1 {
			t.Fatal("missing attributed TUN reply")
		}
		row := rows[0]
		if row.Answered != want || row.CompletedBootMS != at || row.Dial.Group != "inside" || row.Dial.Scope != scope ||
			row.Dial.SchemaVersion != 1 || row.Dial.SelectionToken != token || !slices.Equal(row.Dial.Hops, path) {
			t.Fatal("response was credited to the wrong choice or time")
		}
		if strings.Contains(fmt.Sprintf("%v %#v", row, row), scope) || strings.Contains(owner.snapshot(), address) {
			t.Fatal("endpoint leaked to diagnostic output")
		}
	}
	exchange := func(inbound string, before func()) {
		t.Helper()
		client, router := net.Pipe()
		defer client.Close()
		defer router.Close()
		if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		m := adapter.InboundContext{InboundType: inbound, Inbound: "fixture", Source: M.ParseSocksaddr("192.0.2.1:31601"), Destination: M.ParseSocksaddr(address)}
		done := make(chan struct{}, 1)
		go instance.Router().RouteConnectionEx(ctx, router, m, func(error) { done <- struct{}{} })
		if _, err := client.Write([]byte{77}); err != nil {
			t.Fatal(err)
		}
		select {
		case gate := <-requests:
			before()
			close(gate.send)
		case <-time.After(5 * time.Second):
			t.Fatal("no application payload at the exit")
		}
		var b [1]byte
		if _, err := io.ReadFull(client, b[:]); err != nil || b[0] != 77 {
			t.Fatal("missing first response")
		}
		// The second payload forces completion of the first write callback.
		// It must not be counted as a second answered connection.
		privateAdaptiveEcho(t, client, "more")
		_ = client.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("routed connection did not retire")
		}
	}
	empty := func() { check(nil, 0, 0, 0) }
	token := commit("initial", a)
	exchange("other", empty)
	empty()
	exchange(C.TypeTun, empty)
	check(a, token, 1, now.Load())
	now.Add(2)
	exchange(C.TypeTun, func() {
		check(a, token, 1, now.Load()-2)
		token = commit("switch", b)
	})
	empty() // response on A after B takes ownership
	exchange(C.TypeTun, func() {
		next := commit("same", b)
		if token == next {
			t.Fatal("reconfirmed selection retained its old token")
		}
		token = next
	})
	empty() // old B and current B have identical hops
	first, last := entryB.calls.Load(), exitB.calls.Load()
	exchange(C.TypeTun, empty)
	if entryB.calls.Load() <= first || exitB.calls.Load() <= last {
		t.Fatal("reply bypassed a committed hop")
	}
	at := now.Load()
	check(b, token, 1, at)
	now.Add(60_000)
	check(b, token, 1, at)
	now.Add(1)
	empty()
	exchange(C.TypeTun, empty)
	check(b, token, 2, now.Load())
	if !owner.invalidate() {
		t.Fatal("network invalidation failed")
	}
	empty()
}

func TestPrivateTCPReplyRejectsUnboundAndRetiredChoices(t *testing.T) {
	f := newPrivateAdaptiveOwnerFixture(t, func(bool) (func(), bool) { return func() {}, true })
	epoch, scope, _ := f.owner.context()
	if !f.owner.start("initial", epoch, scope, "inside", f.path) {
		t.Fatal("probe not admitted")
	}
	proof := awaitPrivateAdaptiveOwner(t, f.owner)
	if !f.owner.commit("initial", proof.Receipt, epoch, scope, 1000) {
		t.Fatal("probe not committed")
	}
	tracker := &privateReplyTracker{ref: f.ref}
	if tracker.ObserveRoutedFlow(C.TypeTun, nil, f.managed, true) != nil || tracker.ObserveRoutedFlow("resolver", nil, f.managed, false) != nil ||
		(&privateReplyTracker{ref: &privateAdaptiveReference{}}).ObserveRoutedFlow(C.TypeTun, nil, f.managed, false) != nil {
		t.Fatal("an unrelated route obtained a reply observer")
	}
	observation := tracker.ObserveRoutedFlow(C.TypeTun, nil, f.managed, false)
	ctx, outer := adapter.TakeRoutedFlow(adapter.WithRoutedFlow(context.Background(), observation))
	if _, nested := adapter.TakeRoutedFlow(ctx); outer == nil || nested != nil {
		t.Fatal("outer socket was not exclusive")
	}
	newStream := func() *privateSelectedTCPFlow {
		c, err := f.managed.DialContext(ctx, "tcp", M.ParseSocksaddr(f.address))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c.(*privateSelectedTCPFlow)
	}
	first := newStream()
	if first.BindRoutedReply(nil) != nil || first.BindRoutedReply(&privateReplyRoute{&privateAdaptiveOutbound{group: "inside", ref: &privateAdaptiveReference{}}}) != nil {
		t.Fatal("foreign connection bound to the active group")
	}
	report := func() []privateTCPReply { return readPrivateAdaptiveOwner(t, f.owner).TCPReplies }
	counter := first.BindRoutedReply(outer)
	if counter == nil {
		t.Fatal("missing winning connection counter")
	}
	counter(0)
	counter(-1)
	outer.Reply(3)
	if len(report()) != 0 {
		t.Fatal("unbound or empty transfer reported a reply")
	}
	var writers sync.WaitGroup
	for range 16 {
		writers.Add(1)
		go func() { defer writers.Done(); counter(5) }()
	}
	writers.Wait()
	if rows := report(); len(rows) != 1 || rows[0].Answered != 1 {
		t.Fatal("one stream was counted more than once")
	}
	second := newStream()
	dead := second.BindRoutedReply(outer)
	_ = second.Close()
	dead(1)
	if rows := report(); len(rows) != 1 || rows[0].Answered != 1 {
		t.Fatal("closed stream retained its counter")
	}
	s := first.selector
	s.pool.mu.Lock()
	s.hint.replies.answered = math.MaxInt32
	s.pool.mu.Unlock()
	f.now.Add(99)
	newStream().BindRoutedReply(outer)(1)
	if rows := report(); len(rows) != 1 || rows[0].Answered != math.MaxInt32 || rows[0].CompletedBootMS != f.now.Load() {
		t.Fatal("saturated count wrapped or lost freshness")
	}
	late := newStream().BindRoutedReply(outer)
	if !f.owner.invalidate() {
		t.Fatal("invalidation failed")
	}
	late(1)
	if len(report()) != 0 {
		t.Fatal("a response crossed a network epoch")
	}
}
