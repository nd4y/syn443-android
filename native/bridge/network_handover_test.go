// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/control"
	netbird "io.syn443/engine-netbird"
)

// A platform resolver can still be blocked in Android when UpdateNetwork
// returns. The first identical question must not wait on its old cache key.
func TestRuntimeFirstDNSAfterNetworkUpdate(t *testing.T) {
	const inside, outside = "app.home.example.invalid.", "public.example.invalid."
	type barrier struct{ entered, release chan struct{} }
	var pending atomic.Pointer[barrier]
	var epoch, localCalls, remoteCalls atomic.Int32
	answer := func(q *mdns.Msg) *mdns.Msg {
		reply := new(mdns.Msg).SetReply(q)
		reply.Answer = []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 120},
			A:   net.IPv4(192, 0, 2, byte(epoch.Load()+1)),
		}}
		return reply
	}
	physical := dnsProtector{exchange: func(raw []byte) ([]byte, error) {
		localCalls.Add(1)
		q := new(mdns.Msg)
		if q.Unpack(raw) != nil || len(q.Question) != 1 || q.Question[0].Name != inside || q.Question[0].Qtype != mdns.TypeA {
			return nil, errors.New("unexpected physical question")
		}
		reply := answer(q) // Capture the old address before signalling the switch.
		if b := pending.Swap(nil); b != nil {
			close(b.entered)
			select {
			case <-b.release:
			case <-time.After(6 * time.Second):
				t.Error("network update waited for the old platform resolver")
				return nil, context.DeadlineExceeded
			}
		}
		return reply.Pack()
	}}
	remote := splitDNSWire(t, "remote", func(w mdns.ResponseWriter, q *mdns.Msg) {
		remoteCalls.Add(1)
		if len(q.Question) != 1 || q.Question[0].Name != outside || q.Question[0].Qtype != mdns.TypeA {
			t.Error("unexpected remote question")
			return
		}
		if err := w.WriteMsg(answer(q)); err != nil {
			t.Error(err)
		}
	})
	config := fmt.Sprintf(`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"out"}],
		"route":{"final":"out","auto_detect_interface":true},
		"dns":{"servers":[{"type":"local","tag":"physical"},{"type":"udp","tag":"remote","server":"127.0.0.1","server_port":%d}],
		"rules":[{"domain_suffix":["home.example.invalid"],"action":"route","server":"physical"}],"final":"remote"}}`, remote["server_port"])
	allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
	r, err := NewRuntime(config, "", 0, physical, "first", 1, bootMillis()+60_000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if err = r.Start(); err != nil {
		t.Fatal(err)
	}
	exchange := func(host string, id uint16, limit time.Duration) (*mdns.Msg, error) {
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		q := new(mdns.Msg).SetQuestion(host, mdns.TypeA)
		q.Id = id
		return r.dnsRouter.Exchange(ctx, q, adapter.DNSQueryOptions{})
	}
	check := func(host string, id uint16, generation int32) {
		t.Helper()
		reply, err := exchange(host, id, 2*time.Second)
		if err != nil || reply == nil || reply.Id != id || reply.Rcode != mdns.RcodeSuccess || len(reply.Answer) != 1 {
			t.Fatalf("epoch %d, %s: first DNS answer missing or mismatched: %v", generation, host, err)
		}
		record, ok := reply.Answer[0].(*mdns.A)
		if !ok || record.Hdr.Name != host || !record.A.Equal(net.IPv4(192, 0, 2, byte(generation+1))) {
			t.Fatalf("epoch %d, %s: wrong address", generation, host)
		}
	}
	check(inside, 1, 0)
	check(outside, 2, 0)
	check(outside, 3, 0)
	if localCalls.Load() != 1 || remoteCalls.Load() != 1 {
		t.Fatal("expected one platform query and a cacheable remote answer at startup")
	}
	// The second change deliberately reuses both the name and interface index.
	for generation := int32(1); generation <= 2; generation++ {
		id := uint16(10 * generation)
		b := &barrier{make(chan struct{}), make(chan struct{})}
		pending.Store(b)
		release := sync.OnceFunc(func() { close(b.release) })
		done := make(chan struct{})
		var stale *mdns.Msg
		var staleErr error
		go func() {
			defer close(done)
			stale, staleErr = exchange(inside, id, 10*time.Second)
		}()
		t.Cleanup(func() {
			release()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Error("platform query did not stop after release")
			}
		})
		select {
		case <-b.entered:
		case <-done:
			t.Fatal("old query did not reach the platform", staleErr)
		case <-time.After(2 * time.Second):
			t.Fatal("platform query did not start")
		}
		epoch.Store(generation)
		if err := r.UpdateNetwork("second", 2); err != nil {
			t.Fatal(err)
		}
		check(inside, id+1, generation)
		check(outside, id+2, generation)
		release()
		select {
		case <-done:
			if stale != nil || !errors.Is(staleErr, context.Canceled) {
				t.Fatal("old query escaped epoch cancellation", staleErr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("old query failed to retire")
		}
		check(outside, id+3, generation)
		if localCalls.Load() != 1+2*generation || remoteCalls.Load() != 1+generation {
			t.Fatalf("epoch %d: unexpected cache, retry or fallback: physical=%d remote=%d", generation, localCalls.Load(), remoteCalls.Load())
		}
	}
}

type countingHandoverDNS struct {
	adapter.DNSRouter
	count int
}

func (d *countingHandoverDNS) ResetNetwork() {
	d.DNSRouter.ResetNetwork()
	d.count++
}

// Exercise the live platform callback, including a second change on the same
// interface. The SDK ignores updates for an index absent from the current list.
func TestRuntimeHandoverNotificationOrder(t *testing.T) {
	const fixture = `{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"out"}],"route":{"final":"out","auto_detect_interface":true},"dns":{"servers":[{"type":"local","tag":"physical"}],"final":"physical"}}`
	allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
	r, err := NewRuntime(fixture, "", 0, dnsProtector{exchange: func([]byte) ([]byte, error) {
		t.Error("unexpected DNS request")
		return nil, errPrivatePath
	}}, "first", 1, bootMillis()+60_000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if err = r.Start(); err != nil {
		t.Fatal(err)
	}
	dns := &countingHandoverDNS{DNSRouter: r.dnsRouter}
	r.dnsRouter = dns
	var notifications, want int
	monitor := r.platform.mon
	if len(monitor.callbacks.Array()) == 0 {
		t.Fatal("SDK did not register a platform listener")
	}
	listener := monitor.RegisterCallback(func(iface *control.Interface, _ int) {
		notifications++
		current := r.box.Network().NetworkInterfaces()
		if iface.Index != want || dns.count != notifications || len(current) != 1 || current[0].Index != want || current[0].Name != iface.Name {
			t.Fatal("interface event preceded DNS retirement or interface list publication")
		}
	})
	defer monitor.UnregisterCallback(listener)
	for i, index := range []int{2, 2, 1} {
		want = index
		if err := r.UpdateNetwork([]string{"", "first", "second"}[index], int32(index)); err != nil {
			t.Fatal(err)
		}
		if notifications != i+1 || dns.count != notifications {
			t.Fatal("expected one notification per update")
		}
	}
	if r.UpdateNetwork("", 0) == nil || notifications != 3 || dns.count != 3 {
		t.Fatal("invalid update reached the network")
	}
}
