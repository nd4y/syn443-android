// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	netbird "io.syn443/engine-netbird"
)

// Both the synthetic UID rule and route.final point to selector 1. Separate
// rows let us check the old and new replies together after a live switch.
func localReplyWireRuntime(t *testing.T, nodes []map[string]any) *Runtime {
	t.Helper()
	allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
	type obj = map[string]any
	cfg, err := json.Marshal(obj{
		"log":       obj{"disabled": true},
		"dns":       obj{"servers": []obj{{"type": "local", "tag": "physical"}}, "final": "physical"},
		"outbounds": nodes,
		"route":     obj{"rules": []obj{{"user_id": []int{20230}, "outbound": "top"}}, "final": "top"},
	})
	if err != nil {
		t.Fatal(err)
	}
	noDNS := dnsProtector{exchange: func([]byte) ([]byte, error) {
		t.Error("unexpected physical DNS")
		return nil, errors.New("physical DNS forbidden")
	}}
	platform := &syntheticRoutingPlatform{state: "wifi\nLab"}
	r, err := NewRoutedRuntime(string(cfg), "", 0, noDNS, platform, "first", 1, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	return r
}

// Encode the expected contract independently of the observer's implementation.
type localReplyWireRow struct {
	Rule        int   `json:"rule"`
	Outbound    int   `json:"outbound"`
	TCP         int   `json:"tcp"`
	UDP         int   `json:"udp"`
	TCPReply    []int `json:"tcpReply,omitempty"`
	UDPReply    []int `json:"udpReply,omitempty"`
	TCPAnswered int   `json:"tcpAnswered,omitempty"`
	UDPAnswered int   `json:"udpAnswered,omitempty"`
}

func localReplyWireMatches(r *Runtime, want ...localReplyWireRow) bool {
	rows, err := json.Marshal(want)
	return err == nil && activityPayload(r) == `{"rules":1,"flows":`+string(rows)+"}"
}

func localReplyWireSwitch(t *testing.T, r *Runtime, pending localReplyWireRow) {
	t.Helper()
	_, before := splitActivitySnapshot(r.LocalActivity())
	if !localReplyWireMatches(r, pending) {
		t.Fatal("the request must count once without claiming an answer")
	}
	if !r.SelectLocalGroup(1, 1) {
		t.Fatal("could not switch the live selector")
	}
	var groups []localGroupView
	_, after := splitActivitySnapshot(r.LocalActivity())
	if before == "" || before != after || json.Unmarshal([]byte(r.LocalGroups()), &groups) != nil || len(groups) == 0 ||
		groups[0].Index != 1 || !groups[0].Manual || groups[0].Selected != 1 || groups[0].UDP != 1 ||
		!localReplyWireMatches(r, pending) {
		t.Fatal("selector switch lost the pending decision or manufactured a reply")
	}
}

// A pipe carries one small datagram per write. Supply the actual destination
// that a TUN packet reader would return, rather than net.Pipe's dummy address.
type localReplyWirePackets struct {
	N.PacketConn
	target M.Socksaddr
}

func (p *localReplyWirePackets) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	_, err := p.PacketConn.ReadPacket(b)
	return p.target, err
}

func localReplyWireExchange(t *testing.T, r *Runtime, target net.Addr, uid int32,
	echo func(time.Time, []byte, func()), beforeReply func(), want ...localReplyWireRow,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(r.routes.ctx, 6*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	client, router := net.Pipe()
	defer client.Close()
	defer router.Close()
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	m := adapter.InboundContext{
		InboundType: C.TypeTun, Inbound: "fixture",
		Source: M.ParseSocksaddr("192.0.2.1:32100"), Destination: M.ParseSocksaddr(target.String()),
		ProcessInfo: &adapter.ConnectionOwner{UserId: uid},
	}
	done := make(chan struct{}, 1)
	onClose := func(error) { done <- struct{}{} }
	if _, udp := target.(*net.UDPAddr); udp {
		packets := &localReplyWirePackets{bufio.NewUnbindPacketConn(router), m.Destination}
		go r.box.Router().RoutePacketConnectionEx(ctx, packets, m, onClose)
	} else {
		go r.box.Router().RouteConnectionEx(ctx, router, m, onClose)
	}
	payload := []byte{0x73, 0x79, 0x6e, byte(uid)}
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	// The server reads the complete request and withholds its first reply
	// until the test has checked the actual TLS hops and the pending row.
	echo(deadline, payload, beforeReply)
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(client, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("missing or incorrect application echo")
	}
	// net.Pipe.Read can return just before the observer's Write returns.
	for !localReplyWireMatches(r, want...) {
		select {
		case <-ctx.Done():
			t.Fatal("live reply did not identify the original path")
		case <-time.After(5 * time.Millisecond):
		}
	}
	_ = client.Close()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("router did not retire the flow")
	}
}

func TestLocalReplyTCPKeepsSelectedChainAcrossSwitch(t *testing.T) {
	type obj = map[string]any
	var probes atomic.Int32
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		probes.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(probe.Close)
	first, entry := countedLocalVLESS(t, "entry")
	last, exit := countedLocalVLESS(t, "exit")
	other, alternate := countedLocalVLESS(t, "other")
	last["detour"] = "carrier"
	// Physical order is entry (3), exit (0). Neither the group indexes
	// nor the order in which the VLESS dialers are entered is that path.
	r := localReplyWireRuntime(t, []obj{
		last,
		{"type": "selector", "tag": "top", "outbounds": []string{"exit", "other"}, "default": "exit"},
		{"type": "selector", "tag": "carrier", "outbounds": []string{"automatic"}},
		first,
		{"type": "urltest", "tag": "automatic", "outbounds": []string{"entry"}, "url": probe.URL, "interval": "3m"},
		other,
	})
	until := time.Now().Add(5 * time.Second)
	for {
		var groups []localGroupView
		if json.Unmarshal([]byte(r.LocalGroups()), &groups) != nil || len(groups) != 3 ||
			groups[0].Index != 1 || groups[0].Selected != 0 || groups[1].Index != 2 || groups[1].Selected != 0 ||
			groups[2].Index != 4 || groups[2].Manual {
			t.Fatal("unexpected initial selector state")
		}
		if groups[2].Selected == 0 && probes.Load() > 0 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("no loopback URLTest selection")
		}
		time.Sleep(10 * time.Millisecond)
	}
	start := entry.calls.Load()
	if start == 0 || activityPayload(r) != `{"rules":1,"flows":[]}` {
		t.Fatal("URLTest did not use the entry or leaked into TUN activity")
	}
	target, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	pending := localReplyWireRow{Rule: 0, Outbound: 1, TCP: 1}
	original := pending
	original.TCPReply = []int{3, 0}
	original.TCPAnswered = 1
	next := localReplyWireRow{Rule: -1, Outbound: 1, TCP: 1}
	echo := func(deadline time.Time, payload []byte, beforeReply func()) {
		t.Helper()
		if err := target.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		conn, err := target.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, payload) {
			t.Fatal("incorrect TCP request at loopback target")
		}
		beforeReply()
		if _, err := conn.Write(got); err != nil {
			t.Fatal(err)
		}
	}
	localReplyWireExchange(t, r, target.Addr(), 20230, echo, func() {
		if entry.calls.Load() != start+1 || exit.calls.Load() != 1 || alternate.calls.Load() != 0 {
			t.Fatal("the TCP request did not traverse both original VLESS hops")
		}
		localReplyWireSwitch(t, r, pending)
	}, original)
	switched := next
	switched.TCPReply = []int{5}
	switched.TCPAnswered = 1
	localReplyWireExchange(t, r, target.Addr(), 20231, echo, func() {
		if entry.calls.Load() != start+1 || exit.calls.Load() != 1 || alternate.calls.Load() != 1 ||
			!localReplyWireMatches(r, next, original) {
			t.Fatal("the new TCP connection did not isolate the earlier reply")
		}
	}, switched, original)
}

func TestLocalReplyUDPKeepsSelectedVLESSAcrossSwitch(t *testing.T) {
	type obj = map[string]any
	first, entry := countedLocalVLESS(t, "entry")
	other, alternate := countedLocalVLESS(t, "other")
	r := localReplyWireRuntime(t, []obj{
		first,
		{"type": "selector", "tag": "top", "outbounds": []string{"entry", "other"}, "default": "entry"},
		other,
	})
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	pending := localReplyWireRow{Rule: 0, Outbound: 1, UDP: 1}
	original := pending
	original.UDPReply = []int{0}
	original.UDPAnswered = 1
	next := localReplyWireRow{Rule: -1, Outbound: 1, UDP: 1}
	echo := func(deadline time.Time, payload []byte, beforeReply func()) {
		t.Helper()
		if err := target.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		var data [64]byte
		n, peer, err := target.ReadFromUDP(data[:])
		if err != nil || !bytes.Equal(data[:n], payload) {
			t.Fatal("incorrect UDP request at loopback target")
		}
		beforeReply()
		if _, err := target.WriteToUDP(data[:n], peer); err != nil {
			t.Fatal(err)
		}
	}
	localReplyWireExchange(t, r, target.LocalAddr(), 20230, echo, func() {
		if entry.calls.Load() != 1 || alternate.calls.Load() != 0 {
			t.Fatal("the UDP request did not use the first VLESS member")
		}
		localReplyWireSwitch(t, r, pending)
	}, original)
	switched := next
	switched.UDPReply = []int{2}
	switched.UDPAnswered = 1
	localReplyWireExchange(t, r, target.LocalAddr(), 20231, echo, func() {
		if entry.calls.Load() != 1 || alternate.calls.Load() != 1 || !localReplyWireMatches(r, next, original) {
			t.Fatal("the new UDP flow did not isolate the earlier reply")
		}
	}, switched, original)
}
