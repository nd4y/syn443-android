//go:build with_gvisor

// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	netbird "io.syn443/engine-netbird"
)

// Only the test VLESS server binds its UDP egress to 127.0.0.2. A direct dial
// from the client must not make the responder test pass. Keep one UDP socket
// for the entire session, including peer-initiated packets and their replies.
type localPeerSocket struct {
	conn.Bind // reuse standard endpoint parsing, without opening wildcard sockets
	mu        sync.Mutex
	socket    *net.UDPConn
	invalid   atomic.Bool
	received  atomic.Uint32
}

func (b *localPeerSocket) BatchSize() int { return 1 }

func (b *localPeerSocket) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	b.socket = s
	receive := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, remote, err := s.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		if remote.Addr() != netip.MustParseAddr("127.0.0.2") {
			b.invalid.Store(true)
			return 0, errors.New("unexpected peer path")
		}
		ep, err := b.ParseEndpoint(remote.String())
		if err != nil {
			return 0, err
		}
		b.received.Add(1)
		sizes[0], eps[0] = n, ep
		return 1, nil
	}
	return []conn.ReceiveFunc{receive}, uint16(s.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *localPeerSocket) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return nil
	}
	s := b.socket
	b.socket = nil
	return s.Close()
}

func (b *localPeerSocket) Send(bufs [][]byte, ep conn.Endpoint) error {
	target, err := netip.ParseAddrPort(ep.DstToString())
	if err != nil || target.Addr() != netip.MustParseAddr("127.0.0.2") {
		b.invalid.Store(true)
		return errors.New("unexpected fixture target")
	}
	b.mu.Lock()
	s := b.socket
	b.mu.Unlock()
	if s == nil {
		return net.ErrClosed
	}
	for _, packet := range bufs {
		if _, err := s.WriteToUDPAddrPort(packet, target); err != nil {
			return err
		}
	}
	return nil
}

// Observe the real, unmodified rule's decision on decrypted packets. A failed
// peer dial on a dead path cannot count as evidence that the rule fired.
type localPeerDecisions struct {
	adapter.Rule
	tcp, udp         uint16
	tcpHits, udpHits atomic.Int32
}

func (a *localPeerDecisions) Match(m *adapter.InboundContext) bool {
	matched := a.Rule.Match(m)
	if matched && m.Inbound == "tunnel" && m.InboundType == "wireguard" &&
		m.Source.Addr == netip.MustParseAddr("192.0.2.2") && m.Destination.Addr == netip.MustParseAddr("192.0.2.1") {
		if m.Network == "tcp" && m.Destination.Port == a.tcp {
			a.tcpHits.Add(1)
		}
		if m.Network == "udp" && m.Destination.Port == a.udp {
			a.udpHits.Add(1)
		}
	}
	return matched
}

func localPeerClient(t *testing.T, client, server wgtypes.Key, port int, decisions *localPeerDecisions) adapter.Outbound {
	t.Helper()
	_, tunnel := localPeerRuntime(t, client, server, port, decisions, dnsProtector{exchange: func([]byte) ([]byte, error) {
		return nil, errors.New("physical DNS forbidden")
	}}, nil)
	return tunnel
}

func localPeerRuntime(t *testing.T, client, server wgtypes.Key, port int, decisions *localPeerDecisions,
	protector Protector, configure func(map[string]any)) (*Runtime, adapter.Outbound) {
	t.Helper()
	type obj = map[string]any
	inbound, carrier := vlessWireNodes(t, []string{"h2", "http/1.1"}, nil, nil)
	wireConfiguredBox(t, []obj{inbound}, []obj{{"type": "direct", "tag": "egress", "inet4_bind_address": "127.0.0.2"}})
	carrier["tag"] = "carrier"
	httpProbe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(httpProbe.Close)
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = probe.Close() })
	config := obj{
		"log": obj{"disabled": true},
		"dns": obj{"servers": []obj{{"type": "local", "tag": "physical"}}, "final": "physical"},
		"endpoints": []obj{{
			"type": "wireguard", "tag": "tunnel", "address": []string{"192.0.2.1/32"}, "mtu": 1280,
			"private_key": client.String(), "detour": "pool",
			"peers": []obj{{
				"address": "127.0.0.1", "port": port, "allowed_ips": []string{"192.0.2.2/32"},
				"public_key": server.String(), "persistent_keepalive_interval": 1,
			}},
		}},
		"outbounds": []obj{
			{"type": "direct", "tag": "ordinary"}, carrier,
			{"type": "urltest", "tag": "pool", "outbounds": []string{"carrier"},
				"url": httpProbe.URL + "/probe", "udp_url": "udp://" + probe.LocalAddr().String() + "?name=" + udpProbeQuestion},
		},
		"route": obj{"final": "ordinary"},
	}
	if configure != nil {
		configure(config)
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal("cannot encode peer configuration")
	}
	r, err := NewRoutedRuntime(string(raw), "", 0, protector, nil, "first", 1, 0, true)
	if err != nil {
		t.Fatal("cannot create peer runtime")
	}
	t.Cleanup(func() { _ = r.Close() })
	rules := r.box.Router().Rules()
	if len(rules) != 1 {
		t.Fatal("unexpected peer guard count")
	}
	guard, ok := rules[0].Action().(*rule.RuleActionReject)
	if !ok || guard.Method != C.RuleActionRejectMethodDrop {
		t.Fatal("the first rule must drop new peer flows")
	}
	decisions.Rule = rules[0]
	rules[0] = decisions
	if err = r.Start(); err != nil {
		t.Fatal("cannot start peer runtime")
	}
	if err = probe.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err = serveUDPProbeAnswer(probe, func(m *dns.Msg) { m.Answer = []dns.RR{udpProbeA(udpProbeQuestion)} }); err != nil {
		t.Fatal("carrier health check did not reach the fixture")
	}
	end := time.Now().Add(10 * time.Second)
	for {
		var groups []localGroupView
		if json.Unmarshal([]byte(r.LocalGroups()), &groups) == nil && len(groups) == 1 && groups[0].UDP == 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("UDP carrier selection did not complete")
		}
		time.Sleep(10 * time.Millisecond)
	}
	tunnel, ok := r.box.Outbound().Outbound("tunnel")
	if !ok || tunnel.Type() != "wireguard" {
		t.Fatal("missing userspace endpoint")
	}
	return r, tunnel
}

func localPeerRoundTrip(t *testing.T, tcp, udp, peerTCP net.Conn, peerUDP net.PacketConn, token string) {
	t.Helper()
	for _, c := range []interface{ SetDeadline(time.Time) error }{tcp, udp, peerTCP, peerUDP} {
		if err := c.SetDeadline(time.Now().Add(6 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	request, reply := "from-app-"+token, "from-peer-"+token
	transfer := func(writer, reader net.Conn, value string) {
		if _, err := io.WriteString(writer, value); err != nil {
			t.Fatal("stream send failed")
		}
		received := make([]byte, len(value))
		if _, err := io.ReadFull(reader, received); err != nil || string(received) != value {
			t.Fatal("stream reply failed")
		}
	}
	transfer(tcp, peerTCP, request)
	transfer(peerTCP, tcp, reply)
	if _, err := udp.Write([]byte(request)); err != nil {
		t.Fatal("datagram send failed")
	}
	packet := make([]byte, 128)
	n, from, err := peerUDP.ReadFrom(packet)
	if err != nil || string(packet[:n]) != request {
		t.Fatal("peer datagram missing")
	}
	if _, err = peerUDP.WriteTo([]byte(reply), from); err != nil {
		t.Fatal("datagram reply failed")
	}
	n, err = udp.Read(packet)
	if err != nil || string(packet[:n]) != reply {
		t.Fatal("datagram reply missing")
	}
}

// Two userspace peers and a real VLESS transport. The server can respond on
// both established flows, but cannot open new flows to the same port numbers
// on the client. The host listeners would receive the translated local traffic
// if the client allowed it through the ordinary default route.
func TestWireGuardLocalRepliesSurviveRejectedPeerFlows(t *testing.T) {
	allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
	client, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal("client key generation failed")
	}
	server, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal("peer key generation failed")
	}
	clientIP, serverIP := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{serverIP}, nil, 1280)
	if err != nil {
		t.Fatal("cannot create userspace peer")
	}
	bind := &localPeerSocket{Bind: conn.NewDefaultBind()}
	remote := device.NewDevice(tun, bind, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(remote.Close)
	public := client.PublicKey()
	if err = remote.IpcSet("private_key=" + hex.EncodeToString(server[:]) + "\npublic_key=" + hex.EncodeToString(public[:]) + "\nallowed_ip=" + clientIP.String() + "/32\n"); err != nil {
		t.Fatal("cannot configure userspace peer")
	}
	if err = remote.Up(); err != nil {
		t.Fatal("cannot start userspace peer")
	}
	bind.mu.Lock()
	socket := bind.socket
	bind.mu.Unlock()
	if socket == nil {
		t.Fatal("peer socket missing")
	}
	localTCP, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer localTCP.Close()
	localUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer localUDP.Close()
	seen := &localPeerDecisions{tcp: uint16(localTCP.Addr().(*net.TCPAddr).Port), udp: uint16(localUDP.LocalAddr().(*net.UDPAddr).Port)}
	tcpTarget := netip.AddrPortFrom(serverIP, seen.tcp)
	udpTarget := netip.AddrPortFrom(serverIP, seen.udp)
	listener, err := stack.ListenTCPAddrPort(tcpTarget)
	if err != nil {
		t.Fatal("cannot listen on peer stream")
	}
	defer listener.Close()
	peerUDP, err := stack.ListenUDPAddrPort(udpTarget)
	if err != nil {
		t.Fatal("cannot listen on peer datagram")
	}
	defer peerUDP.Close()
	tunnel := localPeerClient(t, client, server.PublicKey(), socket.LocalAddr().(*net.UDPAddr).Port, seen)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// The endpoint publishes its own readiness asynchronously after URLTest.
	// Wait only for that state, before sending a single payload or TCP SYN.
	var udp net.Conn
	for {
		udp, err = tunnel.DialContext(ctx, "udp", M.ParseSocksaddr(udpTarget.String()))
		if err == nil {
			break
		}
		if err.Error() != "WireGuard is not ready yet" || ctx.Err() != nil {
			t.Fatal("outbound tunnel datagram failed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer udp.Close()
	tcp, err := tunnel.DialContext(ctx, "tcp", M.ParseSocksaddr(tcpTarget.String()))
	if err != nil {
		t.Fatal("outbound tunnel stream failed")
	}
	defer tcp.Close()
	accepted := make(chan net.Conn, 1)
	go func() { c, _ := listener.Accept(); accepted <- c }()
	var peerTCP net.Conn
	select {
	case peerTCP = <-accepted:
		if peerTCP == nil {
			t.Fatal("peer stream accept failed")
		}
	case <-ctx.Done():
		t.Fatal("peer stream timeout")
	}
	defer peerTCP.Close()
	localPeerRoundTrip(t, tcp, udp, peerTCP, peerUDP, "before")
	if seen.tcpHits.Load() != 0 || seen.udpHits.Load() != 0 {
		t.Fatal("reply matched peer guard")
	}
	attempt, stop := context.WithTimeout(ctx, 5*time.Second)
	finished := make(chan bool, 1)
	go func() {
		c, err := stack.DialContextTCPAddrPort(attempt, netip.AddrPortFrom(clientIP, seen.tcp))
		if err == nil {
			_ = c.Close()
		}
		finished <- err == nil
	}()
	defer func() {
		stop()
		select {
		case connected := <-finished:
			if connected {
				t.Error("peer opened a new stream to the client")
			}
		case <-time.After(2 * time.Second):
			t.Error("peer stream did not stop")
		}
	}()
	fresh, err := stack.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(clientIP, seen.udp))
	if err != nil {
		t.Fatal("peer UDP dial failed")
	}
	defer fresh.Close()
	if _, err = fresh.Write([]byte("new-flow")); err != nil {
		t.Fatal("peer datagram failed")
	}
	for seen.tcpHits.Load() == 0 || seen.udpHits.Load() == 0 {
		if attempt.Err() != nil {
			t.Fatalf("new flows did not reach the guard: stream=%d datagram=%d", seen.tcpHits.Load(), seen.udpHits.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	localPeerRoundTrip(t, tcp, udp, peerTCP, peerUDP, "after")
	if bind.invalid.Load() {
		t.Fatal("the carrier was not the marked egress")
	}
	if err = localTCP.SetDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if c, err := localTCP.AcceptTCP(); err == nil {
		_ = c.Close()
		t.Fatal("peer reached a local stream")
	} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatal("unable to observe local stream")
	}
	if err = localUDP.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := localUDP.ReadFromUDP(make([]byte, 64)); err == nil {
		t.Fatal("peer reached a local datagram listener")
	} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatal("unable to observe local datagrams")
	}
}
