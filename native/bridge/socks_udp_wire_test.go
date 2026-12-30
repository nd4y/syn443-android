package bridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	M "github.com/sagernet/sing/common/metadata"
)

func udpEchoWire(t *testing.T) (*net.UDPConn, *atomic.Int32) {
	t.Helper()
	return udpEchoAtWire(t, "udp4", net.IPv4(127, 0, 0, 1))
}

func udpEchoAtWire(t *testing.T, network string, ip net.IP) (*net.UDPConn, *atomic.Int32) {
	t.Helper()
	socket, e := net.ListenUDP(network, &net.UDPAddr{IP: ip})
	if e != nil {
		t.Fatal(e)
	}
	calls := &atomic.Int32{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 2048)
		for {
			n, source, e := socket.ReadFromUDP(buffer)
			if e != nil {
				return
			}
			calls.Add(1)
			_, _ = socket.WriteToUDP(buffer[:n], source)
		}
	}()
	t.Cleanup(func() {
		_ = socket.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("UDP echo did not retire")
		}
	})
	return socket, calls
}
func socksUDPWire(t *testing.T, destination *net.UDPAddr) (*wireFixture, *atomic.Int32) {
	t.Helper()
	return socksUDPWireObserved(t, destination, nil)
}

// observe receives only the application datagram, synchronously before the
// relay reuses its buffer. Different SOCKS associations can forward in parallel.
func socksUDPWireObserved(t *testing.T, destination *net.UDPAddr, observe func([]byte)) (*wireFixture, *atomic.Int32) {
	t.Helper()
	return socksUDPWithGreetingWire(t, destination, observe, anonymousSOCKSWire)
}

func socksUDPWithGreetingWire(t *testing.T, destination *net.UDPAddr, observe func([]byte), greet func(net.Conn) bool) (*wireFixture, *atomic.Int32) {
	t.Helper()
	if destination == nil || destination.Port < 1 || destination.Port > 65535 {
		t.Fatal("invalid SOCKS UDP fixture destination")
	}
	// The association and relay stay on IPv4. Only the fixed next hop may
	// use IPv6. Match RSV, FRAG, ATYP, the complete address and port together.
	ip, network, atyp := destination.IP.To4(), "udp4", byte(1)
	if ip == nil {
		if destination.Zone != "" || !bytes.Equal(destination.IP, net.IPv6loopback) {
			t.Fatal("expected an IPv6 loopback destination")
		}
		ip, network, atyp = net.IPv6loopback, "udp6", 4
	}
	peer := &net.UDPAddr{IP: bytes.Clone(ip), Port: destination.Port}
	want := append([]byte{0, 0, 0, atyp}, peer.IP...)
	want = binary.BigEndian.AppendUint16(want, uint16(peer.Port))
	forwarded := &atomic.Int32{}
	proxy := listenWire(t, func(c net.Conn) {
		if !greet(c) {
			return
		}
		var header [4]byte
		if _, e := io.ReadFull(c, header[:]); e != nil || header[0] != 5 || header[1] != 3 || header[2] != 0 {
			return
		}
		// The pinned sing client deliberately sends IPv6 unspecified for a
		// loopback UDP ASSOCIATE. This is a bind request, not the datagram's
		// destination; support both valid IP address families without allowing
		// another command, nonzero client port or a nonlocal bind address.
		size := 0
		switch header[3] {
		case 1:
			size = 4
		case 4:
			size = 16
		default:
			return
		}
		address := make([]byte, size+2)
		if _, e := io.ReadFull(c, address); e != nil {
			return
		}
		ip := net.IP(address[:size])
		if (!ip.IsUnspecified() && !ip.IsLoopback()) || binary.BigEndian.Uint16(address[size:]) != 0 {
			return
		}
		relay, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			return
		}
		reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(reply[8:], uint16(relay.LocalAddr().(*net.UDPAddr).Port))
		if _, e = c.Write(reply); e != nil {
			relay.Close()
			return
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			buffer := make([]byte, 2048)
			for {
				n, source, e := relay.ReadFromUDP(buffer)
				if e != nil {
					return
				}
				if n < len(want) || !bytes.Equal(buffer[:len(want)], want) {
					continue
				}
				upstream, e := net.DialUDP(network, nil, peer)
				if e != nil {
					continue
				}
				_ = upstream.SetDeadline(time.Now().Add(time.Second))
				forwarded.Add(1)
				payload := buffer[len(want):n]
				written, e := upstream.Write(payload)
				if e != nil || written != len(payload) {
					upstream.Close()
					continue
				}
				if observe != nil {
					observe(payload)
				}
				answer := make([]byte, 2048)
				count, e := upstream.Read(answer)
				upstream.Close()
				if e != nil {
					continue
				}
				packet := append(bytes.Clone(want), answer[:count]...)
				_, _ = relay.WriteToUDP(packet, source)
			}
		}()
		_, _ = io.Copy(io.Discard, c)
		_ = relay.Close()
		<-done
	})
	return proxy, forwarded
}
func udpPayloadWire(proxy adapter.Outbound, destination *net.UDPAddr) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	packets, e := proxy.ListenPacket(ctx, M.ParseSocksaddr(destination.String()))
	if e != nil {
		return e
	}
	closePackets := sync.OnceFunc(func() { _ = packets.Close() })
	defer closePackets()
	// A packet connection over XHTTP can ignore deadlines on the stream.
	stop := context.AfterFunc(ctx, closePackets)
	defer stop()
	_ = packets.SetDeadline(time.Now().Add(2 * time.Second))
	message := []byte("syn443-udp-wire")
	if _, e = packets.WriteTo(message, destination); e != nil {
		return e
	}
	buffer := make([]byte, 128)
	n, _, e := packets.ReadFrom(buffer)
	if e == nil && !bytes.Equal(buffer[:n], message) {
		return io.ErrUnexpectedEOF
	}
	return e
}
func TestRegisteredSOCKSUDPAssociationActualDatagramAndNoHTTPDetourEscape(t *testing.T) {
	for _, mode := range []string{"direct-relay", "http-entry", "refused"} {
		t.Run(mode, func(t *testing.T) {
			target, calls := udpEchoWire(t)
			destination := target.LocalAddr().(*net.UDPAddr)
			socks, forwarded := socksUDPWire(t, destination)
			exit := socks.node("socks", "exit")
			nodes := []map[string]any{exit}
			if mode == "http-entry" {
				entry := httpWire(t, socks.listener.Addr().String(), "", "")
				exit["detour"] = "entry"
				nodes = append(nodes, entry.node("http", "entry"))
			}
			if mode == "refused" {
				_ = socks.listener.Close()
			}
			client := wireBox(t, nodes...)
			proxy, _ := client.Outbound().Outbound("exit")
			e := udpPayloadWire(proxy, destination)
			if mode == "direct-relay" {
				if e != nil {
					t.Fatal(e)
				}
				if calls.Load() != 1 || forwarded.Load() != 1 {
					t.Fatal("SOCKS UDP did not traverse actual relay exactly once")
				}
			} else {
				if e == nil {
					t.Fatal("unsupported or refused UDP path succeeded")
				}
				if calls.Load() != 0 || forwarded.Load() != 0 {
					t.Fatal("unsupported UDP detour escaped to physical UDP")
				}
			}
		})
	}
}

func TestUDPSelectorKeepsOpenAssociationUntilCloseAndUsesCurrentExitOnReopen(t *testing.T) {
	target, received := udpEchoWire(t)
	destination := target.LocalAddr().(*net.UDPAddr)
	primary, first := socksUDPWire(t, destination)
	reserve, second := socksUDPWire(t, destination)
	box := wireBox(t, primary.node("socks", "primary"), reserve.node("socks", "reserve"),
		map[string]any{"type": "selector", "tag": "group", "default": "primary",
			"outbounds": []string{"primary", "reserve"}, "interrupt_exist_connections": false})
	group, ok := box.Outbound().Outbound("group")
	if !ok {
		t.Fatal("no configured selector")
	}
	selector := group.(routeSelector)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var primaryAssociations, reserveAssociations int32
	open := func(member string) net.PacketConn {
		t.Helper()
		if selector.Now() != member {
			t.Fatalf("expected %s before opening UDP association", member)
		}
		conn, err := group.ListenPacket(interrupt.ContextWithIsExternalConnection(ctx), M.ParseSocksaddr(destination.String()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if member == "primary" {
			primaryAssociations++
		} else {
			reserveAssociations++
		}
		return conn
	}
	account := func(wantFirst, wantSecond int32) {
		t.Helper()
		if primary.calls.Load() != primaryAssociations || reserve.calls.Load() != reserveAssociations {
			t.Fatalf("UDP associations primary %d/%d, reserve %d/%d",
				primary.calls.Load(), primaryAssociations, reserve.calls.Load(), reserveAssociations)
		}
		if first.Load() != wantFirst || second.Load() != wantSecond || received.Load() != wantFirst+wantSecond {
			t.Fatalf("UDP datagrams primary %d/%d, reserve %d/%d, target %d/%d",
				first.Load(), wantFirst, second.Load(), wantSecond, received.Load(), wantFirst+wantSecond)
		}
	}
	send := func(conn net.PacketConn, payload string) {
		t.Helper()
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		// SOCKS WriteTo can count the encapsulation header. Check the
		// destination and exact application payload on the return path.
		if _, err := conn.WriteTo([]byte(payload), destination); err != nil {
			t.Fatalf("UDP write failed for %q: %v", payload, err)
		}
	}
	receive := func(conn net.PacketConn, payload string, wantFirst, wantSecond int32) {
		t.Helper()
		var answer [64]byte
		n, from, err := conn.ReadFrom(answer[:])
		if err != nil || from == nil || from.String() != destination.String() || string(answer[:n]) != payload {
			t.Fatalf("missing echo for %q: %v", payload, err)
		}
		account(wantFirst, wantSecond)
	}
	exchange := func(conn net.PacketConn, payload string, wantFirst, wantSecond int32) {
		t.Helper()
		send(conn, payload)
		receive(conn, payload, wantFirst, wantSecond)
	}
	original := open("primary")
	exchange(original, "original-before-change", 1, 0)
	send(original, "pending-on-primary")
	if selector.SelectOutbound("unassigned") || !selector.SelectOutbound("reserve") {
		t.Fatal("selector membership or reselection failed")
	}
	receive(original, "pending-on-primary", 2, 0)
	exchange(original, "original-after-change", 3, 0)
	next := open("reserve")
	exchange(next, "new-after-change", 3, 1)
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := open("reserve")
	exchange(reopened, "reopened-after-close", 3, 2)

	send(next, "pending-on-reserve")
	if !selector.SelectOutbound("primary") || selector.Now() != "primary" {
		t.Fatal("could not return UDP selection to primary")
	}
	receive(next, "pending-on-reserve", 3, 3)
	exchange(next, "reserve-after-return", 3, 4)
	exchange(reopened, "reopened-after-return", 3, 5)
	returned := open("primary")
	exchange(returned, "new-after-return", 4, 5)
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
	exchange(open("primary"), "reopened-after-return", 5, 5)
	if err := primary.listener.Close(); err != nil {
		t.Fatal(err)
	}
	if udpPayloadWire(group, destination) == nil {
		t.Fatal("refused primary escaped through a different UDP path")
	}
	account(5, 5)
}
