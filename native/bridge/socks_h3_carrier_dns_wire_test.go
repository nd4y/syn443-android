package bridge

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestRegisteredDNSAAAAIPv6ThroughSOCKS5ToH3XHTTP(t *testing.T) {
	for _, scenario := range []string{"valid", "wrong-password", "wrong-exit-uuid"} {
		t.Run(scenario, func(t *testing.T) {
			// Include late retries or a direct fallback during client shutdown.
			var verify func()
			t.Cleanup(func() {
				if verify != nil {
					verify()
				}
			})
			resolver, questions := dnsQuestionIPv6Wire(t, "udp", mdns.TypeAAAA)
			if resolver["server"] != "::1" || resolver["type"] != "udp" {
				t.Fatal("expected an IPv6-only UDP resolver")
			}
			exit, _ := vlessWire(t, "xhttp-h3")
			// A direct dial to the observer would instead come from 127.0.0.1.
			source := netip.MustParseAddr("127.0.0.2")
			ingress := observeH3IngressFromWire(t, exit, questions, source)
			auth := newWireCredentials(t)
			switch scenario {
			case "wrong-password":
				auth.sentPassword = wireUUID(t)
			case "wrong-exit-uuid":
				exit["uuid"] = wireUUID(t)
			}
			entry, relay := socksH3CarrierWire(t, source, exit, auth)
			carrier := entry.node("socks", "carrier")
			auth.configure(carrier)
			exit["detour"], resolver["detour"] = "carrier", "exit"

			valid := scenario == "valid"
			verify = func() {
				attempts := auth.attempts.Load()
				if attempts < 1 || attempts != entry.calls.Load() || valid && attempts != 1 {
					t.Error("unexpected SOCKS5 authentication attempts", attempts, entry.calls.Load())
				}
				wantH3 := scenario != "wrong-password"
				var wantAccepted, wantQuestions int32
				if wantH3 {
					wantAccepted = attempts
				}
				if valid {
					wantQuestions = 1
				}
				if auth.accepted.Load() != wantAccepted || relay.associations.Load() != wantAccepted {
					t.Error("unexpected authenticated SOCKS5 UDP associations", auth.accepted.Load(), relay.associations.Load())
				}
				if relay.sent.Load() != wantH3 || relay.returned.Load() != wantH3 ||
					ingress.received.Load() != wantH3 || ingress.exchanged.Load() != wantH3 {
					t.Error("unexpected SOCKS5 relay or XHTTP h3 return path")
				}
				if got := questions.Load(); got != wantQuestions {
					t.Error("unexpected number of questions at the IPv6 resolver", got)
				}
			}
			checkAAAAWire(t, resolver, questions, valid, exit, carrier)
		})
	}
}

type socksH3Observation struct {
	associations   atomic.Int32
	sent, returned atomic.Bool
}

func socksH3CarrierWire(t *testing.T, source netip.Addr, exit map[string]any, auth *wireCredentials) (*wireFixture, *socksH3Observation) {
	t.Helper()
	endpoint := netip.MustParseAddrPort(net.JoinHostPort(exit["server"].(string), strconv.Itoa(exit["server_port"].(int))))
	if !source.Is4() || !source.IsLoopback() || !endpoint.Addr().Is4() || !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 {
		t.Fatal("expected IPv4 loopback SOCKS5 and h3 peers")
	}
	observed := &socksH3Observation{}
	greet := auth.greeting(t)
	proxy := listenTCPWire(t, "tcp4", net.JoinHostPort(source.String(), "0"), func(control net.Conn) {
		if !greet(control) {
			return
		}
		// UDP ASSOCIATE can request either an IPv4 or IPv6 unspecified bind.
		var request [4]byte
		if _, err := io.ReadFull(control, request[:]); err != nil || request[0] != 5 || request[1] != 3 || request[2] != 0 {
			t.Error("expected SOCKS5 UDP ASSOCIATE")
			return
		}
		var size int
		switch request[3] {
		case 1:
			size = net.IPv4len
		case 4:
			size = net.IPv6len
		default:
			t.Error("unexpected SOCKS5 bind address family")
			return
		}
		bind := make([]byte, size+2)
		if _, err := io.ReadFull(control, bind); err != nil {
			t.Error("incomplete UDP ASSOCIATE")
			return
		}
		if ip := net.IP(bind[:size]); (!ip.IsUnspecified() && !ip.IsLoopback()) || binary.BigEndian.Uint16(bind[size:]) != 0 {
			t.Error("unexpected SOCKS5 client bind")
			return
		}
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: source.AsSlice()})
		if err != nil {
			t.Error("could not bind SOCKS5 UDP relay", err)
			return
		}
		reply := append([]byte{5, 0, 0, 1}, source.AsSlice()...)
		reply = binary.BigEndian.AppendUint16(reply, socket.LocalAddr().(*net.UDPAddr).AddrPort().Port())
		if n, err := control.Write(reply); err != nil || n != len(reply) {
			_ = socket.Close()
			t.Error("could not acknowledge UDP ASSOCIATE")
			return
		}
		observed.associations.Add(1)
		clientIP := control.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		done := make(chan struct{})
		go func() {
			defer close(done)
			observed.relay(t, socket, clientIP, endpoint)
		}()
		// The lifetime of the TCP control connection bounds all UDP traffic.
		var extra [1]byte
		if n, _ := control.Read(extra[:]); n != 0 {
			t.Error("unexpected command after UDP ASSOCIATE")
		}
		_ = socket.Close()
		<-done
	})
	return proxy, observed
}

// Keep one UDP source port throughout the QUIC handshake and data exchange.
// Server flights and ACKs can arrive independently of client datagrams.
func (o *socksH3Observation) relay(t *testing.T, socket *net.UDPConn, clientIP netip.Addr, endpoint netip.AddrPort) {
	header := append([]byte{0, 0, 0, 1}, endpoint.Addr().AsSlice()...)
	header = binary.BigEndian.AppendUint16(header, endpoint.Port())
	packet := append(header, make([]byte, 65535)...)
	payload := packet[len(header):]
	var client netip.AddrPort
	for {
		n, from, err := socket.ReadFromUDPAddrPort(payload)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				t.Error("SOCKS5 relay read failed", err)
			}
			return
		}
		var destination netip.AddrPort
		var data []byte
		var forwarded *atomic.Bool
		if from == endpoint {
			if !client.IsValid() || n == 0 {
				t.Error("unexpected h3 response at SOCKS5 relay")
				return
			}
			destination, data, forwarded = client, packet[:len(header)+n], &o.returned
		} else {
			// Require one local sender, RSV=FRAG=0 and the exact fixed h3
			// observer. Never use a packet-supplied forwarding address.
			if !from.Addr().IsLoopback() || from.Addr() != clientIP || client.IsValid() && client != from ||
				n <= len(header) || !bytes.Equal(payload[:len(header)], header) {
				t.Error("unexpected SOCKS5 UDP sender or destination")
				return
			}
			client = from
			destination, data, forwarded = endpoint, payload[len(header):n], &o.sent
		}
		if written, err := socket.WriteToUDPAddrPort(data, destination); err != nil || written != len(data) {
			if !errors.Is(err, net.ErrClosed) {
				t.Error("SOCKS5 relay write failed", err)
			}
			return
		}
		forwarded.Store(true)
	}
}
