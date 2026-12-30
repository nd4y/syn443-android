package bridge

import (
	"net"
	"net/netip"
	"strconv"
	"testing"

	mdns "github.com/miekg/dns"
)

// The carrier transports QUIC datagrams for the XHTTP exit. The exit in
// turn carries a separate UDP exchange with an IPv6-only DNS listener.
func TestRegisteredDNSAAAAIPv6ThroughVLESSToH3XHTTP(t *testing.T) {
	for _, scenario := range []string{"valid", "wrong-carrier-uuid", "wrong-exit-uuid"} {
		t.Run(scenario, func(t *testing.T) {
			// Run last so a late fallback or duplicate during shutdown counts.
			var verify func()
			t.Cleanup(func() {
				if verify != nil {
					verify()
				}
			})
			resolver, questions := dnsQuestionIPv6Wire(t, "udp", mdns.TypeAAAA)
			if resolver["server"] != "::1" || resolver["type"] != "udp" {
				t.Fatal("expected an IPv6 loopback UDP resolver")
			}

			// Only the carrier's egress binds this source. A direct dial to
			// the h3 observer from the client would instead use 127.0.0.1.
			const source = "127.0.0.2"
			exit, _ := vlessWire(t, "xhttp-h3")
			ingress := observeH3IngressFromWire(t, exit, questions, netip.MustParseAddr(source))
			inbound, carrier := vlessWireNodes(t, []string{"h2", "http/1.1"}, nil, nil)
			wireConfiguredBox(t, []map[string]any{inbound}, []map[string]any{
				{"type": "direct", "tag": "egress", "inet4_bind_address": source},
			})
			endpoint := net.JoinHostPort(carrier["server"].(string), strconv.Itoa(carrier["server_port"].(int)))
			entry := listenWire(t, func(c net.Conn) { relayWire(c, c, endpoint) })
			carrier["server_port"] = entry.listener.Addr().(*net.TCPAddr).Port
			carrier["tag"], exit["detour"], resolver["detour"] = "carrier", "carrier", "exit"
			switch scenario {
			case "wrong-carrier-uuid":
				carrier["uuid"] = wireUUID(t)
			case "wrong-exit-uuid":
				exit["uuid"] = wireUUID(t)
			}

			valid := scenario == "valid"
			verify = func() {
				if attempts := entry.calls.Load(); attempts == 0 || valid && attempts != 1 {
					t.Error("unexpected number of TCP connections to the VLESS carrier", attempts)
				}
				wantH3 := scenario != "wrong-carrier-uuid"
				if ingress.received.Load() != wantH3 || ingress.exchanged.Load() != wantH3 {
					t.Error("unexpected datagram or return path at the XHTTP h3 exit")
				}
				var want int32
				if valid {
					want = 1
				}
				if got := questions.Load(); got != want {
					t.Error("unexpected number of questions at the IPv6 resolver", got)
				}
			}
			checkAAAAWire(t, resolver, questions, valid, exit, carrier)
		})
	}
}
