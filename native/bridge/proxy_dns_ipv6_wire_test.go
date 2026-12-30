package bridge

import (
	"net"
	"strconv"
	"sync/atomic"
	"testing"

	mdns "github.com/miekg/dns"
)

// Unlike an AAAA query to an IPv4 nameserver, the resolver itself is
// reachable only at an IPv6 loopback address. Each proxy listens on IPv4.
// A bypass reaches the same monitored resolver, even in the denial cases.
func TestRegisteredProxyDNSAAAAIPv6(t *testing.T) {
	for _, path := range []string{"https-connect", "socks5-udp"} {
		for _, scenario := range []string{"valid", "wrong-password"} {
			t.Run(path+"/"+scenario, func(t *testing.T) {
				var verify func()
				t.Cleanup(func() {
					// This cleanup is registered first, so late questions and
					// retries are included after client, proxy and DNS shutdown.
					if verify != nil {
						verify()
					}
				})
				transport := "tcp"
				if path == "socks5-udp" {
					transport = "udp"
				}
				resolver, questions := dnsQuestionIPv6Wire(t, transport, mdns.TypeAAAA)
				if resolver["server"] != "::1" {
					t.Fatal("missing IPv6-only resolver")
				}
				port := resolver["server_port"].(int)
				valid := scenario == "valid"
				auth := newWireCredentials(t)
				var want int32
				if valid {
					want = 1
				} else {
					auth.sentPassword = wireUUID(t)
				}

				var entry *wireFixture
				var node map[string]any
				var forwarded *atomic.Int32
				var connect *wireHTTPSProxy
				if transport == "tcp" {
					connect = &wireHTTPSProxy{auth: auth}
					trust, _, cert := wireTLS(t)
					const name = "wire.example.invalid"
					entry = connect.serve(t, net.JoinHostPort("::1", strconv.Itoa(port)), name, cert)
					node = entry.node("http", "entry")
					node["tls"] = map[string]any{"enabled": true, "server_name": name,
						"certificate": []string{trust}, "alpn": []string{"http/1.1"}}
				} else {
					peer := &net.UDPAddr{IP: net.IPv6loopback, Port: port}
					entry, forwarded = socksUDPWithGreetingWire(t, peer, nil, auth.greeting(t))
					node = entry.node("socks", "entry")
				}
				if node["server"] != "127.0.0.1" {
					t.Fatal("expected an IPv4 proxy")
				}
				auth.configure(node)
				resolver["detour"] = "entry"
				verify = func() {
					attempts := auth.attempts.Load()
					if attempts < 1 || attempts != entry.calls.Load() || valid && attempts != 1 ||
						auth.accepted.Load() != want || questions.Load() != want {
						t.Error("unexpected proxy authentication or IPv6 resolver traffic")
					}
					if connect != nil && (connect.hello.Load() != attempts ||
						connect.handshakes.Load() != attempts || connect.requests.Load() != attempts) {
						t.Error("missing or duplicate CONNECT attempt to the IPv6 resolver")
					}
					if forwarded != nil && forwarded.Load() != want {
						t.Error("unexpected IPv6 forwarding at the SOCKS UDP relay")
					}
				}
				checkAAAAWire(t, resolver, questions, valid, node)
			})
		}
	}
}
