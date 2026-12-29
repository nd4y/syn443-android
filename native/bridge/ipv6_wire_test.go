package bridge

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
	"golang.org/x/crypto/ssh"
)

// The VLESS peer is on IPv4 loopback. Its intended destination is an
// IPv6 socket. A direct fallback would reach that same monitored socket
// even with an invalid UUID, so explicitly exercise both authorities.
func TestRegisteredVLESSIPv6Loopback(t *testing.T) {
	for _, transport := range []string{"tls", "xhttp-h2", "xhttp-h3"} {
		for _, network := range []string{"tcp", "udp"} {
			for _, scenario := range []string{"valid", "wrong-uuid"} {
				t.Run(transport+"/"+network+"/"+scenario, func(t *testing.T) {
					var target net.Addr
					var calls *atomic.Int32
					if network == "tcp" {
						echo := listenTCPWire(t, "tcp6", "[::1]:0", func(c net.Conn) { _, _ = io.Copy(c, c) })
						target, calls = echo.listener.Addr(), &echo.calls
					} else {
						echo, received := udpEchoAtWire(t, "udp6", net.IPv6loopback)
						target, calls = echo.LocalAddr(), received
					}
					node, _ := vlessWire(t, transport)
					if scenario == "wrong-uuid" {
						node["uuid"] = wireUUID(t)
					}
					client := wireBox(t, node)
					proxy, ok := client.Outbound().Outbound("exit")
					if !ok {
						t.Fatal("registered VLESS missing")
					}
					var err error
					if network == "tcp" {
						err = payloadWire(t, proxy, target.String())
					} else {
						err = udpPayloadWire(proxy, target.(*net.UDPAddr))
					}
					if scenario == "valid" {
						if err != nil || calls.Load() != 1 {
							t.Fatal("IPv6 payload did not return exactly once", err)
						}
					} else if err == nil || calls.Load() != 0 {
						t.Fatal("rejected VLESS path delivered IPv6 traffic")
					}
				})
			}
		}
	}
}

// An AAAA answer from an IPv4 resolver does not exercise IPv6 forwarding.
// The SSH listener is IPv4-only and the monitored destination is IPv6-only.
func TestRegisteredSSHIPv6Loopback(t *testing.T) {
	for _, scenario := range []string{"valid", "wrong-host", "denied-destination"} {
		t.Run(scenario, func(t *testing.T) {
			var entry, target *wireFixture
			var passwords atomic.Int32
			trace := &sshForwardObservation{denyMatched: scenario == "denied-destination"}
			// Register first to include any late channel or fallback dial in the
			// final counts after both listeners and their workers have retired.
			t.Cleanup(func() {
				if entry == nil || target == nil {
					return // Fixture creation already failed.
				}
				if entry.calls.Load() != 1 || trace.signed.Load() == 0 {
					t.Error("expected a single SSH connection and a signed key exchange")
				}
				var authenticated, rejected, delivered int32
				if scenario != "wrong-host" {
					authenticated = 1
				}
				if scenario == "denied-destination" {
					rejected = 1
				}
				if scenario == "valid" {
					delivered = 1
				}
				if passwords.Load() != authenticated || trace.channels.Load() != authenticated || trace.matched.Load() != authenticated {
					t.Error("unexpected SSH password or IPv6 direct-tcpip request count")
				}
				if trace.rejected.Load() != rejected || trace.dials.Load() != delivered || target.calls.Load() != delivered {
					t.Error("unexpected IPv6 forwarding rejection, dial or target delivery")
				}
			})
			target = listenTCPWire(t, "tcp6", "[::1]:0", func(conn net.Conn) { _, _ = io.Copy(conn, conn) })
			destination := target.listener.Addr().String()
			var pin string
			entry, pin = observedSSHForwardWire(t, destination, &ssh.ServerConfig{
				PasswordCallback: func(metadata ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
					passwords.Add(1)
					if metadata.User() != "fixture" || string(password) != "fixture-pass" {
						return nil, errors.New("denied")
					}
					return nil, nil
				},
			}, trace)
			if scenario == "wrong-host" {
				other, _ := sshKeyWire(t, "")
				pin = string(ssh.MarshalAuthorizedKey(other))
			}
			node := entry.node("ssh", "exit")
			node["user"], node["password"], node["host_key"] = "fixture", "fixture-pass", []string{pin}
			client := wireBox(t, node)
			proxy, ok := client.Outbound().Outbound("exit")
			if !ok {
				t.Fatal("registered SSH exit missing")
			}
			err := payloadWire(t, proxy, destination)
			if (err == nil) != (scenario == "valid") {
				t.Fatal("unexpected SSH IPv6 echo result")
			}
		})
	}
}

func TestRegisteredDNSAAAA(t *testing.T) {
	for _, transport := range []string{"udp", "tcp", "tls", "https", "quic", "h3"} {
		scenarios := []string{"valid"}
		if transport != "udp" && transport != "tcp" {
			scenarios = append(scenarios, "wrong-trust-root")
		}
		for _, scenario := range scenarios {
			t.Run(transport+"/"+scenario, func(t *testing.T) {
				server, calls := dnsQuestionWire(t, transport, mdns.TypeAAAA)
				if scenario == "wrong-trust-root" {
					other, _, _ := wireTLS(t)
					server["tls"].(map[string]any)["certificate"] = []string{other}
				}
				checkAAAAWire(t, server, calls, scenario == "valid")
			})
		}
	}
}

// Install the final check before creating the resolver. Its cleanup runs
// after the client, all hops and the resolver retire, including late retries.
func routedAAAAWire(t *testing.T, transport string, valid bool, hello func()) (map[string]any, *atomic.Int32) {
	t.Helper()
	var calls *atomic.Int32
	t.Cleanup(func() {
		var want int32
		if valid {
			want = 1
		}
		if calls != nil && calls.Load() != want {
			t.Error("unexpected final DNS question count")
		}
	})
	server, calls := dnsQuestionWireWithTLSObserver(t, transport, mdns.TypeAAAA, hello)
	return server, calls
}

func TestRegisteredDNSAAAAThroughSSH(t *testing.T) {
	for _, transport := range []string{"tcp", "tls", "https"} {
		scenarios := []string{"valid", "wrong-host"}
		if transport != "tcp" {
			scenarios = append(scenarios, "wrong-trust-root")
		}
		for _, scenario := range scenarios {
			t.Run(transport+"/"+scenario, func(t *testing.T) {
				var hellos atomic.Int32
				t.Cleanup(func() {
					// A rejected SSH pin must stop before the DNS server.
					// A rejected resolver certificate requires a real ClientHello.
					wantTLS := transport != "tcp" && scenario != "wrong-host"
					if (hellos.Load() > 0) != wantTLS {
						t.Error("unexpected resolver TLS activity over SSH")
					}
				})
				server, calls := routedAAAAWire(t, transport, scenario == "valid", func() { hellos.Add(1) })
				endpoint := net.JoinHostPort(server["server"].(string), strconv.Itoa(server["server_port"].(int)))
				entry, pin := sshWire(t, endpoint)
				switch scenario {
				case "wrong-host":
					other, _ := sshKeyWire(t, "")
					pin = string(ssh.MarshalAuthorizedKey(other))
				case "wrong-trust-root":
					other, _, _ := wireTLS(t)
					server["tls"].(map[string]any)["certificate"] = []string{other}
				}
				node := entry.node("ssh", "entry")
				node["user"], node["password"], node["host_key"] = "fixture", "fixture-pass", []string{pin}
				server["detour"] = "entry"
				checkAAAAWire(t, server, calls, scenario == "valid", node)
				if entry.calls.Load() == 0 || scenario == "valid" && entry.calls.Load() != 1 {
					t.Fatal("DNS did not traverse the configured SSH entry")
				}
			})
		}
	}
}

// Observe the resolver's TLS handshake independently of the outer XHTTP
// connection. A negative test must fail at the intended authentication layer.
func xhttpResolverWire(t *testing.T, transport, scenario string) (map[string]any, *atomic.Int32) {
	t.Helper()
	var hellos atomic.Int32
	t.Cleanup(func() {
		want := transport != "udp" && transport != "tcp" && (scenario == "valid" || scenario == "wrong-trust-root")
		if (hellos.Load() > 0) != want {
			t.Error("unexpected resolver handshake behind XHTTP")
		}
	})
	server, calls := routedAAAAWire(t, transport, scenario == "valid", func() { hellos.Add(1) })
	if scenario == "wrong-trust-root" {
		other, _, _ := wireTLS(t)
		server["tls"].(map[string]any)["certificate"] = []string{other}
	}
	return server, calls
}

// Exercise the remaining upload modes with real UDP over VLESS and IPv6
// destinations. The existing stream-one cases also check rejected credentials.
func TestRegisteredXHTTPModeDatagrams(t *testing.T) {
	for _, version := range []string{"h2", "h3"} {
		for _, mode := range []string{"packet-up", "stream-up", "auto"} {
			prefix := version + "/" + mode + "/"
			t.Run(prefix+"udp6", func(t *testing.T) {
				target, calls := udpEchoAtWire(t, "udp6", net.IPv6loopback)
				exit, _ := xhttpWire(t, version, mode, mode)
				client := wireBox(t, exit)
				proxy, ok := client.Outbound().Outbound("exit")
				if !ok {
					t.Fatal("registered VLESS missing")
				}
				if err := udpPayloadWire(proxy, target.LocalAddr().(*net.UDPAddr)); err != nil || calls.Load() != 1 {
					t.Fatal("XHTTP IPv6 datagram did not return exactly once", err)
				}
			})
			for _, transport := range []string{"udp", "tcp", "tls", "https", "quic", "h3"} {
				t.Run(prefix+transport, func(t *testing.T) {
					server, calls := xhttpResolverWire(t, transport, "valid")
					exit, _ := xhttpWire(t, version, mode, mode)
					server["detour"] = "exit"
					checkAAAAWire(t, server, calls, true, exit)
				})
			}
		}
	}
}

func TestRegisteredDNSAAAAThroughXHTTP(t *testing.T) {
	// h3 and QUIC here are DNS transports inside VLESS. The outer XHTTP
	// stream uses TLS/h2 so the first hop only needs TCP CONNECT.
	for _, transport := range []string{"udp", "tcp", "tls", "https", "quic", "h3"} {
		scenarios := []string{"valid", "wrong-uuid", "wrong-entry-auth"}
		if transport != "udp" && transport != "tcp" {
			scenarios = append(scenarios, "wrong-trust-root")
		}
		for _, scenario := range scenarios {
			t.Run(transport+"/"+scenario, func(t *testing.T) {
				server, calls := xhttpResolverWire(t, transport, scenario)
				exit, _ := vlessWire(t, "xhttp-h2")
				destination := net.JoinHostPort(exit["server"].(string), strconv.Itoa(exit["server_port"].(int)))
				// Observe the XHTTP socket separately: a rejected CONNECT must
				// stop here, whereas a bad UUID must reach the VLESS endpoint.
				ingress := listenWire(t, func(c net.Conn) { relayWire(c, c, destination) })
				exit["server_port"] = ingress.listener.Addr().(*net.TCPAddr).Port
				entry := httpWire(t, ingress.listener.Addr().String(), "fixture-user", "fixture-pass")
				node := entry.node("http", "entry")
				node["username"], node["password"] = "fixture-user", "fixture-pass"
				switch scenario {
				case "wrong-uuid":
					exit["uuid"] = wireUUID(t)
				case "wrong-entry-auth":
					node["password"] = "wrong-pass"
				}
				exit["detour"], server["detour"] = "entry", "exit"
				checkAAAAWire(t, server, calls, scenario == "valid", exit, node)
				viaEntry, viaXHTTP := entry.calls.Load(), ingress.calls.Load()
				if viaEntry == 0 || (viaXHTTP == 0) != (scenario == "wrong-entry-auth") {
					t.Fatal("DNS reached an unexpected proxy stage")
				}
				if scenario == "valid" && (viaEntry != 1 || viaXHTTP != 1) {
					t.Fatal("DNS duplicated the configured proxy path")
				}
			})
		}
	}
}

type h3IngressObservation struct {
	received  atomic.Bool
	exchanged atomic.Bool
}

func observeH3IngressWire(t *testing.T, exit map[string]any, calls *atomic.Int32) *atomic.Bool {
	t.Helper()
	observed := observeH3IngressFromWire(t, exit, calls, netip.MustParseAddr("127.0.0.1"))
	return &observed.exchanged
}

// QUIC needs one stable source port in both directions, including when a
// single client datagram produces several server packets. The sole peer
// behind the observer is the owned XHTTP h3 endpoint.
func observeH3IngressFromWire(t *testing.T, exit map[string]any, calls *atomic.Int32, expected netip.Addr) *h3IngressObservation {
	t.Helper()
	endpoint := netip.MustParseAddrPort(net.JoinHostPort(exit["server"].(string), strconv.Itoa(exit["server_port"].(int))))
	if !endpoint.Addr().Is4() || !endpoint.Addr().IsLoopback() || !expected.Is4() || !expected.IsLoopback() {
		t.Fatal("expected loopback h3 peers")
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	exit["server_port"] = socket.LocalAddr().(*net.UDPAddr).Port
	var observed h3IngressObservation
	done := make(chan struct{})
	go func() {
		defer close(done)
		var client netip.AddrPort
		packet := make([]byte, 65535)
		for {
			n, source, err := socket.ReadFromUDPAddrPort(packet)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Error("h3 ingress read failed", err)
				}
				return
			}
			if n == 0 {
				continue
			}
			destination := endpoint
			if source == endpoint {
				if !client.IsValid() {
					t.Error("h3 server responded before the first client packet")
					return
				}
				if !observed.exchanged.Load() && calls.Load() != 0 {
					t.Error("resolver received a question before the h3 handshake")
				}
				observed.exchanged.Store(true)
				destination = client
			} else {
				// Even a one-way datagram must fail the denied-carrier case.
				observed.received.Store(true)
				if source.Addr() != expected {
					t.Error("unexpected h3 client source")
					return
				}
				if client.IsValid() && source != client {
					t.Error("unexpected second h3 client")
					return
				}
				client = source
			}
			if _, err := socket.WriteToUDPAddrPort(packet[:n], destination); err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Error("h3 ingress write failed", err)
				}
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = socket.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("h3 ingress did not retire")
		}
	})
	return &observed
}

func TestRegisteredDNSAAAAThroughH3XHTTP(t *testing.T) {
	for _, transport := range []string{"udp", "tcp", "tls", "https", "quic", "h3"} {
		scenarios := []string{"valid", "wrong-uuid"}
		if transport != "udp" && transport != "tcp" {
			scenarios = append(scenarios, "wrong-trust-root")
		}
		for _, scenario := range scenarios {
			t.Run(transport+"/"+scenario, func(t *testing.T) {
				valid := scenario == "valid"
				server, calls := xhttpResolverWire(t, transport, scenario)
				exit, _ := vlessWire(t, "xhttp-h3")
				exchanged := observeH3IngressWire(t, exit, calls)
				if scenario == "wrong-uuid" {
					exit["uuid"] = wireUUID(t)
				}
				server["detour"] = "exit"
				checkAAAAWire(t, server, calls, valid, exit)
				if !exchanged.Load() {
					t.Fatal("missing bidirectional UDP at the outer XHTTP h3 endpoint")
				}
			})
		}
	}
}

func checkAAAAWire(t *testing.T, server map[string]any, calls *atomic.Int32, valid bool, hops ...map[string]any) {
	t.Helper()
	// Keep a working direct outbound present to make a bypass observable.
	nodes := append([]map[string]any{{"type": "direct", "tag": "direct"}}, hops...)
	_, ctx := wireNetworkBox(t, nil, nodes, map[string]any{"dns": map[string]any{
		"servers": []any{server}, "final": "resolver", "strategy": "ipv6_only",
	}})
	router := service.FromContext[adapter.DNSRouter](ctx)
	if router == nil {
		t.Fatal("missing DNS router")
	}
	query := new(mdns.Msg)
	query.SetQuestion("probe.example.invalid.", mdns.TypeAAAA)
	deadline, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	reply, err := router.Exchange(deadline, query, adapter.DNSQueryOptions{DisableCache: true})
	if !valid {
		if err == nil || calls.Load() != 0 || reply != nil && len(reply.Answer) != 0 {
			t.Fatal("failed DNS authority delivered a question or returned an answer")
		}
		return
	}
	if err != nil || reply == nil || !reply.Response || reply.Id != query.Id || reply.Rcode != mdns.RcodeSuccess ||
		len(reply.Question) != 1 || reply.Question[0] != query.Question[0] || len(reply.Answer) != 1 || calls.Load() != 1 {
		t.Fatal("expected one matching AAAA exchange", err)
	}
	answer, ok := reply.Answer[0].(*mdns.AAAA)
	if !ok || answer.Hdr.Name != query.Question[0].Name || answer.Hdr.Class != mdns.ClassINET || !answer.AAAA.Equal(net.ParseIP("2001:db8::9")) {
		t.Fatal("AAAA owner, class or address mismatch")
	}
}
