package bridge

import (
	"context"
	"io"
	"net"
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

func TestRegisteredDNSAAAAThroughSSH(t *testing.T) {
	for _, transport := range []string{"tls", "https"} {
		for _, scenario := range []string{"valid", "wrong-host"} {
			t.Run(transport+"/"+scenario, func(t *testing.T) {
				server, calls := dnsQuestionWire(t, transport, mdns.TypeAAAA)
				endpoint := net.JoinHostPort(server["server"].(string), strconv.Itoa(server["server_port"].(int)))
				entry, pin := sshWire(t, endpoint)
				if scenario == "wrong-host" {
					other, _ := sshKeyWire(t, "")
					pin = string(ssh.MarshalAuthorizedKey(other))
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
