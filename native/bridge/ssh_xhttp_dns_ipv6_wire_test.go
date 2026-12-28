package bridge

import (
	"errors"
	"net"
	"strconv"
	"testing"

	mdns "github.com/miekg/dns"
	"golang.org/x/crypto/ssh"
)

// The IPv4 SSH hop carries a single h2 stream. Only the VLESS exit needs
// IPv6 and, for the UDP case, datagram support to reach the DNS listener.
func TestRegisteredDNSAAAAIPv6ThroughSSHToXHTTP(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		for _, scenario := range []string{"valid", "wrong-host", "wrong-uuid"} {
			t.Run(transport+"/"+scenario, func(t *testing.T) {
				// Register first to observe any late attempt after the client,
				// intermediate listeners, their workers and the resolver retire.
				var verify func()
				t.Cleanup(func() {
					if verify != nil {
						verify()
					}
				})
				resolver, questions := dnsQuestionIPv6Wire(t, transport, mdns.TypeAAAA)
				if resolver["server"] != "::1" || resolver["type"] != transport {
					t.Fatal("expected an IPv6-only DNS listener on the selected transport")
				}

				// Observe both the socket accepted at the configured destination
				// and a nonempty HTTP/2 POST, even when VLESS rejects the UUID.
				const mode = "stream-one"
				options := map[string]any{"type": "xhttp", "mode": mode, "path": "/example"}
				exit, _ := vlessTransportWire(t, []string{"h2"}, options, options)
				uplink := observeLocalXHTTP(t, exit, mode)
				upstream := net.JoinHostPort(exit["server"].(string), strconv.Itoa(exit["server_port"].(int)))
				ingress := listenWire(t, func(c net.Conn) { relayWire(c, c, upstream) })
				exit["server_port"] = ingress.listener.Addr().(*net.TCPAddr).Port

				auth := newWireCredentials(t)
				trace := &sshForwardObservation{}
				entry, pin := observedSSHForwardWire(t, ingress.listener.Addr().String(), &ssh.ServerConfig{
					PasswordCallback: func(peer ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
						if !auth.observe(t, peer.User(), string(password)) {
							return nil, errors.New("denied")
						}
						return nil, nil
					},
				}, trace)
				switch scenario {
				case "wrong-host":
					other, _ := sshKeyWire(t, "")
					pin = string(ssh.MarshalAuthorizedKey(other))
				case "wrong-uuid":
					exit["uuid"] = wireUUID(t)
				}
				node := entry.node("ssh", "entry")
				node["user"], node["password"], node["host_key"] = auth.sentUser, auth.sentPassword, []string{pin}
				exit["detour"], resolver["detour"] = "entry", "exit"

				valid := scenario == "valid"
				verify = func() {
					connections, channels := entry.calls.Load(), trace.channels.Load()
					if connections == 0 || trace.signed.Load() == 0 {
						t.Error("missing SSH host key exchange")
					}
					if trace.matched.Load() != channels || trace.dials.Load() != channels ||
						trace.rejected.Load() != 0 || ingress.calls.Load() != channels {
						t.Error("SSH forwarding did not match the exact XHTTP endpoint")
					}
					// The observer's bounded signal survives until its workers stop.
					sent := len(uplink) != 0
					if scenario == "wrong-host" {
						if auth.attempts.Load() != 0 || auth.accepted.Load() != 0 || channels != 0 || sent {
							t.Error("rejected SSH host received authentication or forwarded traffic")
						}
					} else if auth.attempts.Load() != connections || auth.accepted.Load() != connections ||
						channels == 0 || !sent {
						t.Error("missing SSH authentication or XHTTP h2 request")
					}
					if valid {
						if connections != 1 || channels != 1 || questions.Load() != 1 {
							t.Error("expected a single SSH to XHTTP DNS exchange")
						}
					} else if questions.Load() != 0 {
						t.Error("denied chain reached the IPv6 resolver")
					}
				}
				checkAAAAWire(t, resolver, questions, valid, exit, node)
			})
		}
	}
}
