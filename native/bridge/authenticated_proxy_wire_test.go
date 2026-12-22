package bridge

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Count a rejection only after the peer has received the expected synthetic
// credentials. A timeout or a missing auth negotiation is not such evidence.
type wireCredentials struct {
	user, password         string
	sentUser, sentPassword string
	attempts, accepted     atomic.Int32
}

func newWireCredentials(t *testing.T) *wireCredentials {
	t.Helper()
	user, password := wireUUID(t), wireUUID(t)
	return &wireCredentials{user: user, password: password, sentUser: user, sentPassword: password}
}

func (a *wireCredentials) configure(node map[string]any) {
	node["username"], node["password"] = a.sentUser, a.sentPassword
}

func (a *wireCredentials) observe(t *testing.T, user, password string) bool {
	if user != a.sentUser || password != a.sentPassword {
		t.Error("proxy did not receive the configured credentials")
		return false
	}
	a.attempts.Add(1)
	if user != a.user || password != a.password {
		return false
	}
	a.accepted.Add(1)
	return true
}

func (a *wireCredentials) greeting(t *testing.T) func(net.Conn) bool {
	return func(conn net.Conn) bool {
		if !socksMethodWire(conn, 2) {
			return false
		}
		// RFC 1929. Both lengths count octets and are nonzero.
		var header [2]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil || header[0] != 1 || header[1] == 0 {
			return false
		}
		user := make([]byte, int(header[1])+1)
		if _, err := io.ReadFull(conn, user); err != nil || user[len(user)-1] == 0 {
			return false
		}
		password := make([]byte, int(user[len(user)-1]))
		if _, err := io.ReadFull(conn, password); err != nil {
			return false
		}
		if !a.observe(t, string(user[:len(user)-1]), string(password)) {
			if _, err := conn.Write([]byte{1, 1}); err != nil {
				t.Error("could not deliver SOCKS authentication failure")
				return false
			}
			// The client must not pipeline CONNECT/UDP ASSOCIATE, or try
			// another command after the server rejects authentication.
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			var b [1]byte
			if n, _ := conn.Read(b[:]); n != 0 {
				t.Error("SOCKS command crossed rejected authentication")
			}
			return false
		}
		_, err := conn.Write([]byte{1, 0})
		return err == nil
	}
}

type wireHTTPSProxy struct {
	auth                        *wireCredentials
	hello, handshakes, requests atomic.Int32
}

func (p *wireHTTPSProxy) serve(t *testing.T, next, name string, cert tls.Certificate) *wireFixture {
	t.Helper()
	config := &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert},
		NextProtos: []string{"http/1.1"},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if h.ServerName != name {
				t.Error("unexpected HTTPS proxy SNI")
			}
			p.hello.Add(1)
			// Send the certificate even on the wrong-name path. The
			// embedded client must be the side that refuses this chain.
			return nil, nil
		},
	}
	return listenWire(t, func(raw net.Conn) {
		conn := tls.Server(raw, config)
		if conn.Handshake() != nil {
			return
		}
		p.handshakes.Add(1)
		reader := bufio.NewReader(conn)
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		p.requests.Add(1)
		if req.Method != http.MethodConnect || req.Host != next || len(req.Header.Values("Proxy-Authorization")) != 1 {
			t.Error("expected one authenticated CONNECT to the SOCKS listener")
			return
		}
		header, basic := strings.CutPrefix(req.Header.Get("Proxy-Authorization"), "Basic ")
		rawAuth, err := base64.StdEncoding.DecodeString(header)
		user, password, pair := strings.Cut(string(rawAuth), ":")
		if !basic || err != nil || !pair {
			t.Error("malformed HTTPS CONNECT credentials")
			return
		}
		if !p.auth.observe(t, user, password) {
			if _, err := io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"); err != nil {
				t.Error("could not deliver CONNECT authentication failure")
			}
			return
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err == nil {
			relayWire(conn, reader, next)
		}
	})
}

func TestRegisteredHTTPSAndSOCKS5EntryToXHTTPAndSSH(t *testing.T) {
	for _, scenario := range []string{"valid", "wrong-root", "wrong-name", "wrong-connect-password", "wrong-socks-password"} {
		t.Run(scenario, func(t *testing.T) {
			// Register the final observer first. It runs after the client,
			// listeners, accepted connections and workers have all retired.
			var verify func()
			t.Cleanup(func() {
				if verify != nil {
					verify()
				}
			})

			target := listenWire(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
			sshAuth := newWireCredentials(t)
			server, pin := sshForwardWire(t, target.listener.Addr().String(), &ssh.ServerConfig{
				PasswordCallback: func(peer ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
					if !sshAuth.observe(t, peer.User(), string(password)) {
						return nil, errors.New("denied")
					}
					return nil, nil
				},
			})
			exit := server.node("ssh", "exit")
			exit["detour"], exit["user"], exit["password"], exit["host_key"] = "xhttp", sshAuth.sentUser, sshAuth.sentPassword, []string{pin}

			xhttp, _ := xhttpWire(t, "h2", "stream-one", "stream-one")
			endpoint := net.JoinHostPort(xhttp["server"].(string), strconv.Itoa(xhttp["server_port"].(int)))
			ingress := listenWire(t, func(c net.Conn) { relayWire(c, c, endpoint) })
			xhttp["server_port"] = ingress.listener.Addr().(*net.TCPAddr).Port
			xhttp["tag"], xhttp["detour"] = "xhttp", "socks"

			p := &wireHTTPSProxy{auth: newWireCredentials(t)}
			auth := newWireCredentials(t)
			trust, _, cert := wireTLS(t)
			name := "wire.example.invalid"
			switch scenario {
			case "wrong-root":
				trust, _, _ = wireTLS(t)
			case "wrong-name":
				name = "wrong.example.invalid"
			case "wrong-connect-password":
				p.auth.sentPassword = wireUUID(t)
			case "wrong-socks-password":
				auth.sentPassword = wireUUID(t)
			}

			socks := socksConnectWire(t, ingress.listener.Addr().String(), auth.greeting(t))
			middle := socks.node("socks", "socks")
			middle["detour"] = "entry"
			auth.configure(middle)
			https := p.serve(t, socks.listener.Addr().String(), name, cert)
			entry := https.node("http", "entry")
			entry["tls"] = map[string]any{"enabled": true, "server_name": name, "certificate": []string{trust}, "alpn": []string{"http/1.1"}}
			p.auth.configure(entry)

			valid := scenario == "valid"
			verify = func() {
				if https.calls.Load() != 1 || p.hello.Load() != 1 {
					t.Error("missing or duplicate HTTPS proxy handshake attempt")
				}
				var tlsOK, connectOK, socksOK int32
				if scenario != "wrong-root" && scenario != "wrong-name" {
					tlsOK = 1
				}
				if tlsOK == 1 && scenario != "wrong-connect-password" {
					connectOK = 1
				}
				if valid {
					socksOK = 1
				}
				if p.handshakes.Load() != tlsOK || p.requests.Load() != tlsOK || p.auth.attempts.Load() != tlsOK {
					t.Error("unexpected CONNECT traffic at the TLS boundary")
				}
				if p.auth.accepted.Load() != connectOK || socks.calls.Load() != connectOK || auth.attempts.Load() != connectOK {
					t.Error("unexpected SOCKS traffic at the CONNECT boundary")
				}
				if auth.accepted.Load() != socksOK || ingress.calls.Load() != socksOK ||
					server.calls.Load() != socksOK || sshAuth.accepted.Load() != socksOK || target.calls.Load() != socksOK {
					t.Error("unexpected XHTTP, SSH or payload traffic at the SOCKS boundary")
				}
			}
			client := wireBox(t, exit, xhttp, middle, entry)
			proxy, ok := client.Outbound().Outbound("exit")
			if !ok {
				t.Fatal("missing SSH outbound")
			}
			if err := payloadWire(t, proxy, target.listener.Addr().String()); (err == nil) != valid {
				t.Fatal("unexpected authenticated four-hop payload outcome")
			}
		})
	}
}

func TestRegisteredSOCKS5AuthenticatedUDPAssociation(t *testing.T) {
	for _, scenario := range []string{"valid", "wrong-user", "wrong-password"} {
		t.Run(scenario, func(t *testing.T) {
			var verify func()
			t.Cleanup(func() {
				if verify != nil {
					verify()
				}
			})
			target, calls := udpEchoWire(t)
			destination := target.LocalAddr().(*net.UDPAddr)
			auth := newWireCredentials(t)
			switch scenario {
			case "wrong-user":
				auth.sentUser = wireUUID(t)
			case "wrong-password":
				auth.sentPassword = wireUUID(t)
			}
			socks, forwarded := socksUDPWithGreetingWire(t, destination, nil, auth.greeting(t))
			node := socks.node("socks", "exit")
			auth.configure(node)
			valid := scenario == "valid"
			verify = func() {
				if socks.calls.Load() != 1 || auth.attempts.Load() != 1 {
					t.Error("expected one SOCKS UDP authentication attempt")
				}
				var want int32
				if valid {
					want = 1
				}
				if auth.accepted.Load() != want || forwarded.Load() != want || calls.Load() != want {
					t.Error("unexpected authenticated UDP relay or echo traffic")
				}
			}
			client := wireBox(t, node)
			proxy, ok := client.Outbound().Outbound("exit")
			if !ok {
				t.Fatal("missing SOCKS outbound")
			}
			if err := udpPayloadWire(proxy, destination); (err == nil) != valid {
				t.Fatal("unexpected authenticated SOCKS UDP payload outcome")
			}
		})
	}
}
