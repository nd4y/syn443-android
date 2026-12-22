package bridge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"golang.org/x/crypto/ssh"
)

func TestRegisteredXHTTPClientServerMatrix(t *testing.T) {
	// With ordinary TLS the pinned client resolves auto to packet-up. The
	// stream-up server also accepts a single stream without a session ID.
	// Keep the oracle separate from the options sent to the two engines.
	compatible := map[string][]string{
		"auto":       {"auto", "packet-up"},
		"stream-one": {"auto", "stream-one", "stream-up"},
		"stream-up":  {"auto", "stream-up"},
		"packet-up":  {"auto", "packet-up"},
	}
	modes := []string{"auto", "stream-one", "stream-up", "packet-up"}
	for _, version := range []string{"h2", "h3"} {
		for _, clientMode := range modes {
			for _, serverMode := range modes {
				t.Run(version+"/"+clientMode+"/"+serverMode, func(t *testing.T) {
					target := listenWire(t, func(conn net.Conn) { _, _ = io.Copy(conn, conn) })
					node, _ := xhttpWire(t, version, clientMode, serverMode)
					client := wireBox(t, node)
					proxy, ok := client.Outbound().Outbound("exit")
					if !ok {
						t.Fatal("registered VLESS missing")
					}
					err := payloadWire(t, proxy, target.listener.Addr().String())
					if slices.Contains(compatible[clientMode], serverMode) {
						if err != nil || target.calls.Load() != 1 {
							t.Fatal("XHTTP did not deliver exactly one payload", err)
						}
					} else if err == nil || target.calls.Load() != 0 {
						t.Fatal("incompatible XHTTP modes reached the target")
					}
				})
			}
		}
	}
}

func TestRegisteredXHTTPBlockedUDPDoesNotRetryOnTCP(t *testing.T) {
	target := listenWire(t, func(conn net.Conn) { _, _ = io.Copy(conn, conn) })
	node, _ := xhttpWire(t, "h2", "stream-one", "stream-one")
	destination := net.JoinHostPort("127.0.0.1", strconv.Itoa(node["server_port"].(int)))
	// The same address offers a working h2 relay but silently drops UDP.
	// Count all TCP accepts, even a fallback that fails before the payload.
	tcp := listenWire(t, func(c net.Conn) { relayWire(c, c, destination) })
	port := tcp.listener.Addr().(*net.TCPAddr).Port
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	node["server_port"] = port
	tls := node["tls"].(map[string]any)
	tls["alpn"] = []string{"h3"}
	client := wireBox(t, node)
	proxy, _ := client.Outbound().Outbound("exit")
	if payloadWire(t, proxy, target.listener.Addr().String()) == nil {
		t.Fatal("h3 succeeded with no UDP reply")
	}
	_ = sink.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := sink.ReadFromUDP(make([]byte, 2048)); err != nil || n == 0 {
		t.Fatal("no h3 datagram observed")
	}
	if err = client.Close(); err != nil {
		t.Fatal(err)
	}
	if tcp.calls.Load() != 0 || target.calls.Load() != 0 {
		t.Fatal("UDP failure caused a TCP retry or direct escape")
	}
	tls["alpn"] = []string{"h2"}
	control := wireBox(t, node)
	proxy, _ = control.Outbound().Outbound("exit")
	if err = payloadWire(t, proxy, target.listener.Addr().String()); err != nil || tcp.calls.Load() != 1 || target.calls.Load() != 1 {
		t.Fatal("explicit h2 control did not traverse the relay", err)
	}
}

// Generate both forms in memory. No test key, passphrase or user data is
// written to disk, sent off loopback or included in assertion output.
func sshKeyWire(t *testing.T, passphrase string) (ssh.PublicKey, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(private, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	return key, string(pem.EncodeToMemory(block))
}

func TestRegisteredSSHKeyThroughXHTTP(t *testing.T) {
	for _, scenario := range []string{"plain", "encrypted", "rotated-pin", "wrong-key", "wrong-host", "wrong-uuid", "denied-destination"} {
		t.Run(scenario, func(t *testing.T) {
			target := listenWire(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
			allowed := target.listener.Addr().String()
			if scenario == "denied-destination" {
				allowed = "127.0.0.1:0"
			}

			passphrase := ""
			if scenario == "encrypted" {
				passphrase = wireUUID(t)
			}
			pub, key := sshKeyWire(t, passphrase)
			var attempts atomic.Int32
			server, hostKey := sshForwardWire(t, allowed, &ssh.ServerConfig{
				PublicKeyCallback: func(metadata ssh.ConnMetadata, offered ssh.PublicKey) (*ssh.Permissions, error) {
					attempts.Add(1)
					if metadata.User() != "fixture" || !bytes.Equal(pub.Marshal(), offered.Marshal()) {
						return nil, errors.New("denied")
					}
					return nil, nil
				},
			})
			// HTTP -> SOCKS -> VLESS/XHTTP h2 -> key-only SSH -> TCP echo.
			// The first two relays accept only the next leg's exact destination.
			xhttp, _ := xhttpWire(t, "h2", "stream-one", "stream-one")
			xhttp["tag"], xhttp["detour"] = "xhttp", "socks"
			socks := socksWire(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(xhttp["server_port"].(int))))
			middle := socks.node("socks", "socks")
			middle["detour"] = "entry"
			entry := httpWire(t, socks.listener.Addr().String(), "", "")
			exit := server.node("ssh", "exit")
			exit["detour"], exit["user"] = "xhttp", "fixture"
			exit["host_key"], exit["private_key"] = hostKey, key
			switch scenario {
			case "encrypted":
				exit["private_key_passphrase"] = passphrase
				exit["private_key"] = strings.Split(strings.TrimSpace(key), "\n")
			case "rotated-pin":
				// The matching last pin reaches both limits with a legal comment.
				pins := make([]string, 16)
				for i := range pins[:len(pins)-1] {
					other, _ := sshKeyWire(t, "")
					pins[i] = string(ssh.MarshalAuthorizedKey(other))
				}
				line := strings.TrimSpace(hostKey) + " "
				pins[len(pins)-1] = line + strings.Repeat("x", 8192-len(line))
				exit["host_key"] = pins
			case "wrong-key":
				_, exit["private_key"] = sshKeyWire(t, "")
			case "wrong-host":
				other, _ := sshKeyWire(t, "")
				exit["host_key"] = string(ssh.MarshalAuthorizedKey(other))
			case "wrong-uuid":
				xhttp["uuid"] = wireUUID(t)
			}
			client := wireBox(t, exit, xhttp, middle, entry.node("http", "entry"))
			proxy, ok := client.Outbound().Outbound("exit")
			if !ok || !slices.Equal(proxy.Network(), []string{"tcp"}) {
				t.Fatal("SSH must be TCP only")
			}
			err := payloadWire(t, proxy, target.listener.Addr().String())
			if entry.calls.Load() != 1 || socks.calls.Load() != 1 {
				t.Fatal("XHTTP bypassed or duplicated an entry")
			}
			if scenario == "wrong-uuid" {
				if err == nil || server.calls.Load() != 0 || target.calls.Load() != 0 {
					t.Fatal("invalid VLESS authority bypassed XHTTP")
				}
				return
			}
			if server.calls.Load() != 1 || (attempts.Load() == 0) != (scenario == "wrong-host") {
				t.Fatal("SSH authentication reached an unexpected stage")
			}
			switch scenario {
			case "plain", "encrypted", "rotated-pin":
				if err != nil || target.calls.Load() != 1 {
					t.Fatal("key-only SSH did not forward the payload once")
				}
			default:
				if err == nil || target.calls.Load() != 0 {
					t.Fatal("rejected SSH request reached target")
				}
			}
		})
	}
}

func TestRegisteredSSHRejectsUDPWithoutDirectFallback(t *testing.T) {
	target := listenWire(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
	entry, pin := sshWire(t, target.listener.Addr().String())
	node := entry.node("ssh", "exit")
	node["user"], node["password"], node["host_key"] = "fixture", "fixture-pass", []string{pin}
	var received *atomic.Int32
	t.Cleanup(func() {
		if received != nil && received.Load() != 1 {
			t.Error("unexpected final count at the UDP control socket")
		}
	})
	echo, received := udpEchoWire(t)
	address := echo.LocalAddr().(*net.UDPAddr)
	client := wireBox(t, node, map[string]any{"type": "direct", "tag": "control"})
	proxy, ok := client.Outbound().Outbound("exit")
	if !ok || !slices.Equal(proxy.Network(), []string{"tcp"}) {
		t.Fatal("expected the registered TCP-only SSH exit")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	destination := M.ParseSocksaddr(address.String())
	packets, err := proxy.ListenPacket(ctx, destination)
	if packets != nil {
		_ = packets.Close()
		t.Fatal("SSH returned a UDP packet socket")
	}
	if !errors.Is(err, os.ErrInvalid) || ctx.Err() != nil {
		t.Fatal("SSH did not explicitly reject packet forwarding", err)
	}
	conn, err := proxy.DialContext(ctx, "udp", destination)
	if conn != nil {
		_ = conn.Close()
		t.Fatal("SSH returned a connected UDP socket")
	}
	if err == nil || ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatal("SSH did not reject connected UDP before the deadline", err)
	}
	// The same SSH exit must work for TCP. Confirm that a direct UDP
	// escape would also have been visible at the monitored destination.
	if err := payloadWire(t, proxy, target.listener.Addr().String()); err != nil ||
		entry.calls.Load() != 1 || target.calls.Load() != 1 || received.Load() != 0 {
		t.Fatal("unexpected SSH forwarding counts or failed TCP control", err)
	}
	control, ok := client.Outbound().Outbound("control")
	if !ok || udpPayloadWire(control, address) != nil || received.Load() != 1 {
		t.Fatal("explicit UDP control did not reach the echo socket exactly once")
	}
}

func TestRegisteredSSHRejectsUnsafeConfiguration(t *testing.T) {
	// Exercise the same typed registry used for adaptive path construction.
	instance, ctx := wireNetworkBox(t, nil, []map[string]any{{"type": "direct", "tag": "direct"}}, nil)
	registry := service.FromContext[adapter.OutboundRegistry](ctx)
	if registry == nil {
		t.Fatal("missing registry")
	}
	pub, key := sshKeyWire(t, "")
	pin := string(ssh.MarshalAuthorizedKey(pub))
	for _, failure := range []string{"missing-pin", "empty-pin", "blank-pin", "invalid-pin", "multiline-pin", "too-many-pins", "oversized-pin", "local-key", "invalid-key", "wrong-passphrase"} {
		t.Run(failure, func(t *testing.T) {
			opts := option.SSHOutboundOptions{User: "fixture", HostKey: []string{pin}, PrivateKey: []string{key}}
			opts.Server, opts.ServerPort = "127.0.0.1", 22
			switch failure {
			case "missing-pin":
				opts.HostKey = nil
			case "empty-pin":
				opts.HostKey = []string{}
			case "blank-pin":
				opts.HostKey = []string{pin, " "}
			case "invalid-pin":
				opts.HostKey = []string{pin, "invalid"}
			case "multiline-pin":
				opts.HostKey = []string{pin + pin}
			case "too-many-pins":
				opts.HostKey = slices.Repeat([]string{pin}, 17)
			case "oversized-pin":
				opts.HostKey = []string{strings.TrimSpace(pin) + " " + strings.Repeat("x", 8192-len(pin)+1)}
			case "local-key":
				// An inline key would mask the path in the unguarded constructor.
				opts.PrivateKeyPath = "/fixture/forbidden"
			case "invalid-key":
				opts.PrivateKey = []string{"invalid"}
			case "wrong-passphrase":
				_, encrypted := sshKeyWire(t, wireUUID(t))
				opts.PrivateKey = []string{encrypted}
				opts.PrivateKeyPassphrase = wireUUID(t)
			}
			out, err := registry.CreateOutbound(ctx, instance.Router(), log.NewNOPFactory().Logger(), "candidate", "ssh", &opts)
			if err == nil || out != nil {
				t.Fatal("invalid SSH options reached the dial stage")
			}
		})
	}
}
