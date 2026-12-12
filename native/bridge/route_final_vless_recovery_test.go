package bridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/group"
	M "github.com/sagernet/sing/common/metadata"
)

// Exercise the registered default outbound, independently of routeRunner and
// Android health retries. The observer belongs only to the test's own dials.
func TestDefaultURLTestVLESSRecoversAfterInnerTLSClosure(t *testing.T) {
	const name = "wire.example.invalid"
	const reply = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
	const header = " HTTP/1.1\r\nHost: " + name + "\r\nContent-Length: 1\r\nConnection: close\r\n\r\n"
	requests := [...]string{"POST /before" + header + "A", "POST /blocked" + header + "B", "POST /after" + header + "C"}

	// The origin and VLESS have independent, ephemeral trust roots.
	pem, _, certificate := wireTLS(t)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(pem)) {
		t.Fatal("missing fixture trust root")
	}
	var hellos, interrupted, delivered atomic.Int32
	origin := listenWire(t, func(raw net.Conn) {
		var attempt int32
		server := tls.Server(raw, &tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, SessionTicketsDisabled: true,
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				if hello.ServerName != name {
					return nil, errors.New("unexpected fixture SNI")
				}
				attempt = hellos.Add(1)
				if attempt == 2 {
					// Close only after parsing the complete inner ClientHello,
					// before sending a ServerHello, TLS alert or HTTP response.
					interrupted.Add(1)
					_ = hello.Conn.Close()
					return nil, io.EOF
				}
				return nil, nil
			},
		})
		if server.Handshake() != nil || (attempt != 1 && attempt != 3) {
			return
		}
		// The client half-closes TLS. Require the entire stream to contain
		// exactly this POST, including its body and no replayed/pipelined bytes.
		want := requests[attempt-1]
		got, err := io.ReadAll(io.LimitReader(server, int64(len(want)+1)))
		if err != nil || string(got) != want {
			return
		}
		delivered.Add(1)
		_, _ = io.WriteString(server, reply)
		_ = server.CloseWrite()
	})

	// Keep the group's own reachability check separate from application TLS.
	ready := listenWire(t, func(conn net.Conn) {
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err == nil && req.RequestURI == "/" && (req.Method == http.MethodHead || req.Method == http.MethodGet) {
			_, _ = io.WriteString(conn, reply)
		}
	})
	exit, _ := vlessWire(t, "tls")
	endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(exit["server_port"].(int)))
	// Count outer TCP accepts without terminating the authenticated VLESS TLS.
	outer := listenWire(t, func(conn net.Conn) { relayWire(conn, conn, endpoint) })
	exit["server_port"] = outer.listener.Addr().(*net.TCPAddr).Port
	pool := map[string]any{"type": "urltest", "tag": "pool", "outbounds": []string{"exit"},
		"url": "http://" + ready.listener.Addr().String() + "/"}
	// Put the member first so ignoring route.final cannot accidentally pass.
	client, _ := wireNetworkBox(t, nil, []map[string]any{exit, pool}, map[string]any{"route": map[string]any{"final": "pool"}})
	selected, ok := client.Outbound().Default().(*group.URLTest)
	if !ok || selected.Tag() != "pool" {
		t.Fatal("the default outbound is not the configured URLTest group")
	}

	budget, stop := context.WithTimeout(t.Context(), 8*time.Second)
	defer stop()
	exchange := func(index int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(budget, 3*time.Second)
		defer cancel()
		var choices atomic.Int32
		ctx = group.WithTCPChoiceObserver(ctx, func(groupTag, memberTag string) {
			if groupTag != "pool" || memberTag != "exit" {
				t.Error("unexpected TCP delegation")
			}
			choices.Add(1)
		})
		conn, err := client.Outbound().Default().DialContext(ctx, "tcp", M.ParseSocksaddr(origin.listener.Addr().String()))
		if err != nil {
			t.Fatalf("attempt %d failed before the inner handshake: %v", index+1, err)
		}
		defer conn.Close()
		deadline, _ := ctx.Deadline()
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		stream := tls.Client(conn, &tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS13})
		err = stream.HandshakeContext(ctx)
		if index == 1 {
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("expected a closed inner handshake, got %v", err)
			}
		} else {
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(stream, requests[index]); err != nil {
				t.Fatal(err)
			}
			if err := stream.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(io.LimitReader(stream, int64(len(reply)+1)))
			if err != nil || string(got) != reply {
				t.Fatalf("attempt %d did not receive exactly one HTTP 204", index+1)
			}
		}
		if choices.Load() != 1 || selected.Now() != "exit" {
			t.Fatal("missing, repeated or changed selection")
		}
	}
	for index := range requests {
		exchange(index)
		attempts := int32(index + 1)
		closures := min(int32(index), 1)
		if origin.calls.Load() != attempts || hellos.Load() != attempts || interrupted.Load() != closures ||
			delivered.Load() != attempts-closures || ready.calls.Load() != 1 || outer.calls.Load() != attempts+1 {
			t.Fatalf("attempt %d: outer=%d checks=%d origin=%d hello=%d closed=%d posts=%d",
				attempts, outer.calls.Load(), ready.calls.Load(), origin.calls.Load(), hellos.Load(), interrupted.Load(), delivered.Load())
		}
	}
}
