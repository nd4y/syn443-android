// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
)

// Report readiness only when QUIC starts reading the receiver's actual SDK
// socket. Neither server binds a system port or forwards to another resolver.
type hostedEncryptedSocket struct {
	net.PacketConn
	started                    chan struct{}
	once, seen, sent, oversize sync.Once
	protocol                   string
}

func (s *hostedEncryptedSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	s.once.Do(func() { close(s.started) })
	n, from, err := s.PacketConn.ReadFrom(p)
	if err == nil && n > 0 {
		s.seen.Do(func() {
			if n == 1200 {
				hostedResolverStage(s.protocol, "minimum")
			}
			hostedResolverStage(s.protocol, "arrival")
		})
		if n > 1200 {
			s.oversize.Do(func() { hostedResolverStage(s.protocol, "oversize") })
		}
	}
	return n, from, err
}

// Report only fixed stages in the receiver's private scratch directory.
// The public job never receives addresses, packets or SDK error strings.
func hostedResolverStage(protocol, stage string) {
	_ = os.WriteFile("dns-"+protocol+"-"+stage, []byte{1}, 0o600)
}

func hostedReadStage(t *testing.T, root, protocol string) {
	t.Helper()
	if protocol != "quic" && protocol != "h3" {
		return
	}
	seen := func(stage string) bool {
		_, err := os.Stat(filepath.Join(root, "dns-"+protocol+"-"+stage))
		return err == nil
	}
	_, err := os.Stat(filepath.Join(root, "dns-"+protocol+"-oversize"))
	if !seen("minimum") || !os.IsNotExist(err) {
		t.Error("overlay QUIC datagram limit")
	}
	if !t.Failed() {
		return
	}
	if seen("replied") && !seen("hello") {
		t.Log("overlay QUIC reply before hello")
	}
	for _, stage := range []struct{ file, reason string }{
		{"response", "overlay QUIC response written"},
		{"stream", "overlay QUIC stream accepted"},
		{"invalid", "overlay QUIC invalid TLS identity"},
		{"accepted", "overlay QUIC accepted TLS"},
		{"replied", "overlay QUIC sent datagram"},
		{"hello", "overlay QUIC received hello"},
		{"arrival", "overlay QUIC received datagram"},
	} {
		if seen(stage.file) {
			t.Log(stage.reason)
			return
		}
	}
	t.Log("overlay QUIC no datagram")
}

func (s *hostedEncryptedSocket) WriteTo(p []byte, target net.Addr) (int, error) {
	n, err := s.PacketConn.WriteTo(p, target)
	if err == nil && n == len(p) {
		s.sent.Do(func() { hostedResolverStage(s.protocol, "replied") })
	}
	return n, err
}

func hostedEncryptedSession(state tls.ConnectionState, protocol string) bool {
	return state.HandshakeComplete && state.Version == tls.VersionTLS13 &&
		state.ServerName == "wire.example.invalid" && state.NegotiatedProtocol == protocol
}

func startHostedEncryptedUDP(t *testing.T, protocol string, socket net.PacketConn, identity tls.Certificate, reply func(net.Addr, []byte) []byte) {
	t.Helper()
	if socket == nil || reply == nil || (protocol != "quic" && protocol != "h3") {
		t.Fatal("invalid encrypted DNS fixture")
	}
	conn := &hostedEncryptedSocket{PacketConn: socket, protocol: protocol, started: make(chan struct{})}
	config := &tls.Config{Certificates: []tls.Certificate{identity}, MinVersion: tls.VersionTLS13}
	config.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		hostedResolverStage(protocol, "hello")
		return nil, nil
	}
	// The embedded receiver defaults to a 1280-byte IP MTU. Use a
	// conforming minimum Initial without changing the client or its deadline.
	limits := &quic.Config{MaxIdleTimeout: 4 * time.Second, InitialPacketSize: 1200, DisablePathMTUDiscovery: true}
	done := make(chan struct{})
	var stop func()
	if protocol == "h3" {
		config.NextProtos = []string{"h3"}
		server := &http3.Server{TLSConfig: config, QUICConfig: limits, Handler: hostedH3DNS(reply)}
		stop = func() { _ = server.Close() }
		go func() {
			defer close(done)
			_ = server.Serve(conn)
		}()
	} else {
		config.NextProtos = []string{"doq"}
		listener, err := quic.Listen(conn, config, limits)
		if err != nil {
			t.Fatal("cannot open encrypted DNS listener")
		}
		ctx, cancel := context.WithCancel(context.Background())
		stop = func() {
			cancel()
			_ = listener.Close()
		}
		go func() {
			var active sync.WaitGroup
			defer close(done)
			defer active.Wait()
			for {
				peer, err := listener.Accept(ctx)
				if err != nil {
					return
				}
				if !hostedEncryptedSession(peer.ConnectionState().TLS, "doq") {
					hostedResolverStage(protocol, "invalid")
					_ = peer.CloseWithError(2, "")
					continue
				}
				hostedResolverStage(protocol, "accepted")
				// A client may reuse this connection or open a fresh one while
				// the previous connection still has an outstanding FIN.
				active.Go(func() {
					defer peer.CloseWithError(0, "")
					for {
						stream, err := peer.AcceptStream(ctx)
						if err != nil {
							return
						}
						hostedResolverStage(protocol, "stream")
						if stream.SetDeadline(time.Now().Add(4*time.Second)) != nil ||
							!hostedDoQExchange(stream, peer.RemoteAddr(), reply) {
							stream.CancelRead(2)
							stream.CancelWrite(2)
							continue
						}
						// FIN is asynchronous. Keep accepting streams after the reply.
						if stream.Close() == nil {
							hostedResolverStage(protocol, "response")
						}
					}
				})
			}
		}()
	}
	t.Cleanup(func() {
		stop()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("encrypted DNS listener did not retire")
		}
	})
	select {
	case <-conn.started:
	case <-done:
		t.Fatal("encrypted DNS listener stopped before readiness")
	case <-time.After(3 * time.Second):
		t.Fatal("encrypted DNS listener did not become ready")
	}
}

func hostedDoQExchange(stream io.ReadWriter, source net.Addr, reply func(net.Addr, []byte) []byte) bool {
	var size [2]byte
	if _, err := io.ReadFull(stream, size[:]); err != nil {
		return false
	}
	n := binary.BigEndian.Uint16(size[:])
	if n == 0 || n > 4096 {
		return false
	}
	query := make([]byte, n)
	if _, err := io.ReadFull(stream, query); err != nil {
		return false
	}
	answer := reply(source, query)
	if len(answer) == 0 || len(answer) > 4096 {
		return false
	}
	binary.BigEndian.PutUint16(size[:], uint16(len(answer)))
	frame := append(size[:], answer...)
	written, err := stream.Write(frame)
	return err == nil && written == len(frame)
}

func hostedH3DNS(reply func(net.Addr, []byte) []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || from.Port() == 0 || !from.Addr().Unmap().Is4() || from.Addr().Zone() != "" ||
			r.ProtoMajor != 3 || r.TLS == nil || !hostedEncryptedSession(*r.TLS, "h3") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		hostedResolverStage("h3", "accepted")
		query, ok := hostedEncryptedQuestion(r)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		answer := reply(net.UDPAddrFromAddrPort(from), query)
		if len(answer) == 0 || len(answer) > 4096 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		if sent, err := w.Write(answer); err == nil && sent == len(answer) {
			hostedResolverStage("h3", "response")
		}
	})
}
