// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"testing"
	"time"
)

const hostedEncryptedQuestionLimit = 4096

// Use only the listener already bound by the receiving peer. The child owns
// its lifetime. A reply is always attributed to the actual SDK connection.
func startHostedEncryptedTCP(t *testing.T, protocol string, listener net.Listener, identity tls.Certificate, reply func(net.Addr, []byte) []byte) {
	t.Helper()
	config := &tls.Config{
		Certificates: []tls.Certificate{identity},
		MinVersion:   tls.VersionTLS13,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName != "wire.example.invalid" {
				return nil, errors.New("unexpected encrypted DNS server name")
			}
			return nil, nil
		},
	}
	switch protocol {
	case "tls":
		go func() {
			for {
				stream, err := listener.Accept()
				if err != nil {
					return
				}
				go serveHostedDNSStream(tls.Server(stream, config), reply)
			}
		}()
	case "https":
		// Preserve the typed TCP address across HTTP/2 streams. Do not
		// reconstruct it from HTTP headers or the textual RemoteAddr.
		type sourceKey struct{}
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetHTTP2(true)
		server := &http.Server{
			TLSConfig:      config,
			Protocols:      protocols,
			ErrorLog:       log.New(io.Discard, "", 0),
			ReadTimeout:    5 * time.Second,
			WriteTimeout:   5 * time.Second,
			IdleTimeout:    15 * time.Second,
			MaxHeaderBytes: 16 << 10,
			ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
				return context.WithValue(ctx, sourceKey{}, conn.RemoteAddr())
			},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, ok := hostedEncryptedQuestion(r)
				if !ok {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				source, _ := r.Context().Value(sourceKey{}).(net.Addr)
				answer := reply(source, raw)
				if len(answer) == 0 {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/dns-message")
				_, _ = w.Write(answer)
			}),
		}
		t.Cleanup(func() { _ = server.Close() })
		go func() { _ = server.ServeTLS(listener, "", "") }()
	default:
		t.Fatal("unknown encrypted TCP DNS transport")
	}
}

// One TCP stream can carry several length-prefixed DNS messages. Read a
// complete frame each time even when TLS records split or combine writes.
func serveHostedDNSStream(conn *tls.Conn, reply func(net.Addr, []byte) []byte) {
	defer conn.Close()
	var header [2]byte
	for {
		if conn.SetDeadline(time.Now().Add(15*time.Second)) != nil {
			return
		}
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(header[:]))
		if size == 0 || size > hostedEncryptedQuestionLimit {
			return
		}
		raw := make([]byte, size)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return
		}
		answer := reply(conn.RemoteAddr(), raw)
		if len(answer) == 0 || len(answer) > 65535 {
			return
		}
		frame := make([]byte, 2+len(answer))
		binary.BigEndian.PutUint16(frame, uint16(len(answer)))
		copy(frame[2:], answer)
		if n, err := conn.Write(frame); err != nil || n != len(frame) {
			return
		}
	}
}

func hostedEncryptedQuestion(r *http.Request) ([]byte, bool) {
	if r.URL.EscapedPath() != "/dns-query" {
		return nil, false
	}
	var raw []byte
	var err error
	switch r.Method {
	case http.MethodGet:
		values := r.URL.Query()["dns"]
		if len(values) != 1 || len(values[0]) > base64.RawURLEncoding.EncodedLen(hostedEncryptedQuestionLimit) {
			return nil, false
		}
		raw, err = base64.RawURLEncoding.DecodeString(values[0])
	case http.MethodPost:
		if r.Header.Get("Content-Type") != "application/dns-message" {
			return nil, false
		}
		raw, err = io.ReadAll(io.LimitReader(r.Body, hostedEncryptedQuestionLimit+1))
	default:
		return nil, false
	}
	return raw, err == nil && len(raw) > 0 && len(raw) <= hostedEncryptedQuestionLimit
}
