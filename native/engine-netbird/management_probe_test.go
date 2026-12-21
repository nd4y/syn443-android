// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	management "github.com/netbirdio/netbird/shared/management/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

const probeHost = "management.example.invalid"

func probeManagementWithRoots(parent context.Context, origin string, dial tcpDialer, roots *x509.CertPool) bool {
	return probeManagementBounded(parent, origin, dial, roots, &atomic.Bool{})
}

type managementFixture struct {
	management.UnimplementedManagementServiceServer
	mode                 string
	roots                *x509.CertPool
	listener             *bufconn.Listener
	dials, calls, closes atomic.Int32
	started, stopped     chan struct{}
}

func (f *managementFixture) GetServerKey(ctx context.Context, _ *management.Empty) (*management.ServerKeyResponse, error) {
	if f.calls.Add(1) != 1 {
		return nil, status.Error(codes.FailedPrecondition, "repeated request")
	}
	close(f.started)
	defer close(f.stopped)
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing peer")
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	md, _ := metadata.FromIncomingContext(ctx)
	if !ok || info.State.ServerName != probeHost || info.State.NegotiatedProtocol != "h2" ||
		len(md.Get("x-private-fixture")) != 0 {
		return nil, status.Error(codes.Unauthenticated, "invalid exchange")
	}
	switch f.mode {
	case "empty":
		return &management.ServerKeyResponse{}, nil
	case "oversize":
		return &management.ServerKeyResponse{Key: strings.Repeat("x", 4097)}, nil
	case "unavailable":
		return nil, status.Error(codes.Unavailable, "temporary failure")
	case "wait":
		<-ctx.Done()
		return nil, ctx.Err()
	default:
		return &management.ServerKeyResponse{Key: base64.StdEncoding.EncodeToString(make([]byte, 32))}, nil
	}
}

// Entirely in memory, including the ephemeral CA and TLS transport.
func newManagementFixture(t *testing.T, mode string) *managementFixture {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal("fixture key generation failed")
		}
		return k
	}
	ca, leaf := key(), key()
	now := time.Now()
	root := &x509.Certificate{
		Subject:      pkix.Name{CommonName: "SYN443 local test issuer"},
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &ca.PublicKey, ca)
	if err != nil {
		t.Fatal("fixture issuer generation failed")
	}
	root, err = x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal("fixture issuer parse failed")
	}
	server := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		DNSNames: []string{probeHost}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, server, root, &leaf.PublicKey, ca)
	if err != nil {
		t.Fatal("fixture server certificate generation failed")
	}
	f := &managementFixture{
		mode: mode, roots: x509.NewCertPool(), listener: bufconn.Listen(65536),
		started: make(chan struct{}), stopped: make(chan struct{}),
	}
	f.roots.AddCert(root)
	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: leaf}},
		MinVersion:   tls.VersionTLS12,
	})))
	management.RegisterManagementServiceServer(s, f)
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Serve(f.listener) }()
	t.Cleanup(func() {
		s.Stop()
		_ = f.listener.Close()
		<-done
	})
	return f
}

type probeCloseCounter struct {
	net.Conn
	closes *atomic.Int32
}

func (c *probeCloseCounter) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

func (f *managementFixture) transport(expected string) tcpDialer {
	return dialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		deadline, bounded := ctx.Deadline()
		if f.dials.Add(1) != 1 || network != "tcp" || address != expected ||
			!bounded || time.Until(deadline) > 5*time.Second {
			return nil, errors.New("unexpected transport")
		}
		conn, err := f.listener.DialContext(ctx)
		if err != nil {
			return nil, err
		}
		return &probeCloseCounter{conn, &f.closes}, nil
	})
}

func TestManagementProbeUsesSingleAuthenticatedExchange(t *testing.T) {
	for _, tc := range []struct{ origin, address string }{
		{"https://" + probeHost, probeHost + ":443"},
		{"https://" + probeHost + ":8443/", probeHost + ":8443"},
	} {
		f := newManagementFixture(t, "valid")
		parent := metadata.AppendToOutgoingContext(context.Background(), "x-private-fixture", "local-only")
		if !probeManagementWithRoots(parent, tc.origin, f.transport(tc.address), f.roots) ||
			f.dials.Load() != 1 || f.calls.Load() != 1 || f.closes.Load() != 1 {
			t.Fatal("expected one verified exchange and one closed transport")
		}
	}
}

func TestManagementProbeRejectsTLSAndEmptyResponse(t *testing.T) {
	for _, mode := range []string{"untrusted", "wrong-name", "empty", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagementFixture(t, mode)
			host := probeHost
			if mode == "wrong-name" {
				host = "mismatch.example.invalid"
			}
			dial := f.transport(host + ":443")
			var ready bool
			if mode == "untrusted" {
				ready = probeManagement(context.Background(), "https://"+host, dial)
			} else {
				ready = probeManagementWithRoots(context.Background(), "https://"+host, dial, f.roots)
			}
			want := int32(1)
			if mode == "untrusted" || mode == "wrong-name" {
				want = 0
			}
			if ready || f.calls.Load() != want || f.dials.Load() != 1 || f.closes.Load() != 1 {
				t.Fatal("invalid management response or transport accepted")
			}
		})
	}
}

func TestManagementProbeRejectsInvalidOriginsBeforeDial(t *testing.T) {
	var opened atomic.Int32
	refuse := dialFunc(func(context.Context, string, string) (net.Conn, error) {
		opened.Add(1)
		return nil, errors.New("unexpected dial")
	})
	for _, raw := range []string{
		"", "http://a.test", "HTTPS://a.test", "dns:///a.test", "https:///a.test", "https://a.test:/",
		"https://a.test#", "https://a.test?", "https://a.test/path", "https://a.test//", "https://a.test/%2f",
		"https://u@a.test", "https://@a.test", "https://a.test:0", "https://a.test:65536", "https://a.test:",
		"https://a.test:00080", "https://a.test?extra", "https://a.test/#test", "https://a.test\\b",
		"https://a..test", "https://a_test", "https://-a.test", "https://[a.test]", "https://[fe80::1%25z]",
		"https://127.1", "https://999.0.0.1", "https://a.test\n", "https://" + strings.Repeat("a", 64) + ".test",
	} {
		if probeManagement(context.Background(), raw, refuse) {
			t.Fatal("invalid management origin accepted")
		}
	}
	if opened.Load() != 0 {
		t.Fatal("an invalid origin reached the transport")
	}
	for _, raw := range []string{"https://a.test/", "https://192.0.2.1:65535", "https://[2001:db8::1]:1/"} {
		if _, _, ok := managementProbeTarget(raw); !ok {
			t.Fatal("valid management origin rejected")
		}
	}
}

func TestManagementProbeBoundsCancellationAndLateDial(t *testing.T) {
	const origin = "https://" + probeHost
	closed := func(t *testing.T, remote net.Conn) {
		t.Helper()
		err := remote.SetReadDeadline(time.Now().Add(time.Second))
		if err == nil {
			_, err = io.Copy(io.Discard, remote)
		}
		if err != nil && !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal("cancelled socket remained open")
		}
	}
	t.Run("already-cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		f := newManagementFixture(t, "valid")
		if probeManagementWithRoots(ctx, origin, f.transport(probeHost+":443"), f.roots) || f.dials.Load() != 0 {
			t.Fatal("already cancelled request started")
		}
	})
	t.Run("waiting-for-response", func(t *testing.T) {
		f := newManagementFixture(t, "wait")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		result := make(chan bool, 1)
		go func() { result <- probeManagementWithRoots(ctx, origin, f.transport(probeHost+":443"), f.roots) }()
		select {
		case <-f.started:
		case <-time.After(3 * time.Second):
			t.Fatal("RPC never arrived")
		}
		cancel()
		select {
		case ready := <-result:
			if ready {
				t.Fatal("cancelled response accepted")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("probe ignored cancellation")
		}
		select {
		case <-f.stopped:
		case <-time.After(2 * time.Second):
			t.Fatal("RPC survived cancellation")
		}
	})
	t.Run("blocked-tls", func(t *testing.T) {
		local, remote := net.Pipe()
		defer remote.Close()
		defer local.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		deadline, _ := ctx.Deadline()
		var bounded atomic.Bool
		dial := dialFunc(func(probe context.Context, _, _ string) (net.Conn, error) {
			d, ok := probe.Deadline()
			bounded.Store(ok && !d.After(deadline))
			return local, nil
		})
		if probeManagementWithRoots(ctx, origin, dial, nil) || !bounded.Load() || time.Since(deadline) > time.Second {
			t.Fatal("TLS exceeded the shared parent deadline")
		}
		closed(t, remote)
	})
	t.Run("late-dial", func(t *testing.T) {
		local, remote := net.Pipe()
		defer local.Close()
		defer remote.Close()
		started, release := make(chan struct{}), make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		caller, cancel := context.WithCancel(context.Background())
		defer cancel()
		dial := dialFunc(func(context.Context, string, string) (net.Conn, error) {
			close(started)
			<-release
			return local, nil
		})
		result := make(chan bool, 1)
		var slot atomic.Bool
		go func() { result <- probeManagementBounded(caller, origin, dial, nil, &slot) }()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("dial never started")
		}
		cancel()
		select {
		case ok := <-result:
			if ok {
				t.Fatal("late connection accepted")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("slow dial blocked cancellation")
		}
		rejected := dialFunc(func(context.Context, string, string) (net.Conn, error) {
			t.Error("overlapping management dial admitted")
			return nil, errors.New("busy")
		})
		if !slot.Load() || probeManagementBounded(context.Background(), origin, rejected, nil, &slot) {
			t.Fatal("cancelled but outstanding dial lost admission")
		}
		unblock()
		closed(t, remote)
		deadline := time.Now().Add(time.Second)
		for slot.Load() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if slot.Load() {
			t.Fatal("slot retained after late worker exit")
		}
	})
}

func TestManagementProbeNeverRedialsOrRetries(t *testing.T) {
	f := newManagementFixture(t, "unavailable")
	if probeManagementWithRoots(context.Background(), "https://"+probeHost, f.transport(probeHost+":443"), f.roots) ||
		f.dials.Load() != 1 || f.calls.Load() != 1 || f.closes.Load() != 1 {
		t.Fatal("retryable RPC failure must finish the only attempt")
	}
	local, remote := net.Pipe()
	defer remote.Close()
	var dials, closes atomic.Int32
	dial := dialFunc(func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return &probeCloseCounter{local, &closes}, errors.New("fixture failure")
	})
	if probeManagement(context.Background(), "https://"+probeHost, dial) || dials.Load() != 1 || closes.Load() != 1 {
		t.Fatal("failed transport was retained or retried")
	}
}
