// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	management "github.com/netbirdio/netbird/shared/management/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const managementProbeTimeout = 5 * time.Second

var managementLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// Accept a management origin, never an arbitrary gRPC resolver or request URI.
func managementProbeTarget(origin string) (host, address string, ok bool) {
	if len(origin) > 2048 || !strings.HasPrefix(origin, "https://") || strings.ContainsAny(origin, "%?#@\\") {
		return "", "", false
	}
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Host == "" || strings.HasSuffix(u.Host, ":") ||
		(u.Path != "" && u.Path != "/") {
		return "", "", false
	}
	host = u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is6() != strings.HasPrefix(u.Host, "[") {
			return "", "", false
		}
	} else {
		if len(host) > 253 || strings.HasPrefix(u.Host, "[") {
			return "", "", false
		}
		labels := strings.Split(host, ".")
		for _, label := range labels {
			if !managementLabel.MatchString(label) {
				return "", "", false
			}
		}
		// Reject ambiguous numeric hosts rather than handing them to a resolver.
		if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
			return "", "", false
		}
	}
	port := u.Port()
	if port == "" {
		port = "443"
	} else if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "", "", false
	}
	return host, net.JoinHostPort(host, port), true
}

// Only proves an authenticated response from management over this transport.
// This does not start the SDK, enroll a peer or establish data-plane readiness.
// One SDK owner is permitted per process. Keep the slot even if a dialer
// ignores cancellation and a replacement engine has already started.
var controlProbeSlot atomic.Bool

func probeManagement(parent context.Context, origin string, dial tcpDialer) bool {
	return probeManagementBounded(parent, origin, dial, nil, &controlProbeSlot)
}

func probeManagementBounded(parent context.Context, origin string, dial tcpDialer, roots *x509.CertPool, slot *atomic.Bool) bool {
	if parent == nil || parent.Err() != nil || dial == nil {
		return false
	}
	deadline := time.Now().Add(managementProbeTimeout)
	if d, ok := parent.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	host, address, ok := managementProbeTarget(origin)
	if !ok || !time.Now().Before(deadline) {
		return false
	}
	// Inherit cancellation and the shorter deadline, never caller RPC metadata.
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	if !slot.CompareAndSwap(false, true) {
		return false
	}
	result := make(chan bool, 1)
	go func() {
		ready := managementExchange(ctx, host, address, dial, roots)
		slot.Store(false)
		result <- ready
	}()
	select {
	case <-parent.Done():
		return false
	case <-ctx.Done():
		return false
	case ready := <-result:
		return ready && parent.Err() == nil && ctx.Err() == nil && time.Now().Before(deadline)
	}
}

func managementExchange(ctx context.Context, host, address string, dial tcpDialer, roots *x509.CertPool) bool {
	if ctx.Err() != nil {
		return false
	}
	// Pre-open once. Even a late dial that ignored cancellation must relinquish
	// its socket; gRPC cannot retry the dial or choose another transport.
	raw, err := dial.DialContext(ctx, "tcp", address)
	if raw == nil {
		return false
	}
	socket := &managementProbeConn{Conn: raw}
	defer socket.Close()
	if err != nil || ctx.Err() != nil {
		return false
	}
	interrupt := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer interrupt()
	var used atomic.Bool
	client, err := grpc.NewClient("passthrough:///"+address,
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12,
		})),
		grpc.WithNoProxy(), grpc.WithDisableServiceConfig(), grpc.WithDisableRetry(),
		grpc.WithContextDialer(func(attempt context.Context, _ string) (net.Conn, error) {
			if attempt.Err() != nil || ctx.Err() != nil || !used.CompareAndSwap(false, true) {
				return nil, errors.New("management probe unavailable")
			}
			return socket, nil
		}))
	if err != nil {
		return false
	}
	defer client.Close()
	key, err := management.NewManagementServiceClient(client).GetServerKey(ctx, &management.Empty{},
		grpc.MaxCallRecvMsgSize(4096), grpc.MaxRetryRPCBufferSize(0), grpc.WaitForReady(false))
	return err == nil && key != nil && strings.TrimSpace(key.GetKey()) != "" && ctx.Err() == nil
}

// Cancellation can race gRPC transport shutdown and the caller's return.
type managementProbeConn struct {
	net.Conn
	once sync.Once
	err  error
}

func (c *managementProbeConn) Close() error {
	c.once.Do(func() { c.err = c.Conn.Close() })
	return c.err
}
