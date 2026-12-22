// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"google.golang.org/grpc/metadata"
)

const returnAddress = "8.8.4.4"

func returnFixture(t *testing.T) (*Deferred, map[string]adapter.Outbound, *reportTestURLGroup) {
	t.Helper()
	d, nodes, group := readinessFixture(t)
	d.done = make(chan struct{})
	d.options.ManagedNamespace = "managed-netbird/" + strings.Repeat("A", 43)
	d.options.StateDirectory = filepath.Join(os.TempDir(), d.options.ManagedNamespace)
	d.options.ConnectionMode, d.options.Detour = "vless", "pool"
	d.current.options = d.options
	d.current.underlay = newUnderlay(d.ctx, vlessGroupDialer{manager: d.current.manager, tag: "pool"})
	t.Cleanup(d.current.underlay.Close)
	for _, tag := range []string{"chosen", "other"} {
		nodes[tag].(*graphOutbound).dial = func(context.Context, string, M.Socksaddr) (net.Conn, error) {
			t.Error("return check opened another connection through the SDK underlay")
			return nil, net.ErrClosed
		}
	}
	return d, nodes, group
}

// A synthetic TCP peer address on the existing in-memory TLS fixture. A
// missing inner connection counts any unexpected I/O without opening a socket.
type returnTestSocket struct {
	net.Conn
	remote     net.Addr
	io, closes atomic.Int32
}

type revokedReturnSocket struct {
	*returnTestSocket
	calls  atomic.Int32
	revoke func()
}

func (s *revokedReturnSocket) RemoteAddr() net.Addr {
	if s.calls.Add(1) == 2 {
		s.revoke()
	}
	return s.remote
}

func (s *returnTestSocket) RemoteAddr() net.Addr { return s.remote }
func (s *returnTestSocket) Close() error {
	s.closes.Add(1)
	if s.Conn == nil {
		return nil
	}
	return s.Conn.Close()
}
func (s *returnTestSocket) Read(b []byte) (int, error) {
	s.io.Add(1)
	if s.Conn == nil {
		return 0, net.ErrClosed
	}
	return s.Conn.Read(b)
}
func (s *returnTestSocket) Write(b []byte) (int, error) {
	s.io.Add(1)
	if s.Conn == nil {
		return 0, net.ErrClosed
	}
	return s.Conn.Write(b)
}

func newReturnSocket(t *testing.T, f *managementFixture) *returnTestSocket {
	t.Helper()
	socket := &returnTestSocket{remote: &net.TCPAddr{IP: net.ParseIP(returnAddress).To4(), Port: 443}}
	if f != nil {
		ctx, cancel := context.WithTimeout(context.Background(), managementProbeTimeout)
		defer cancel()
		conn, err := f.transport(returnAddress+":443").DialContext(ctx, "tcp", returnAddress+":443")
		if err != nil {
			t.Fatal("in-memory socket unavailable")
		}
		socket.Conn = conn
	}
	return socket
}

func readyReturn(t *testing.T, ctx context.Context, d *Deferred) *DirectReturnReadiness {
	t.Helper()
	f := newManagementFixture(t, "valid")
	socket := newReturnSocket(t, f)
	ticket := d.probeDirectReturn(ctx, d.options.ManagedNamespace, d.options.ManagementURL, returnAddress,
		socket, f.roots, &atomic.Bool{})
	if ticket == nil || f.calls.Load() != 1 || f.dials.Load() != 1 || f.closes.Load() != 1 || socket.closes.Load() != 1 {
		t.Fatal("expected a single authenticated exchange and one close")
	}
	return ticket
}

func TestDirectReturnConsumesOnlyBoundSocketOnce(t *testing.T) {
	d, _, _ := returnFixture(t)
	ns, origin := d.options.ManagedNamespace, d.options.ManagementURL
	previous := d.returnOwnerLocked(ns, origin)
	ctx := metadata.AppendToOutgoingContext(context.Background(), "x-private-fixture", "local-only")
	ticket := readyReturn(t, ctx, d)
	copy := *ticket
	if fmt.Sprintf("%v %#v", ticket, copy) != "DirectReturnReadiness([redacted]) DirectReturnReadiness([redacted])" ||
		fmt.Sprintf("%#v", d.returnReady) != "DirectReturnSample([redacted])" {
		t.Fatal("receipt disclosed private state")
	}
	if d.ConsumeDirectReturn(nil, ns, origin, returnAddress) ||
		d.ConsumeDirectReturn(&copy, ns, origin, returnAddress) ||
		!d.ConsumeDirectReturn(ticket, ns, origin, returnAddress) ||
		d.ConsumeDirectReturn(ticket, ns, origin, returnAddress) || d.returnReady != nil ||
		d.probeCancel != nil || d.returnOwnerLocked(ns, origin) != previous {
		t.Fatal("wrong receipt, repeated use or modified VLESS owner")
	}
}

func TestDirectReturnRejectsUnboundTargetsAndOwners(t *testing.T) {
	d, _, _ := returnFixture(t)
	origin, ns := d.options.ManagementURL, d.options.ManagedNamespace
	reject := func(ctx context.Context, d *Deferred, namespace, url, ip string, remote net.Addr) {
		t.Helper()
		socket := &returnTestSocket{remote: remote}
		if d.ProbeDirectReturn(ctx, namespace, url, ip, socket) != nil ||
			socket.closes.Load() != 1 || socket.io.Load() != 0 {
			t.Fatal("invalid authority reached the socket or leaked ownership")
		}
	}
	ctx := context.Background()
	remote := &net.TCPAddr{IP: net.ParseIP(returnAddress), Port: 443}
	if !ValidDirectReturnTarget(origin, returnAddress) || !DirectReturnRemoteMatches(remote, returnAddress) {
		t.Fatal("valid target rejected")
	}
	for _, bad := range []string{"", "http://" + probeHost, origin + ":443", origin + "/", origin + ":8443",
		"https://Management.example.invalid", "https://localhost", "https://test.localhost", "https://one.7bad",
		"https://user@" + probeHost, origin + "?query", origin + "#fragment", "https://" + returnAddress} {
		if ValidDirectReturnTarget(bad, returnAddress) {
			t.Fatal("noncanonical management name allowed")
		}
		reject(ctx, d, ns, bad, returnAddress, remote)
	}
	for _, ip := range []string{"", "08.8.4.4", "8.8.4.4:443", "::ffff:8.8.4.4", "2001:db8::1", net.IPv4(0, 1, 2, 3).String(),
		net.IPv4(10, 0, 0, 7).String(),
		net.IPv4(127, 0, 0, 1).String(),
		net.IPv4(100, 64, 0, 1).String(),
		net.IPv4(169, 254, 1, 1).String(),
		net.IPv4(172, 16, 1, 1).String(),
		net.IPv4(192, 168, 1, 1).String(),
		net.IPv4(192, 0, 0, 9).String(),
		net.IPv4(192, 0, 2, 1).String(),
		net.IPv4(198, 18, 1, 1).String(),
		net.IPv4(198, 51, 100, 1).String(),
		net.IPv4(203, 0, 113, 1).String(),
		net.IPv4(224, 0, 0, 1).String(),
		net.IPv4(240, 0, 0, 1).String()} {
		if ValidDirectReturnTarget(origin, ip) {
			t.Fatal("special or noncanonical return target allowed")
		}
		reject(ctx, d, ns, origin, ip, &net.TCPAddr{IP: net.ParseIP(ip), Port: 443})
	}
	for _, bad := range []net.Addr{nil, (*net.TCPAddr)(nil), &net.UDPAddr{IP: remote.IP, Port: 443},
		&net.TCPAddr{IP: remote.IP, Port: 80}, &net.TCPAddr{IP: remote.IP, Port: 443, Zone: "zone"},
		&net.TCPAddr{IP: net.ParseIP("1.1.1.1"), Port: 443}, &net.TCPAddr{IP: net.ParseIP("::1"), Port: 443}} {
		reject(ctx, d, ns, origin, returnAddress, bad)
	}
	cancelled, stop := context.WithCancel(ctx)
	stop()
	reject(cancelled, d, ns, origin, returnAddress, remote)
	reject(ctx, nil, ns, origin, returnAddress, remote)
	reject(ctx, d, ns+"-other", origin, returnAddress, remote)
	reject(ctx, d, ns, "https://other.example.invalid", returnAddress, remote)
	// Replace the identity after admission, just as the already connected
	// socket is being claimed. TLS must not write a ClientHello.
	stale := &revokedReturnSocket{returnTestSocket: newReturnSocket(t, nil), revoke: func() {
		d.current.mu.Lock()
		d.current.identityEvidence = strings.Repeat("B", 42) + "A"
		d.current.mu.Unlock()
	}}
	if d.ProbeDirectReturn(ctx, ns, origin, returnAddress, stale) != nil ||
		stale.calls.Load() != 2 || stale.io.Load() != 0 || stale.closes.Load() != 1 {
		t.Fatal("stale management identity reached the TLS transport")
	}
	for _, change := range []func(*Deferred){
		func(d *Deferred) { d.current = nil },
		func(d *Deferred) { d.current.ready = false },
		func(d *Deferred) { d.current.client = (*pendingPeer)(nil) },
		func(d *Deferred) { d.current.options.ConnectionMode = "direct" },
		func(d *Deferred) { d.current.options.SetupKey = "unused" },
		func(d *Deferred) { d.current.options.RecoverExisting = true },
		func(d *Deferred) { d.options.CredentialPending = true },
		func(d *Deferred) { d.current.options.ManagedNamespace = "" },
		func(d *Deferred) { d.current.options.ManagementURL = "https://other.example.invalid" },
		func(d *Deferred) { d.current.identityEvidence = "" },
		func(d *Deferred) { d.current.underlay = nil },
		func(d *Deferred) { d.current.underlay.Close() },
		func(d *Deferred) { d.reportUpdates++ },
	} {
		d, _, _ := returnFixture(t)
		change(d)
		reject(ctx, d, ns, origin, returnAddress, remote)
	}
}

func TestDirectReturnRequiresAuthenticatedManagement(t *testing.T) {
	for _, mode := range []string{"untrusted", "wrong-name", "empty", "oversize", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			d, _, _ := returnFixture(t)
			f := newManagementFixture(t, mode)
			socket := newReturnSocket(t, f)
			if mode == "wrong-name" {
				d.options.ManagementURL = "https://different.example.invalid"
				d.current.options.ManagementURL = d.options.ManagementURL
			}
			ns, origin := d.options.ManagedNamespace, d.options.ManagementURL
			var ticket *DirectReturnReadiness
			if mode == "untrusted" {
				ticket = d.ProbeDirectReturn(context.Background(), ns, origin, returnAddress, socket)
			} else {
				ticket = d.probeDirectReturn(context.Background(), ns, origin, returnAddress, socket, f.roots, &atomic.Bool{})
			}
			want := int32(1)
			if mode == "wrong-name" || mode == "untrusted" {
				want = 0
			}
			if ticket != nil || d.returnReady != nil || f.calls.Load() != want || f.dials.Load() != 1 ||
				socket.io.Load() == 0 || socket.closes.Load() != 1 || f.closes.Load() != 1 {
				t.Fatal("unauthenticated, failed or retried exchange")
			}
		})
	}
}

func TestDirectReturnRetiresWithOwnerOrUnderlay(t *testing.T) {
	for _, event := range []string{"wrong-address", "wrong-origin", "wrong-owner", "cancel", "epoch", "close",
		"reset", "identity", "client", "detour", "selection", "leaf", "expired", "future", "replacement", "failed-replacement"} {
		t.Run(event, func(t *testing.T) {
			d, nodes, group := returnFixture(t)
			ns, origin, address := d.options.ManagedNamespace, d.options.ManagementURL, returnAddress
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ticket := readyReturn(t, ctx, d)
			switch event {
			case "wrong-address":
				address = "1.1.1.1"
			case "wrong-origin":
				origin = "https://another.example.invalid"
			case "wrong-owner":
				ns += "-other"
			case "cancel":
				cancel()
			case "epoch":
				d.InterfaceUpdated()
			case "close":
				if err := d.Close(); err != nil {
					t.Fatal("deferred close failed")
				}
			case "reset":
				d.current.underlay.Reset()
			case "identity":
				d.current.identityEvidence = strings.Repeat("B", 42) + "A"
			case "client":
				d.current.client = &pendingPeer{}
			case "detour":
				d.current.options.Detour = "other"
			case "selection":
				group.tcp = "other"
			case "leaf":
				nodes["chosen"] = &graphOutbound{kind: "vless", networks: []string{"tcp"}}
			case "expired":
				d.returnReady.sampled = time.Now().Add(-30 * time.Second)
			case "future":
				d.returnReady.sampled = time.Now().Add(time.Minute)
			case "failed-replacement":
				f := newManagementFixture(t, "empty")
				socket := newReturnSocket(t, f)
				if d.probeDirectReturn(ctx, ns, origin, address, socket, f.roots, &atomic.Bool{}) != nil ||
					f.calls.Load() != 1 || socket.closes.Load() != 1 {
					t.Fatal("failed replacement was accepted or leaked its socket")
				}
			case "replacement":
				newer := readyReturn(t, ctx, d)
				if d.ConsumeDirectReturn(ticket, ns, origin, address) || !d.ConsumeDirectReturn(newer, ns, origin, address) {
					t.Fatal("old receipt affected its replacement")
				}
				return
			}
			if d.ConsumeDirectReturn(ticket, ns, origin, address) || d.returnReady != nil ||
				d.ConsumeDirectReturn(ticket, d.options.ManagedNamespace, d.options.ManagementURL, returnAddress) {
				t.Fatal("stale or mismatched receipt retained authority")
			}
		})
	}

	t.Run("network-change-during-consumption", func(t *testing.T) {
		d, _, _ := returnFixture(t)
		gate := &suspendedControlLookup{OutboundManager: d.current.manager, entered: make(chan struct{}), release: make(chan struct{})}
		d.current.manager = gate
		ticket := readyReturn(t, context.Background(), d)
		consume := func() bool {
			return d.ConsumeDirectReturn(ticket, d.options.ManagedNamespace, d.options.ManagementURL, returnAddress)
		}
		gate.armed.Store(true)
		done := make(chan bool, 1)
		go func() { done <- consume() }()
		select {
		case <-gate.entered:
		case <-time.After(3 * time.Second):
			close(gate.release)
			t.Fatal("no proof revalidation")
		}
		replayed := consume()
		d.InterfaceUpdated()
		close(gate.release)
		select {
		case accepted := <-done:
			if replayed || accepted || d.returnReady != nil {
				t.Fatal("intervening network change or replay ignored")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("consumption did not terminate")
		}
	})
}

func TestDirectReturnCancellationAndExclusiveSlot(t *testing.T) {
	d, _, _ := returnFixture(t)
	other, _, _ := returnFixture(t)
	ns, origin := d.options.ManagedNamespace, d.options.ManagementURL
	f := newManagementFixture(t, "wait")
	first := newReturnSocket(t, f)
	slot := &atomic.Bool{}
	done := make(chan *DirectReturnReadiness, 1)
	go func() {
		done <- d.probeDirectReturn(context.Background(), ns, origin, returnAddress, first, f.roots, slot)
	}()
	select {
	case <-f.started:
	case <-time.After(3 * time.Second):
		t.Fatal("control exchange not started")
	}
	for _, owner := range []*Deferred{d, other} {
		second := newReturnSocket(t, nil)
		if owner.probeDirectReturn(context.Background(), ns, origin, returnAddress, second, f.roots, slot) != nil ||
			second.io.Load() != 0 || second.closes.Load() != 1 {
			t.Fatal("concurrent probe was not fenced")
		}
	}
	d.InterfaceUpdated()
	select {
	case ticket := <-done:
		if ticket != nil || d.returnReady != nil || first.closes.Load() != 1 || f.calls.Load() != 1 {
			t.Fatal("retired network retained a socket or a receipt")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("network update did not interrupt management")
	}
	select {
	case <-f.stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("RPC did not terminate after network loss")
	}
}
