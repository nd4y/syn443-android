// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

// A real management exchange inside bufconn. Only the selected TCP object
// may reach it. The alternate exit and the SDK are never usable.
func heldTestDetour(t *testing.T, nodes map[string]adapter.Outbound, f *managementFixture) {
	t.Helper()
	nodes["other"].(*graphOutbound).dial = func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		t.Error("unexpected alternate exit")
		return nil, net.ErrClosed
	}
	nodes["chosen"].(*graphOutbound).dial = func(ctx context.Context, n string, a M.Socksaddr) (net.Conn, error) {
		return f.transport(probeHost+":443").DialContext(ctx, n, a.String())
	}
}

func heldTestControl(ctx context.Context, d *Deferred, f *managementFixture) *ControlReadiness {
	return d.probeRestrictedManagement(ctx, d.options.ManagedNamespace, "pool",
		func(ctx context.Context, origin string, dial tcpDialer) bool {
			return probeManagementWithRoots(ctx, origin, dial, f.roots)
		})
}

func TestHeldManagementAuthenticatesBothPaths(t *testing.T) {
	d, nodes, _ := heldPeerFixture(t)
	ns, origin := d.options.ManagedNamespace, d.options.ManagementURL
	ctx := context.Background()
	consume := func(ticket *ControlReadiness) bool {
		return d.ConsumeRestrictedManagement(ticket, ns, "pool")
	}
	consumeDirect := func(ticket *DirectReturnReadiness) bool {
		return d.ConsumeDirectReturn(ticket, ns, origin, returnAddress)
	}
	f := newManagementFixture(t, "valid")
	heldTestDetour(t, nodes, f)
	proxy := heldTestControl(ctx, d, f)
	if proxy == nil || f.calls.Load() != 1 || f.dials.Load() != 1 || f.closes.Load() != 1 {
		t.Fatal("missing authenticated VLESS observation")
	}
	copyProxy := *proxy
	if consume(&copyProxy) || !consume(proxy) || consume(proxy) {
		t.Fatal("held VLESS receipt was transferable or repeatable")
	}
	direct := readyReturn(t, ctx, d)
	copyDirect := *direct
	if consumeDirect(&copyDirect) || !consumeDirect(direct) || consumeDirect(direct) {
		t.Fatal("held direct receipt was transferable or repeatable")
	}

	// Switching direction must revoke even if the new exchange fails.
	direct = readyReturn(t, ctx, d)
	bad := newManagementFixture(t, "empty")
	heldTestDetour(t, nodes, bad)
	if heldTestControl(ctx, d, bad) != nil || bad.calls.Load() != 1 || consumeDirect(direct) {
		t.Fatal("failed VLESS authentication kept a previous grant")
	}
	proxy = readyControl(t, d)
	bad = newManagementFixture(t, "empty")
	socket := newReturnSocket(t, bad)
	if d.probeDirectReturn(ctx, ns, origin, returnAddress, socket, bad.roots, &atomic.Bool{}) != nil ||
		bad.calls.Load() != 1 || socket.closes.Load() != 1 || consume(proxy) {
		t.Fatal("failed direct authentication kept a previous grant")
	}
	if _, err := d.getClient(); err == nil || d.current.client != nil || d.current.underlay != nil || d.current.ready {
		t.Fatal("path observations started a client or installed a transport")
	}
}

func TestHeldManagementRejectsMissingAuthority(t *testing.T) {
	t.Run("changed-before-dial", func(t *testing.T) {
		d, nodes, group := heldPeerFixture(t)
		var calls atomic.Int32
		for _, tag := range []string{"chosen", "other"} {
			nodes[tag].(*graphOutbound).dial = func(context.Context, string, M.Socksaddr) (net.Conn, error) {
				calls.Add(1)
				return nil, net.ErrClosed
			}
		}
		attempted := false
		got := d.probeRestrictedManagement(context.Background(), d.options.ManagedNamespace, "pool",
			func(ctx context.Context, _ string, dial tcpDialer) bool {
				attempted = true
				group.tcp = "other"
				_, err := dial.DialContext(ctx, "tcp", probeHost+":443")
				return err == nil
			})
		if !attempted || got != nil || calls.Load() != 0 {
			t.Fatal("changed selection reached a VLESS dial")
		}
	})
	for _, kind := range []string{"namespace", "detour", "origin", "identity", "expected", "setup", "recover",
		"pending", "not-held", "owner-mode", "owner-origin", "owner-detour", "update", "retired", "mixed"} {
		t.Run(kind, func(t *testing.T) {
			d, nodes, _ := heldPeerFixture(t)
			ns, origin, tag := d.options.ManagedNamespace, d.options.ManagementURL, "pool"
			d.mu.Lock()
			o := d.current
			o.mu.Lock()
			before, options, evidence := d.options, o.options, o.identityEvidence
			switch kind {
			case "namespace":
				ns += "-other"
			case "detour":
				tag = "chosen" // A valid VLESS leaf is not the signed detour.
			case "origin":
				origin = "https://different.example.invalid"
			case "identity":
				o.identityEvidence = ""
			case "expected":
				d.options.HoldIdentityEvidence = ""
			case "setup":
				o.options.SetupKey = "unused"
			case "recover":
				d.options.RecoverExisting = true
			case "pending":
				o.options.CredentialPending = true
			case "not-held":
				d.options.HoldForPath = false
			case "owner-mode":
				o.options.ConnectionMode = "direct"
			case "owner-origin":
				o.options.ManagementURL = "https://different.example.invalid"
			case "owner-detour":
				o.options.Detour = "chosen"
			case "update":
				d.reportUpdates++
			case "mixed":
				nodes["other"] = &graphOutbound{kind: "direct"}
			}
			o.mu.Unlock()
			d.mu.Unlock()
			defer func() {
				if kind == "retired" {
					return
				}
				d.mu.Lock()
				o.mu.Lock()
				d.options, o.options, o.identityEvidence = before, options, evidence
				if kind == "update" {
					d.reportUpdates--
				}
				o.mu.Unlock()
				d.mu.Unlock()
			}()
			if kind == "retired" {
				d.cancel()
			}
			if kind != "origin" && d.probeRestrictedManagement(context.Background(), ns, tag,
				func(context.Context, string, tcpDialer) bool {
					t.Fatal("unavailable held path reached management")
					return false
				}) != nil {
				t.Fatal("unexpected VLESS receipt")
			}
			if kind != "detour" {
				socket := newReturnSocket(t, nil)
				if d.ProbeDirectReturn(context.Background(), ns, origin, returnAddress, socket) != nil ||
					socket.closes.Load() != 1 || socket.io.Load() != 0 {
					t.Fatal("unavailable held path performed direct I/O")
				}
			}
		})
	}
}

func TestHeldManagementRejectsChangedBinding(t *testing.T) {
	for _, path := range []string{"direct", "vless"} {
		for _, kind := range []string{"leaf", "selection", "epoch", "owner", "identity", "expiry", "caller", "update", "close"} {
			t.Run(path+"/"+kind, func(t *testing.T) {
				d, nodes, group := heldPeerFixture(t)
				ns, origin := d.options.ManagedNamespace, d.options.ManagementURL
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var consume func() bool
				if path == "direct" {
					ticket := readyReturn(t, ctx, d)
					consume = func() bool { return d.ConsumeDirectReturn(ticket, ns, origin, returnAddress) }
				} else {
					ticket := d.probeRestrictedManagement(ctx, ns, "pool", func(context.Context, string, tcpDialer) bool { return true })
					if ticket == nil {
						t.Fatal("missing held VLESS ticket")
					}
					consume = func() bool { return d.ConsumeRestrictedManagement(ticket, ns, "pool") }
				}
				switch kind {
				case "leaf":
					nodes["chosen"] = &graphOutbound{kind: "vless", networks: []string{"tcp"}}
				case "selection":
					group.tcp = "other"
				case "epoch":
					d.mu.Lock()
					d.reportEpoch++
					d.mu.Unlock()
				case "owner":
					d.mu.Lock()
					original := d.current
					d.current = &Outbound{options: original.options, manager: original.manager}
					d.mu.Unlock()
					defer func() {
						d.mu.Lock()
						d.current = original
						d.mu.Unlock()
					}()
				case "identity":
					o := d.current
					o.mu.Lock()
					old := o.identityEvidence
					o.identityEvidence = strings.Repeat("B", 42) + "A"
					if o.identityEvidence == old {
						o.identityEvidence = strings.Repeat("A", 43)
					}
					o.mu.Unlock()
					defer func() {
						o.mu.Lock()
						o.identityEvidence = old
						o.mu.Unlock()
					}()
				case "expiry":
					d.mu.Lock()
					if path == "direct" {
						d.returnReady.sampled = time.Now().Add(-30 * time.Second)
					} else {
						d.controlReady.sampled = time.Now().Add(-30 * time.Second)
					}
					d.mu.Unlock()
				case "caller":
					cancel()
				case "update":
					d.InterfaceUpdated()
				case "close":
					if d.Close() != nil {
						t.Fatal("failed to retire held peer")
					}
				}
				if consume() || consume() {
					t.Fatal("stale held receipt survived revocation")
				}
			})
		}
	}
}

func TestHeldManagementRetiresDuringProbe(t *testing.T) {
	for _, path := range []string{"direct", "vless"} {
		t.Run(path, func(t *testing.T) {
			d, nodes, _ := heldPeerFixture(t)
			f := newManagementFixture(t, "wait")
			heldTestDetour(t, nodes, f)
			ns, origin := d.options.ManagedNamespace, d.options.ManagementURL
			ctx := context.Background()
			done := make(chan bool, 1)
			if path == "direct" {
				socket := newReturnSocket(t, f)
				go func() {
					done <- d.probeDirectReturn(ctx, ns, origin, returnAddress, socket, f.roots, &atomic.Bool{}) != nil
				}()
			} else {
				go func() { done <- heldTestControl(ctx, d, f) != nil }()
			}
			select {
			case <-f.started:
			case <-time.After(3 * time.Second):
				t.Fatal("held management did not reach the local peer")
			}
			socket := newReturnSocket(t, nil)
			if d.ProbeDirectReturn(ctx, ns, origin, returnAddress, socket) != nil ||
				socket.io.Load() != 0 || socket.closes.Load() != 1 ||
				d.probeRestrictedManagement(ctx, ns, "pool", func(context.Context, string, tcpDialer) bool {
					t.Fatal("held directions used independent slots")
					return false
				}) != nil {
				t.Fatal("admitted a parallel probe")
			}
			d.InterfaceUpdated()
			select {
			case won := <-done:
				if won {
					t.Fatal("network change authorized a stale held path")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("network update did not interrupt held management")
			}
			select {
			case <-f.stopped:
			case <-time.After(3 * time.Second):
				t.Fatal("held RPC did not stop")
			}
		})
	}
}
