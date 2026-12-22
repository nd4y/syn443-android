package netbird

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

func readyControl(t *testing.T, d *Deferred) *ControlReadiness {
	t.Helper()
	ticket := d.probeRestrictedManagement(context.Background(), d.options.ManagedNamespace, "pool", func(context.Context, string, tcpDialer) bool {
		return true
	})
	if ticket == nil {
		t.Fatal("missing private management receipt")
	}
	return ticket
}

func TestRestrictedManagementConsumesOneLiveReceipt(t *testing.T) {
	d, nodes, _ := readinessFixture(t)
	other, _, _ := readinessFixture(t)
	f := newManagementFixture(t, "valid")
	ns := d.options.ManagedNamespace
	nodes["chosen"].(*graphOutbound).dial = func(ctx context.Context, n string, a M.Socksaddr) (net.Conn, error) {
		return f.transport(probeHost+":443").DialContext(ctx, n, a.String())
	}
	for _, invalid := range []string{"", ns + "-other"} {
		if d.ProbeRestrictedManagement(context.Background(), invalid, "pool") != nil || f.dials.Load() != 0 {
			t.Fatal("wrong namespace reached the dialer")
		}
	}
	ticket := d.probeRestrictedManagement(context.Background(), ns, "pool", func(ctx context.Context, origin string, dial tcpDialer) bool {
		return probeManagementWithRoots(ctx, origin, dial, f.roots)
	})
	if ticket == nil || f.dials.Load() != 1 || f.calls.Load() != 1 || f.closes.Load() != 1 {
		t.Fatal("expected a single authenticated observation")
	}
	cloned := *ticket
	if fmt.Sprintf("%v %#v", ticket, cloned) != "ControlReadiness([redacted]) ControlReadiness([redacted])" {
		t.Fatal("private ticket rendering")
	}
	if other.ConsumeRestrictedManagement(ticket, ns, "pool") ||
		d.ConsumeRestrictedManagement(nil, ns, "pool") ||
		d.ConsumeRestrictedManagement(&ControlReadiness{}, ns, "pool") ||
		d.ConsumeRestrictedManagement(&cloned, ns, "pool") ||
		!d.ConsumeRestrictedManagement(ticket, ns, "pool") ||
		d.ConsumeRestrictedManagement(ticket, ns, "pool") ||
		d.ConsumeRestrictedManagement(&cloned, ns, "pool") || f.dials.Load() != 1 {
		t.Fatal("ticket not bound to exactly one consumption")
	}
}

type controlProbeLookup struct {
	adapter.OutboundManager
	calls atomic.Int32
}

func (m *controlProbeLookup) Outbound(tag string) (adapter.Outbound, bool) {
	m.calls.Add(1)
	return m.OutboundManager.Outbound(tag)
}

func TestRestrictedManagementRequiresReadyDirectIdentityBeforeDetour(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Deferred)
	}{
		{"no-owner", func(d *Deferred) { d.current = nil }},
		{"not-started", func(d *Deferred) { d.current.ready = false }},
		{"closed", func(d *Deferred) { d.current.closed = true }},
		{"missing-client", func(d *Deferred) { d.current.client = nil }},
		{"typed-nil-client", func(d *Deferred) { d.current.client = (*pendingPeer)(nil) }},
		{"enrollment-pending", func(d *Deferred) { d.current.options.CredentialPending = true }},
		{"setup-present", func(d *Deferred) { d.current.options.SetupKey = "unused" }},
		{"recovering", func(d *Deferred) { d.current.options.RecoverExisting = true }},
		{"missing-namespace", func(d *Deferred) { d.current.options.ManagedNamespace = "" }},
		{"different-namespace", func(d *Deferred) { d.current.options.ManagedNamespace += "-other" }},
		{"no-identity", func(d *Deferred) { d.current.identityEvidence = "" }},
		{"noncanonical-identity", func(d *Deferred) { d.current.identityEvidence = strings.Repeat("A", 42) + "B" }},
		{"already-vless", func(d *Deferred) { d.current.options.ConnectionMode = "vless" }},
		{"direct-with-detour", func(d *Deferred) { d.current.options.Detour = "pool" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, nodes, _ := readinessFixture(t)
			graph := &controlProbeLookup{OutboundManager: d.current.manager}
			d.current.manager = graph
			var dials atomic.Int32
			for _, tag := range []string{"chosen", "other"} {
				nodes[tag].(*graphOutbound).dial = func(context.Context, string, M.Socksaddr) (net.Conn, error) {
					dials.Add(1)
					return nil, net.ErrClosed
				}
			}
			probe := func() {
				t.Helper()
				if d.ProbeRestrictedManagement(context.Background(), d.options.ManagedNamespace, "pool") != nil ||
					d.controlReady != nil || d.probeCancel != nil {
					t.Fatal("rejected probe left a management receipt or an active slot")
				}
			}
			// First prove that this exact graph reaches the intercepted dial
			// through the public entry point. No real socket is opened.
			probe()
			if graph.calls.Swap(0) == 0 || dials.Swap(0) != 1 {
				t.Fatal("ready direct peer did not reach the test dialer exactly once")
			}
			tc.change(d)
			probe()
			if graph.calls.Load() != 0 || dials.Load() != 0 {
				t.Fatal("ineligible direct peer reached the VLESS graph")
			}
		})
	}
}

func TestRestrictedManagementRejectsChangedBinding(t *testing.T) {
	for _, reason := range []string{"unsealed", "recovering", "wrong-owner-namespace", "client-during-probe", "identity-during-probe"} {
		t.Run(reason, func(t *testing.T) {
			d, _, _ := readinessFixture(t)
			if reason == "unsealed" {
				d.current.identityEvidence = ""
			}
			if reason == "recovering" {
				d.current.options.RecoverExisting = true
			}
			if reason == "wrong-owner-namespace" {
				d.current.options.ManagedNamespace += "-other"
			}
			called := false
			got := d.probeRestrictedManagement(context.Background(), d.options.ManagedNamespace, "pool",
				func(context.Context, string, tcpDialer) bool {
					called = true
					switch reason {
					case "client-during-probe":
						d.current.client = &pendingPeer{}
					case "identity-during-probe":
						d.current.identityEvidence = strings.Repeat("B", 42) + "A"
					}
					return true
				})
			if got != nil || d.controlReady != nil || called != strings.HasSuffix(reason, "-during-probe") {
				t.Fatal("probe failed to enforce the original managed identity")
			}
		})
	}
	for _, reason := range []string{"namespace", "detour", "owner", "account", "identity", "client", "vless", "pending",
		"setup", "recovering", "inactive", "expired", "future", "leaf", "selection", "epoch", "update", "context"} {
		t.Run(reason, func(t *testing.T) {
			d, nodes, group := readinessFixture(t)
			ticket := readyControl(t, d)
			ns, tag := d.options.ManagedNamespace, "pool"
			switch reason {
			case "namespace":
				ns += "-other"
			case "detour":
				tag = "chosen"
			case "owner":
				other, _, _ := readinessFixture(t)
				d.current = other.current
			case "account":
				d.current.options.ManagedNamespace += "-other"
			case "identity":
				d.current.identityEvidence = strings.Repeat("B", 42) + "A"
			case "client":
				d.current.client = &pendingPeer{}
			case "vless":
				d.current.options.ConnectionMode = "vless"
			case "pending":
				d.current.options.CredentialPending = true
			case "recovering":
				d.current.options.RecoverExisting = true
			case "setup":
				d.current.options.SetupKey = "unused"
			case "inactive":
				d.current.ready = false
			case "expired":
				d.controlReady.sampled = time.Now().Add(-30 * time.Second)
			case "future":
				d.controlReady.sampled = time.Now().Add(time.Hour)
			case "leaf":
				nodes["chosen"] = &graphOutbound{kind: "vless", networks: []string{"tcp"}}
			case "selection":
				group.tcp = "other"
			case "epoch":
				d.reportEpoch++
			case "update":
				d.reportUpdates++
			case "context":
				d.cancel()
			}
			if d.ConsumeRestrictedManagement(ticket, ns, tag) || d.controlReady != nil ||
				d.ConsumeRestrictedManagement(ticket, d.options.ManagedNamespace, "pool") {
				t.Fatal("accepted or retained a mismatched ticket")
			}
		})
	}
}

func TestRestrictedManagementRetiresOnReplacementUpdateAndClose(t *testing.T) {
	d, _, _ := readinessFixture(t)
	d.done = make(chan struct{})
	consume := func(ticket *ControlReadiness) bool {
		return d.ConsumeRestrictedManagement(ticket, d.options.ManagedNamespace, "pool")
	}
	previous := readyControl(t, d)
	if d.observeRestrictedControl(context.Background(), "pool", func(context.Context, string, tcpDialer) bool {
		if consume(previous) {
			t.Fatal("previous ticket survived probe admission")
		}
		return false
	}) != nil || consume(previous) {
		t.Fatal("failed replacement restored previous readiness")
	}
	previous = readyControl(t, d)
	next := readyControl(t, d)
	if consume(previous) || !consume(next) {
		t.Fatal("old ticket interfered with a newer one")
	}
	previous = readyControl(t, d)
	d.InterfaceUpdated()
	if consume(previous) || d.controlReady != nil {
		t.Fatal("network change retained readiness")
	}
	next = readyControl(t, d)
	if d.Close() != nil || consume(next) || d.controlReady != nil {
		t.Fatal("retired client retained readiness")
	}
}

// Pause a lookup after consumption starts, without any network I/O.
type suspendedControlLookup struct {
	adapter.OutboundManager
	armed            atomic.Bool
	entered, release chan struct{}
}

func (m *suspendedControlLookup) Outbound(tag string) (adapter.Outbound, bool) {
	if m.armed.CompareAndSwap(true, false) {
		close(m.entered)
		<-m.release
	}
	return m.OutboundManager.Outbound(tag)
}

func TestRestrictedManagementConcurrentConsumeAndRetirement(t *testing.T) {
	for _, test := range []string{"one-winner", "replacement", "update", "close"} {
		t.Run(test, func(t *testing.T) {
			d, _, _ := readinessFixture(t)
			d.done = make(chan struct{})
			gate := &suspendedControlLookup{OutboundManager: d.current.manager, entered: make(chan struct{}), release: make(chan struct{})}
			d.current.manager = gate
			ticket := readyControl(t, d)
			consume := func(p *ControlReadiness) bool {
				return d.ConsumeRestrictedManagement(p, d.options.ManagedNamespace, "pool")
			}
			gate.armed.Store(true)
			done := make(chan bool, 1)
			go func() { done <- consume(ticket) }()
			select {
			case <-gate.entered:
			case <-time.After(2 * time.Second):
				close(gate.release)
				t.Fatal("consumption did not reach selected leaf lookup")
			}
			var next *ControlReadiness
			func() {
				defer close(gate.release)
				if !d.mu.TryLock() {
					t.Fatal("selected leaf lookup held the owner lock")
				}
				d.mu.Unlock()
				if consume(ticket) {
					t.Fatal("two consumers admitted")
				}
				switch test {
				case "replacement":
					next = readyControl(t, d)
				case "update":
					d.InterfaceUpdated()
				case "close":
					if d.Close() != nil {
						t.Fatal("unexpected close error")
					}
				}
			}()
			select {
			case won := <-done:
				if won != (test == "one-winner") || consume(ticket) || next != nil && !consume(next) {
					t.Fatal("incorrect consumption after overlapping retirement")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("receipt consumption blocked")
			}
		})
	}
}
