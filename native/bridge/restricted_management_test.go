// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	netbird "io.syn443/engine-netbird"
)

var testManagementNamespace = "managed-netbird/" + strings.Repeat("A", 43)

// Deliberately reusable. The bridge itself must prevent duplicate peer calls,
// even through a second host handle to the same check.
type managementTestPeer struct {
	adapter.Outbound
	probes, spends atomic.Int32
	ticket         *netbird.ControlReadiness
	duringProbe    func(context.Context)
	duringSpend    func()
	reject         bool
}

func (*managementTestPeer) Tag() string { return "mesh" }
func (p *managementTestPeer) ProbeRestrictedManagement(ctx context.Context, namespace, detour string) *netbird.ControlReadiness {
	p.probes.Add(1)
	if ctx.Err() != nil || namespace != testManagementNamespace || detour != "gateway" {
		return nil
	}
	if p.duringProbe != nil {
		p.duringProbe(ctx)
	}
	return p.ticket
}
func (p *managementTestPeer) ConsumeRestrictedManagement(ticket *netbird.ControlReadiness, namespace, detour string) bool {
	p.spends.Add(1)
	if p.duringSpend != nil {
		p.duringSpend()
	}
	return !p.reject && ticket != nil && ticket == p.ticket && namespace == testManagementNamespace && detour == "gateway"
}

type managementTestFixture struct {
	privateAdaptiveOwnerFixture
	runtime *Runtime
	peer    *managementTestPeer
	cancel  context.CancelFunc
	epoch   int64
	scope   string
	until   int64
}

func newManagementTestFixture(t *testing.T) *managementTestFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	f := &managementTestFixture{privateAdaptiveOwnerFixture: newPrivateAdaptiveOwnerFixture(t, nil), cancel: cancel,
		peer: &managementTestPeer{ticket: &netbird.ControlReadiness{}}}
	f.runtime = &Runtime{adaptive: f.owner, platform: &platform{lease: f.owner.hub.pool.lease},
		routes: newRouteRunner(ctx, func(tag string) (adapter.Outbound, bool) {
			return f.peer, tag == "mesh"
		})}
	f.until = f.now.Load() + 30_000
	f.configure(t, "CELLULAR_RESTRICTED", f.until+10_000)
	return f
}

func (f *managementTestFixture) configure(t *testing.T, mode string, until int64) {
	t.Helper()
	epoch, _, _ := f.owner.context()
	if !f.owner.configureModeDeadline(epoch, strings.Repeat("b", 64), mode, until) {
		t.Fatal("mode fixture failed")
	}
	epoch, scope, ready := f.owner.context()
	if !ready {
		t.Fatal("mode fixture not current")
	}
	f.epoch, f.scope = int64(epoch), scope
}

func (f *managementTestFixture) check(t *testing.T) *RestrictedManagementCheck {
	t.Helper()
	c := f.runtime.NewRestrictedManagementCheck("mesh", testManagementNamespace, "gateway", f.epoch, f.scope, f.until)
	if c == nil {
		t.Fatal("bounded restricted authority rejected")
	}
	t.Cleanup(c.Cancel)
	return c
}

func TestRestrictedManagementCheckSingleUse(t *testing.T) {
	for _, name := range []string{"success", "no-ticket", "peer-refused", "expired-in-probe", "network-changed-in-consume"} {
		t.Run(name, func(t *testing.T) {
			f := newManagementTestFixture(t)
			switch name {
			case "no-ticket":
				f.peer.ticket = nil
			case "peer-refused":
				f.peer.reject = true
			case "expired-in-probe":
				f.peer.duringProbe = func(context.Context) { f.now.Store(f.until) }
			case "network-changed-in-consume":
				f.peer.duringSpend = f.runtime.routes.networkChanged
			}
			c := f.check(t)
			alias := *c
			wantProbe := name != "no-ticket" && name != "expired-in-probe"
			if c.Consume() || c.Probe() != wantProbe || alias.Probe() || alias.Consume() != (name == "success") {
				t.Fatal("unexpected probe or consume result")
			}
			var wantSpends int32
			if wantProbe {
				wantSpends = 1
			}
			if c.Consume() || c.Probe() || f.peer.probes.Load() != 1 || f.peer.spends.Load() != wantSpends {
				t.Fatal("reused a check or repeated a peer operation")
			}
		})
	}
}

func TestRestrictedManagementCheckRequiresBoundedAuthority(t *testing.T) {
	f := newManagementTestFixture(t)
	reject := func(name, tag, namespace, detour string, epoch int64, scope string, until int64) {
		t.Helper()
		if c := f.runtime.NewRestrictedManagementCheck(tag, namespace, detour, epoch, scope, until); c != nil {
			c.Cancel()
			t.Fatalf("accepted %s", name)
		}
	}
	rejectCurrent := func(name string) {
		t.Helper()
		reject(name, "mesh", testManagementNamespace, "gateway", f.epoch, f.scope, f.until)
	}
	reject("missing namespace", "mesh", "", "gateway", f.epoch, f.scope, f.until)
	reject("self detour", "mesh", testManagementNamespace, "mesh", f.epoch, f.scope, f.until)
	reject("unknown tag", "missing", testManagementNamespace, "gateway", f.epoch, f.scope, f.until)
	reject("wrong epoch", "mesh", testManagementNamespace, "gateway", f.epoch+1, f.scope, f.until)
	reject("wrong scope", "mesh", testManagementNamespace, "gateway", f.epoch, strings.Repeat("d", 64), f.until)
	reject("expired", "mesh", testManagementNamespace, "gateway", f.epoch, f.scope, f.now.Load())
	reject("slow check", "mesh", testManagementNamespace, "gateway", f.epoch, f.scope, f.until+1)
	f.configure(t, "CELLULAR_RESTRICTED", f.until-1)
	rejectCurrent("beyond mode deadline")
	f.configure(t, "CELLULAR", f.until)
	rejectCurrent("normal cellular mode")
	f.configure(t, "CELLULAR_RESTRICTED", 0)
	rejectCurrent("missing temporary grant")
	f.configure(t, "CELLULAR_RESTRICTED", f.until)
	foreign := &leaseGuard{clock: f.now.Load}
	if err := foreign.set(f.until); err != nil {
		t.Fatal(err)
	}
	f.runtime.platform.lease = foreign
	rejectCurrent("different lease owner")
	f.runtime.platform.lease = f.owner.hub.pool.lease
	if err := f.runtime.platform.lease.set(f.until - 1); err != nil {
		t.Fatal(err)
	}
	rejectCurrent("beyond policy lease")
	if err := f.runtime.platform.lease.set(0); err != nil {
		t.Fatal(err)
	}
	rejectCurrent("unmanaged lease")
	if f.peer.probes.Load() != 0 || f.peer.spends.Load() != 0 {
		t.Fatal("unauthorized peer call")
	}
}

func TestRestrictedManagementCheckRejectsStaleAuthority(t *testing.T) {
	for _, name := range []string{"before-probe", "deadline", "clock-rewind", "mode-renewed", "deadline-restored", "mode-restored", "lease-renewed", "owner", "network", "peer", "context", "cancel"} {
		t.Run(name, func(t *testing.T) {
			f := newManagementTestFixture(t)
			peer := f.peer
			c := f.check(t)
			if name == "before-probe" {
				f.runtime.routes.networkChanged()
				if c.Probe() || c.Consume() || peer.probes.Load() != 0 || peer.spends.Load() != 0 {
					t.Fatal("stale request reached the peer")
				}
				return
			}
			if !c.Probe() {
				t.Fatal("missing initial proof")
			}
			switch name {
			case "deadline":
				f.now.Store(f.until)
			case "clock-rewind":
				f.now.Add(-1)
			case "mode-renewed":
				f.configure(t, "CELLULAR_RESTRICTED", f.until+20_000)
			case "deadline-restored":
				f.configure(t, "CELLULAR_RESTRICTED", f.until+20_000)
				f.configure(t, "CELLULAR_RESTRICTED", f.until+10_000)
			case "mode-restored":
				f.configure(t, "CELLULAR", 0)
				f.configure(t, "CELLULAR_RESTRICTED", f.until+10_000)
			case "lease-renewed":
				lease := f.runtime.platform.lease
				if err := lease.set(lease.state.Load().deadline); err != nil {
					t.Fatal(err)
				}
			case "owner":
				if !f.owner.invalidate() {
					t.Fatal("owner invalidation failed")
				}
				f.configure(t, "CELLULAR_RESTRICTED", f.until)
			case "network":
				f.runtime.routes.networkChanged()
			case "peer":
				f.peer = &managementTestPeer{ticket: peer.ticket}
			case "context":
				f.cancel()
			case "cancel":
				c.Cancel()
			}
			if c.Consume() || c.Consume() || c.Probe() || peer.probes.Load() != 1 || peer.spends.Load() != 0 || f.peer.spends.Load() != 0 {
				t.Fatal("stale proof reached a peer or restarted the check")
			}
		})
	}
}

func TestRestrictedManagementCheckConcurrentCancel(t *testing.T) {
	for _, name := range []string{"probe", "consume"} {
		t.Run(name, func(t *testing.T) {
			f := newManagementTestFixture(t)
			c := f.check(t)
			entered, release := make(chan struct{}), make(chan struct{})
			finish := sync.OnceFunc(func() { close(release) })
			defer finish()
			block := func() { close(entered); <-release }
			probeContext := make(chan context.Context, 1)
			f.peer.duringProbe = func(ctx context.Context) {
				probeContext <- ctx
				if name == "probe" {
					block()
				}
			}
			run := c.Probe
			var spends int32
			if name == "consume" {
				if !c.Probe() {
					t.Fatal("missing proof before cancellation")
				}
				f.peer.duringSpend, run, spends = block, c.Consume, 1
			}
			result := make(chan bool, 1)
			go func() { result <- run() }()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("peer operation did not start")
			}
			ctx := <-probeContext
			cancelled := make(chan struct{})
			go func() { c.Cancel(); close(cancelled) }()
			select {
			case <-cancelled:
			case <-time.After(3 * time.Second):
				t.Fatal("cancel waited for a blocked peer")
			}
			if ctx.Err() != context.Canceled {
				t.Fatal("probe context was not cancelled")
			}
			finish()
			select {
			case ok := <-result:
				if ok || c.Probe() || c.Consume() || f.peer.probes.Load() != 1 || f.peer.spends.Load() != spends {
					t.Fatal("late peer success survived cancellation")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("cancelled check failed to return")
			}
		})
	}
}

func TestRestrictedManagementCheckActiveCancellation(t *testing.T) {
	for _, name := range []string{"replacement", "owner", "grant", "route", "lease", "close"} {
		t.Run(name, func(t *testing.T) {
			f := newManagementTestFixture(t)
			c := f.check(t)
			f.peer.duringProbe = func(ctx context.Context) {
				switch name {
				case "replacement":
					f.check(t)
				case "owner":
					f.runtime.InvalidateAdaptiveContext()
				case "grant":
					f.configure(t, "CELLULAR_RESTRICTED", f.until+20_000)
				case "route":
					f.runtime.routes.networkChanged()
				case "lease":
					if err := f.runtime.SetLeaseDeadline(f.runtime.platform.lease.state.Load().deadline); err != nil {
						t.Fatal(err)
					}
				case "close":
					f.owner.Close()
				}
				if ctx.Err() != context.Canceled {
					t.Fatal("active exchange survived grant retirement")
				}
			}
			if c.Probe() || c.Consume() || f.peer.spends.Load() != 0 {
				t.Fatal("retired exchange published evidence")
			}
		})
	}
}
