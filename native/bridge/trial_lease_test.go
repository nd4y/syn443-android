// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"testing"

	tun "github.com/sagernet/sing-tun"
)

func requireTrialLease(t *testing.T, deadline int64, clock func() int64) *leaseGuard {
	t.Helper()
	g, err := newTrialLease(deadline, clock)
	if err != nil || g == nil || !g.trial || !g.allowed() || g.state.Load().deadline != deadline {
		t.Fatal("valid fixed trial window rejected")
	}
	return g
}

func TestTrialLeaseWindowBoundaries(t *testing.T) {
	const max = 9007199254740991
	if g, err := newTrialLease(20, nil); g != nil || err == nil {
		t.Fatal("missing clock accepted")
	}
	for _, pair := range [][2]int64{
		{0, 10}, {-1, 10}, {math.MinInt64, 10}, {1, 0}, {1, 1}, {2, -1}, {20, 20}, {21, 20},
		{10, 120011}, {max - 1, max + 1}, {math.MaxInt64, max},
	} {
		if g, err := newTrialLease(pair[1], func() int64 { return pair[0] }); g != nil || err == nil {
			t.Fatalf("invalid trial window accepted: %v", pair)
		}
	}
	for _, pair := range [][2]int64{{1, 2}, {10, 120010}, {max - 1, max}} {
		now := pair[0]
		g := requireTrialLease(t, pair[1], func() int64 { return now })
		now = pair[1] - 1
		if !g.allowed() {
			t.Fatal("last valid millisecond rejected")
		}
		now++
		if g.allowed() {
			t.Fatal("exclusive trial cutoff admitted")
		}
		now = pair[0]
		if g.allowed() || g.set(pair[1]) == nil {
			t.Fatal("expiry was reversible")
		}
	}
}

func TestTrialLeaseRejectsRuntimeUpdatesAndRevokesOnce(t *testing.T) {
	g := requireTrialLease(t, 20, func() int64 { return 10 })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	routes := newRouteRunner(context.Background(), nil)
	routes.cancel = cancel
	e := &Runtime{platform: &platform{lease: g}, routes: routes}
	initial := g.state.Load()
	for _, update := range []int64{-1, 0, 2, 19, 20, 21, math.MaxInt64} {
		if e.SetLeaseDeadline(update) == nil || g.state.Load() != initial || !g.allowed() ||
			ctx.Err() != nil || routes.ownerEpoch.Load() != 0 {
			t.Fatalf("forbidden update changed the runtime: %d", update)
		}
	}
	if e.SetLeaseDeadline(1) != nil || !g.state.Load().expired || ctx.Err() == nil || routes.ownerEpoch.Load() != 1 {
		t.Fatal("revocation did not immediately retire the trial and pending routes")
	}
	terminal := g.state.Load()
	for _, update := range []int64{0, 1, 20, 30} {
		if !errors.Is(e.SetLeaseDeadline(update), errLeaseRestart) || g.state.Load() != terminal || routes.ownerEpoch.Load() != 1 {
			t.Fatal("revoked trial was changed or retired twice")
		}
	}
	base := &fakeLeaseTun{}
	if n, err := protectTun(base, g).Write([]byte{1}); n != 0 || !errors.Is(err, errLeaseExpired) || base.writes != 0 {
		t.Fatal("revoked trial wrote a packet")
	}
	ordinary := &leaseGuard{clock: g.clock}
	if ordinary.set(20) != nil || ordinary.set(30) != nil || ordinary.set(0) != nil || !ordinary.allowed() {
		t.Fatal("trial restrictions leaked into an ordinary owner")
	}
}

func TestTrialLeaseStopsTunOnClockFault(t *testing.T) {
	for _, fault := range []int64{9, 20, math.MaxInt64} {
		now := int64(10)
		g := requireTrialLease(t, 20, func() int64 { return now })
		base := &fakeLeaseTun{afterRead: func() { now = fault }}
		link := protectTun(&fakeLeaseLinux{base}, g)
		batch := link.(tun.LinuxTUN)
		packet := []byte{1}
		if n, err := link.Write(packet); n != 1 || err != nil || base.writes != 1 {
			t.Fatal("valid trial packet blocked")
		}
		sizes := []int{1}
		if n, err := batch.BatchRead([][]byte{packet}, 0, sizes); n != 0 || !errors.Is(err, errLeaseExpired) || sizes[0] != 0 {
			t.Fatal("packet escaped a clock fault during a blocking read")
		}
		now = 11
		if n, err := link.Read(packet); n != 0 || !errors.Is(err, errLeaseExpired) || base.reads != 1 {
			t.Fatal("late read reached the TUN")
		}
		if n, err := batch.BatchWrite([][]byte{packet}, 0); n != 0 || !errors.Is(err, errLeaseExpired) || base.writes != 1 {
			t.Fatal("batch write resumed after a clock fault")
		}
	}
}

func TestTrialLeaseConcurrentTerminalTransitions(t *testing.T) {
	for _, mode := range []string{"revoke", "expiry", "both"} {
		var now atomic.Int64
		now.Store(10)
		var pause atomic.Bool
		entered, resume := make(chan struct{}), make(chan struct{})
		g := requireTrialLease(t, 20, func() int64 {
			at := now.Load()
			if pause.CompareAndSwap(true, false) {
				close(entered)
				<-resume
			}
			return at
		})
		// Hold a previously valid observation until every terminal contender
		// has returned. It must not admit traffic on the old state.
		pause.Store(true)
		late := make(chan bool, 1)
		go func() { late <- g.allowed() }()
		<-entered
		if mode != "revoke" {
			now.Store(20)
		}
		var revoked atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range 12 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if i%2 == 0 && mode != "expiry" {
					if g.set(1) == nil {
						revoked.Add(1)
					}
				} else if g.allowed() && mode != "revoke" {
					t.Error("expired trial admitted in a race")
				}
				if g.set(30) == nil || g.set(0) == nil {
					t.Error("competing renewal changed the trial")
				}
			}()
		}
		close(start)
		wg.Wait()
		now.Store(10)
		close(resume)
		if <-late || g.allowed() || !g.state.Load().expired || revoked.Load() > 1 ||
			(mode == "revoke" && revoked.Load() != 1) {
			t.Fatalf("terminal transition did not fence all readers: %s", mode)
		}
	}
}
