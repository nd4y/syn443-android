// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

func TestTrialServiceBaselineDoesNotSubstituteDNS(t *testing.T) {
	if !trialServiceBaseline([]byte(trialKotlinCandidate)) {
		t.Fatal("supported baseline denied")
	}
	for _, bad := range []string{"{}", "{", strings.Replace(trialKotlinCandidate, "prefer_ipv4", "prefer_ipv6", 1),
		strings.Replace(trialKotlinCandidate, `"dns":`, `"dns":{},"dns":`, 1),
		strings.Replace(trialKotlinCandidate, `"dns":`, `"DNS":{},"dns":`, 1),
		strings.Replace(trialKotlinCandidate, `"dns":`, `"d\u006es":{},"dns":`, 1),
		trialKotlinCandidate + " {}"} {
		if trialServiceBaseline([]byte(bad)) {
			t.Fatal("unapproved baseline resolver accepted")
		}
	}
}

func TestTrialServiceAdmissionBoundsAndSingleUse(t *testing.T) {
	f := newTrialWireService(t, nil)
	e, r := f.runtime, f.runtime.routes
	lease := e.platform.lease
	var clock atomic.Int64
	clock.Store(bootMillis())
	lease.clock = clock.Load
	now := clock.Load()
	hash := trialRouteDigest([]byte(trialKotlinCandidate))
	reject := func(target, id string, ms int64) {
		t.Helper()
		if got := e.NewTrialServiceCheck(target, id, ms); got != nil {
			got.Cancel()
			t.Fatal("forbidden trial admission")
		}
	}
	fresh := func() { reject(f.target, hash, now+5000) }
	reject(f.target+"/", hash, now+5000)
	reject(f.target, strings.Repeat("A", 64), now+5000)
	reject(f.target, hash, now)
	reject(f.target, hash, now-1)
	reject(f.target, hash, now+20_001)
	r.trialReady = false
	fresh()
	r.trialReady = true
	e.adaptive = &privateAdaptiveOwner{}
	fresh()
	e.adaptive = nil
	e.routeGroups = &localGroupControl{}
	fresh()
	e.routeGroups = nil
	r.busy = true
	fresh()
	r.busy = false
	r.assigned = &AssignedRouteCheck{}
	fresh()
	r.assigned = nil
	if err := lease.set(0); err != nil {
		t.Fatal(err)
	}
	fresh()
	if err := lease.set(now + 4000); err != nil {
		t.Fatal(err)
	}
	fresh()
	if err := lease.set(now + 20_000); err != nil {
		t.Fatal(err)
	}
	c := e.NewTrialServiceCheck(f.target, hash, now+20_000)
	if c == nil || !c.current() || c.Retired() || r.trial.Load() != c {
		t.Fatal("maximum budget not held")
	}
	if fmt.Sprint(c) != "TrialServiceCheck([redacted])" || fmt.Sprintf("%#v", c) != c.String() {
		t.Fatal("trial fields logged")
	}
	fresh()
	c.Cancel()
	if r.trial.Load() != nil || !c.Retired() || len(c.Exchange(nil)) != 0 {
		t.Fatal("unused handle not revoked")
	}
	next := f.check(t, []byte(trialKotlinCandidate))
	c.Cancel()
	if r.trial.Load() != next || !next.current() {
		t.Fatal("old cancellation reached the next owner")
	}
	if next.Exchange([]byte(trialKotlinCandidate+" ")) != nil || !next.Retired() || r.trial.Load() != nil {
		t.Fatal("wrong bytes reused a permit")
	}
	if next.Exchange([]byte(trialKotlinCandidate)) != nil || f.accepted.Load() != 0 {
		t.Fatal("failed admission replay")
	}
}

func TestTrialServicePreparedHandleCannotOutliveAuthority(t *testing.T) {
	f := newTrialWireService(t, nil)
	e, r := f.runtime, f.runtime.routes
	lease := e.platform.lease
	var clock atomic.Int64
	now := bootMillis()
	clock.Store(now)
	lease.clock = clock.Load
	raw := []byte(trialKotlinCandidate)
	for _, change := range []string{"same-deadline", "network", "deadline", "regression"} {
		clock.Store(now)
		c := f.check(t, raw)
		switch change {
		case "same-deadline":
			if err := e.SetLeaseDeadline(c.authority.deadline); err != nil {
				t.Fatal(err)
			}
		case "network":
			r.stop()
		case "deadline":
			clock.Store(c.deadline)
		case "regression":
			clock.Store(c.created - 1)
		}
		if c.current() || c.Exchange(raw) != nil || !c.Retired() || r.trial.Load() != nil {
			t.Fatal("stale handle", change)
		}
	}
	clock.Store(now)
	child, end := context.WithCancel(r.ctx)
	r.ctx = child
	c := f.check(t, raw)
	end()
	awaitPrivatePool(t, c.Retired)
	if r.trial.Load() != nil || e.NewTrialServiceCheck(f.target, trialRouteDigest(raw), now+1000) != nil || f.accepted.Load() != 0 {
		t.Fatal("cancelled parent leaked an unstarted check")
	}
}

func TestTrialServiceRetirementFailureNeverReleasesReservation(t *testing.T) {
	_, ctx := wireNetworkBox(t, nil, []map[string]any{{"type": "direct", "tag": "existing"}}, nil)
	scope := strings.Repeat("e", 64)
	for _, fail := range []bool{false, true} {
		p, err := newPrivatePathPool(ctx, scope, 2, privatePoolLease(t))
		if err != nil {
			t.Fatal(err)
		}
		c, err := p.prepare(scope, []string{"one"}, func(_ context.Context, _, tag, _ string) (adapter.Outbound, error) {
			return &privateBlockingClose{tag: tag, fail: fail}, nil
		})
		if err != nil {
			p.Close()
			t.Fatal(err)
		}
		_ = c.Close()
		if retireTrialPool(p) == fail {
			t.Fatal("wrong cleanup result")
		}
		s := p.snapshot()
		if fail && (s.Retained != 1 || s.Dynamic != 1) || !fail && (s.Retained != 0 || s.Dynamic != 0) {
			t.Fatal("reservation proof lost")
		}
	}
}

func TestTrialServiceAbandonedHandleExpiresWithoutExchange(t *testing.T) {
	f := newTrialWireService(t, nil)
	e := f.runtime
	ctx, cancel := context.WithTimeout(e.routes.ctx, 300*time.Millisecond)
	defer cancel()
	e.routes.ctx = ctx
	check := f.check(t, []byte(trialKotlinCandidate))
	<-ctx.Done()
	awaitPrivatePool(t, check.Retired)
	if check.Exchange(nil) != nil || e.routes.trial.Load() != nil || f.accepted.Load() != 0 {
		t.Fatal("abandoned trial became usable")
	}
}
