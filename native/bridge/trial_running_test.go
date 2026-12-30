// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunningTrialRequiresRenderedFinalAndHash(t *testing.T) {
	hash := trialRouteDigest([]byte(trialKotlinCandidate))
	raw, err := trialRuntimeConfig([]byte(trialKotlinCandidate), hash)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	b := renderedTrialRoute(raw, hash)
	if b == nil || b.hash != hash || b.outbound != nil || b.spent {
		t.Fatal("missing initial binding")
	}
	for _, wrong := range []string{"{}", "{", `{"route":{"final":"direct"}}`, `{"route":{"final":" bad "}}`} {
		if renderedTrialRoute([]byte(wrong), hash) != nil {
			t.Fatal("invalid rendered default")
		}
	}
	if renderedTrialRoute(raw, strings.Repeat("Z", 64)) != nil {
		t.Fatal("invalid digest")
	}
}

func TestRunningTrialRefusesCrossedExchangeModes(t *testing.T) {
	f := newTrialWireService(t, nil)
	w := newRunningTrialWire(t, f, false)
	if f.runtime.NewRunningTrialCheck(f.target, w.hash, bootMillis()+5000) != nil {
		t.Fatal("baseline admitted live proof")
	}
	base := f.runtime.NewTrialServiceCheck(f.target, w.hash, bootMillis()+5000)
	if base == nil {
		t.Fatal("missing baseline probe")
	}
	if base.ExchangeRunning() != nil || !base.Retired() {
		t.Fatal("accepted running operation on baseline handle")
	}
	live := w.check(t)
	w.reject(t, w.hash)
	if w.host.NewTrialServiceCheck(w.target, w.hash, bootMillis()+5000) != nil ||
		live.Exchange([]byte(trialKotlinCandidate)) != nil || !live.Retired() {
		t.Fatal("accepted replacement candidate")
	}
	w.reject(t, w.hash)
	w.neverDialed(t, live)
}

func TestRunningTrialRefusesStaleAuthority(t *testing.T) {
	w := newRunningTrialWire(t, newTrialWireService(t, nil), false)
	if !w.bind() || w.bind() {
		t.Fatal("binding must be single-use")
	}
	lease := w.host.platform.lease
	for _, until := range []int64{0, bootMillis() - 1, bootMillis() + 30000, lease.state.Load().deadline + 1} {
		if w.host.NewRunningTrialCheck(w.target, w.hash, until) != nil {
			t.Fatal("invalid deadline")
		}
	}
	if w.host.NewRunningTrialCheck(w.target+"/", w.hash, bootMillis()+5000) != nil {
		t.Fatal("invalid target")
	}
	if err := lease.set(1); err != nil {
		t.Fatal(err)
	}
	w.reject(t, w.hash)
	other := newRunningTrialWire(t, newTrialWireService(t, nil), false)
	held := other.check(t)
	held.Cancel()
	if !held.Retired() {
		t.Fatal("idle proof not released")
	}
	other.reject(t, other.hash)
	other.neverDialed(t, held)
}

func TestRunningTrialFailsOnRevocationBeforeDial(t *testing.T) {
	w := newRunningTrialWire(t, newTrialWireService(t, nil), false)
	handle := w.check(t)
	if err := w.host.platform.lease.set(1); err != nil {
		t.Fatal(err)
	}
	if handle.exchangeRunning(w.peer.roots) != nil {
		t.Fatal("stale descriptor")
	}
	w.neverDialed(t, handle)
}

func TestTrialCloseWaitsForTheSameSocket(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	failure := errors.New("close failed")
	var calls atomic.Int32
	closeOnce := trialCloseOnce(func() error {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return failure
	})
	done := make(chan error, 2)
	go func() { done <- closeOnce() }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("no close")
	}
	go func() { done <- closeOnce() }()
	close(release)
	for range 2 {
		select {
		case err := <-done:
			if err != failure {
				t.Fatal("inconsistent close result")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("stuck retirement")
		}
	}
	if calls.Load() != 1 || closeOnce() != failure || calls.Load() != 1 {
		t.Fatal("close did not have a single owner")
	}
	crashed := trialCloseOnce(func() error { panic("synthetic close error") })
	if crashed() == nil || crashed() == nil {
		t.Fatal("panic during close was treated as clean")
	}
}

// A pre-dial refusal differs from a CONNECT refusal. The latter must see
// both proxies once, while this path must not reach either proxy at all.
func (w *runningTrialWire) neverDialed(t *testing.T, c *TrialServiceCheck) {
	t.Helper()
	if !c.Retired() || w.host.routes.trial.Load() != nil || c.exchangeRunning(w.peer.roots) != nil {
		t.Fatal("pre-dial refusal retained or replayed a check")
	}
	w.reject(t, w.hash)
	w.peer.traffic(t, 0, 0)
	if w.entry.calls.Load() != 0 || w.exit.calls.Load() != 0 || w.direct.calls.Load() != 0 ||
		w.host.box.Outbound().Default() != w.host.runningTrial.outbound {
		t.Fatal("pre-dial refusal used or replaced an outbound")
	}
}
