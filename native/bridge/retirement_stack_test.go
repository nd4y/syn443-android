// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"testing"
	"time"
)

func TestRetirementStackClassifiesOnlyAStopOnTheSameStack(t *testing.T) {
	const cancel = "io.syn443/bridge.(*Runtime).Cancel"
	const closeBox = "io.syn443/bridge.(*Runtime).Close"
	const grpc = "google.golang.org/grpc.(*ClientConn).Close"
	for _, tc := range []struct {
		want   int32
		frames []string
	}{
		{0, []string{grpc, "unrelated.Close"}},
		{0, []string{"untrusted." + closeBox}},
		{1, []string{grpc, cancel}},
		{2, []string{"io.syn443/bridge.(*routeRunner).stop", cancel}},
		{2, []string{"io.syn443/bridge.(*routeRunner).retire", cancel}},
		{0, []string{"io.syn443/bridge.(*routeRunner).retire"}},
		{1, []string{"unrelated.(*routeRunner).retire", cancel}},
		{3, []string{"io.syn443/bridge.(*privateAdaptiveOwner).Close", cancel}},
		{4, []string{"unknown", closeBox}},
		{5, []string{"github.com/sagernet/sing-box.(*Box).Close", closeBox}},
		{6, []string{"io.syn443/engine-netbird.(*Deferred).Close", "github.com/sagernet/sing-box.(*Box).Close", closeBox}},
		// The deferred peer may run on a different goroutine. Its frames alone
		// must never be attributed to the runtime that is waiting for it.
		{0, []string{grpc, "io.syn443/engine-netbird.(*Outbound).Close"}},
		{6, []string{"io.syn443/engine-netbird.(*Deferred).Close", closeBox}},
		{7, []string{grpc, "github.com/sagernet/sing-box.(*Box).Close", closeBox}},
	} {
		var path stopPath
		var got int32
		for _, fn := range tc.frames {
			got = path.visit(fn)
		}
		if got != tc.want {
			t.Fatalf("retirement code = %d, want %d", got, tc.want)
		}
	}
}

func TestRetirementStackObservesRealBlockedCancellationWithoutOwnerLock(t *testing.T) {
	_, cancel := context.WithCancel(context.Background())
	e := &Runtime{routes: &routeRunner{trialReady: true}, cancel: cancel, finalTCP: &finalTCPBinding{}}
	if e.RetirementStack() != stopUnknown {
		t.Fatal("unexpected initial stop")
	}
	e.routes.mu.Lock()
	done := make(chan struct{})
	go func() { e.Cancel(); close(done) }()
	defer func() {
		e.routes.mu.Unlock()
		select {
		case <-done:
			if e.routes.trialReady {
				t.Fatal("trial admission survived runtime retirement")
			}
		case <-time.After(time.Second):
			t.Fatal("cancellation did not retire")
		}
	}()
	observed := make(chan bool, 1)
	go func() {
		for i := 0; i < 50; i++ {
			if e.RetirementStack() == stopCancelRoutes {
				observed <- true
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		observed <- false
	}()
	select {
	case ok := <-observed:
		if !ok {
			t.Fatal("missing blocked cancellation")
		}
		if !e.finalTCP.retired.Load() {
			t.Fatal("TCP recheck admission remained open during blocked cancellation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("retirement sampling waited for the blocked owner")
	}
}
