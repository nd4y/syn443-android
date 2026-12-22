// Compiled only as a test overlay on the pinned SDK's peer package.
package peer

import (
	"context"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/netbirdio/netbird/client/internal/peer/guard"
	"github.com/netbirdio/netbird/client/internal/peer/ice"
	"github.com/netbirdio/netbird/client/netevents/netstate"
	log "github.com/sirupsen/logrus"
)

// Count the real reconnection guard's offers, not packets or successful
// handshakes. The hosted bridge tests exercise actual data delivery.
type relayRetryFixture struct {
	state   atomic.Value
	offers  atomic.Int32
	network *netstate.State
	guard   *guard.Guard
}

func relayOnlyPeer() connStatusInputs {
	return connStatusInputs{peerUsesRelay: true, relayConnected: true,
		relayTransportConnected: true, remoteSupportsICE: true, iceWorkerCreated: true}
}

func startRelayGuard(state connStatusInputs) (*relayRetryFixture, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	logger := log.New()
	logger.SetOutput(io.Discard)
	f := &relayRetryFixture{network: netstate.New()}
	f.network.Set(true)
	f.state.Store(state)
	f.guard = guard.NewGuard(log.NewEntry(logger), func() guard.ConnStatus {
		return evalConnStatus(f.state.Load().(connStatusInputs))
	}, 30*time.Second, guard.NewSRWatcher(nil, nil, nil, ice.Config{}), f.network)
	go f.guard.Start(ctx, func() { f.offers.Add(1) })
	synctest.Wait()
	return f, cancel
}

func (f *relayRetryFixture) expect(t *testing.T, advance time.Duration, want int32) {
	t.Helper()
	synctest.Wait()
	time.Sleep(advance)
	synctest.Wait()
	if got := f.offers.Load(); got != want {
		t.Fatalf("after %v: got %d guard callbacks, want %d", advance, got, want)
	}
}

func TestRelayRetryBudgetWithoutNetworkChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		state := relayOnlyPeer()
		f, cancel := startRelayGuard(state)
		defer cancel()
		// Leave room for randomized exponential backoff around the first
		// three offers. No network or signaling event can rearm this budget.
		f.expect(t, time.Minute, 3)
		f.expect(t, 58*time.Minute, 3)
		f.expect(t, 2*time.Minute, 4)
		f.expect(t, 58*time.Minute, 4)
		f.expect(t, 2*time.Minute, 5)
		state.iceStatusConnected = true
		f.state.Store(state)
		f.expect(t, 2*time.Hour, 5)
		state.iceStatusConnected = false
		f.state.Store(state)
		f.guard.SetICEConnDisconnected()
		f.expect(t, time.Minute, 8)
		cancel()
		f.expect(t, 2*time.Hour, 8)
	})
}

func TestRelayRetryResetsOnNetworkRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, cancel := startRelayGuard(relayOnlyPeer())
		defer cancel()
		f.expect(t, time.Minute, 3)
		f.network.Set(false)
		f.expect(t, 2*time.Hour, 3)
		f.network.Set(true)
		f.expect(t, time.Minute, 6)
		f.expect(t, 58*time.Minute, 6)
		f.expect(t, 2*time.Minute, 7)
	})
}

func TestRelayRetrySkipsIneligiblePeers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, configure := range []func(*connStatusInputs){
			func(s *connStatusInputs) { s.forceRelay = true },
			func(s *connStatusInputs) { s.remoteSupportsICE = false },
			func(s *connStatusInputs) { s.iceInProgress = true },
			func(s *connStatusInputs) { s.iceStatusConnected = true },
		} {
			state := relayOnlyPeer()
			configure(&state)
			f, cancel := startRelayGuard(state)
			f.expect(t, 2*time.Minute, 0)
			cancel()
			synctest.Wait()
		}
	})
}
