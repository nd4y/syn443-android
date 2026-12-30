package bridge

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type runningTrialWire struct {
	peer                *trialWireService
	host                *Runtime
	hash                string
	target              string
	entry, exit, direct *wireFixture
}

func newRunningTrialWire(t *testing.T, peer *trialWireService, refuse bool) *runningTrialWire {
	t.Helper()
	// The check knows only the rejecting loopback address. Only the HTTP
	// exit maps that authority to the real TLS peer, behind the SOCKS hop.
	direct := listenWire(t, func(net.Conn) { t.Error("trial attempted direct access") })
	authority := direct.listener.Addr().String()
	destination := peer.server.Listener.Addr().String()
	target := strings.Replace(peer.target, destination, authority, 1)
	if target == peer.target {
		t.Fatal("wire peer was not isolated from direct access")
	}
	exit := listenWire(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		req, err := http.ReadRequest(reader)
		if err != nil || req.Method != http.MethodConnect || req.Host != authority {
			t.Error("unexpected trial tunnel authority")
			return
		}
		if refuse {
			_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		relayWire(conn, reader, destination)
	})
	entry := socksWire(t, exit.listener.Addr().String())
	raw := trialWireCandidate(t, exit, entry, "exit")
	var candidate struct {
		Outbounds []map[string]any
		Route     map[string]any
	}
	if err := json.Unmarshal(raw, &candidate); err != nil {
		t.Fatal(err)
	}
	instance, parent := wireNetworkBox(t, nil, candidate.Outbounds, map[string]any{"route": candidate.Route})
	ctx, cancel := context.WithCancel(parent)
	t.Cleanup(cancel)
	lease, err := newTrialLease(bootMillis()+60_000, bootMillis)
	if err != nil {
		t.Fatal(err)
	}
	hash := trialRouteDigest(raw)
	rendered, err := trialRuntimeConfig(raw, hash)
	if err != nil {
		t.Fatal("wire candidate could not be rendered for the trial host")
	}
	route := renderedTrialRoute(rendered, hash)
	clear(rendered)
	if route == nil || route.final != "exit" || route.hash != hash {
		t.Fatal("rendered trial did not preserve the candidate binding")
	}
	host := &Runtime{
		box: instance, cancel: cancel, platform: &platform{lease: lease},
		routes:       newRouteRunner(ctx, instance.Outbound().Outbound),
		runningTrial: route,
	}
	return &runningTrialWire{peer: peer, host: host, hash: hash, target: target, entry: entry, exit: exit, direct: direct}
}

func (w *runningTrialWire) bind() bool {
	w.host.routes.mu.Lock()
	defer w.host.routes.mu.Unlock()
	return w.host.bindRunningTrialLocked()
}

func (w *runningTrialWire) check(t *testing.T) *TrialServiceCheck {
	t.Helper()
	if !w.bind() {
		t.Fatal("started trial did not bind its registered final outbound")
	}
	check := w.host.NewRunningTrialCheck(w.target, w.hash, w.host.platform.lease.clock()+5000)
	if check == nil {
		t.Fatal("running trial service check was not admitted")
	}
	t.Cleanup(check.Cancel)
	return check
}

func (w *runningTrialWire) reject(t *testing.T, hash string) {
	t.Helper()
	if other := w.host.NewRunningTrialCheck(w.target, hash, w.host.platform.lease.clock()+5000); other != nil {
		other.Cancel()
		t.Fatal("running trial admitted a check without a fresh matching owner")
	}
}

func (w *runningTrialWire) retired(t *testing.T, check *TrialServiceCheck, accepted, requests int32) {
	t.Helper()
	if !check.Retired() || w.host.routes.trial.Load() != nil || len(check.exchangeRunning(w.peer.roots)) != 0 {
		t.Fatal("running trial retained or replayed a completed check")
	}
	// Reject both replay of this handle and a fresh reservation on this host,
	// including after a successful exchange and a clean socket retirement.
	w.reject(t, w.hash)
	w.peer.traffic(t, accepted, requests, w.entry, w.exit)
	if w.direct.calls.Load() != 0 || w.host.box.Outbound().Default() != w.host.runningTrial.outbound {
		t.Fatal("running trial bypassed or changed the registered default")
	}
}

func TestRunningTrialWireUsesRegisteredFinalOnly(t *testing.T) {
	for _, mode := range []string{"two-hop", "system-trust", "refused"} {
		t.Run(mode, func(t *testing.T) {
			f := newTrialWireService(t, nil)
			w := newRunningTrialWire(t, f, mode == "refused")
			check := w.check(t)
			switch mode {
			case "two-hop":
				if string(check.exchangeRunning(f.roots)) != f.body {
					t.Fatal("running trial did not return the fresh descriptor")
				}
				w.retired(t, check, 1, 1)
			case "system-trust":
				if len(check.ExchangeRunning()) != 0 {
					t.Fatal("running trial trusted an unknown certificate")
				}
				w.retired(t, check, 1, 0)
			case "refused":
				if len(check.exchangeRunning(f.roots)) != 0 {
					t.Fatal("running trial returned data after a refused tunnel")
				}
				w.retired(t, check, 0, 0)
			}
		})
	}
}

func TestRunningTrialWireRequiresBoundDefault(t *testing.T) {
	a := newRunningTrialWire(t, newTrialWireService(t, nil), false)
	b := newRunningTrialWire(t, newTrialWireService(t, nil), false)
	a.reject(t, a.hash)
	// The other running box has the same outbound tag, but a different instance.
	a.host.routes.lookup = b.host.box.Outbound().Outbound
	if a.bind() {
		t.Fatal("running trial bound a different instance with the same tag")
	}
	a.reject(t, a.hash)
	if !b.bind() {
		t.Fatal("second trial failed to bind its own default")
	}
	b.reject(t, a.hash)
	// Recheck the registered instance at admission even after a valid bind.
	b.host.routes.lookup = a.host.box.Outbound().Outbound
	b.reject(t, b.hash)
	// Exercise an unused check slot as well: an earlier cancellation or a
	// spent one-shot must not mask stale network admission.
	c := newRunningTrialWire(t, newTrialWireService(t, nil), false)
	if !c.bind() {
		t.Fatal("fresh trial failed to bind before the network change")
	}
	c.host.routes.networkChanged()
	c.reject(t, c.hash)
	for _, w := range []*runningTrialWire{a, b, c} {
		if w.direct.calls.Load() != 0 || w.entry.calls.Load() != 0 || w.exit.calls.Load() != 0 || w.peer.accepted.Load() != 0 {
			t.Fatal("rejected trial started network work")
		}
	}
}

func TestRunningTrialWireCancelsBlockedReply(t *testing.T) {
	for _, reason := range []string{"network", "cancel"} {
		t.Run(reason, func(t *testing.T) {
			started, disconnected, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			defer close(release)
			f := newTrialWireService(t, func(r *http.Request) {
				close(started)
				select {
				case <-r.Context().Done():
					close(disconnected)
				case <-release:
				}
			})
			w := newRunningTrialWire(t, f, false)
			check := w.check(t)
			done := make(chan []byte, 1)
			begin := time.Now()
			go func() { done <- check.exchangeRunning(f.roots) }()
			select {
			case <-started:
			case <-done:
				t.Fatal("running check ended before the partial response")
			case <-time.After(5 * time.Second):
				t.Fatal("running check never reached the service")
			}
			routes := w.host.routes
			if check.Retired() || routes.trial.Load() != check {
				t.Fatal("blocked check lost ownership")
			}
			w.reject(t, w.hash)
			// Both endpoints must retire before relayWire's independent 3s deadline.
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			if reason == "network" {
				epoch := routes.ownerEpoch.Load()
				routes.networkChanged()
				if routes.ownerEpoch.Load() == epoch {
					t.Fatal("network change retained trial epoch")
				}
			} else {
				check.Cancel()
			}
			select {
			case reply := <-done:
				if len(reply) != 0 {
					t.Fatal("cancelled running check returned partial data")
				}
			case <-timer.C:
				t.Fatal("running check survived cancellation")
			}
			select {
			case <-disconnected:
			case <-timer.C:
				t.Fatal("service socket survived cancellation")
			}
			if time.Since(begin) >= 3*time.Second {
				t.Fatal("proxy deadline could have caused the disconnect")
			}
			w.retired(t, check, 1, 1)
		})
	}
}

func TestRunningTrialWireDeadlineDuringTLS(t *testing.T) {
	for _, test := range []struct {
		name      string
		remaining int64
		requests  int32
	}{
		{"just-before", 1, 1},
		{"at-deadline", 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			var now atomic.Int64
			var certificates atomic.Int32
			f := newTrialWirePeer(t, nil, func() {
				certificates.Add(1)
				now.Add(5000 - test.remaining)
			})
			w := newRunningTrialWire(t, f, false)
			lease := w.host.platform.lease
			now.Store(lease.clock())
			lease.clock = now.Load
			check := w.check(t)
			reply := check.exchangeRunning(f.roots)
			if certificates.Load() != 1 || now.Load() != check.deadline-test.remaining || !lease.allowed() {
				t.Fatal("TLS did not cross the intended check boundary under a valid trial lease")
			}
			if test.remaining == 0 && len(reply) != 0 || test.remaining > 0 && string(reply) != f.body {
				t.Fatal("unexpected running exchange result at the check deadline")
			}
			w.retired(t, check, 1, test.requests)
		})
	}
}
