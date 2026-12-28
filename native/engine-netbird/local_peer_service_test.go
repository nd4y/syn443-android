// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/netbirdio/netbird/client/embed"
)

const fixtureService = "192.0.2.21:8443"

type serviceTestPeer struct {
	*reportTestPeer
	dials atomic.Int32
	wrong atomic.Bool
	dial  func(context.Context) (net.Conn, error)
}

func (p *serviceTestPeer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	p.dials.Add(1)
	until, ok := ctx.Deadline()
	if p.active.Load() != 0 || network != "tcp" || address != fixtureService || !ok || time.Until(until) > 4*time.Second || p.dial == nil {
		p.wrong.Store(true)
		return nil, errors.New("unexpected service attempt")
	}
	return p.dial(ctx)
}

func serviceOwner(t *testing.T) (*Outbound, *serviceTestPeer) {
	t.Helper()
	roster := reportRoster(2)
	roster.IP = "192.0.2.1/24"
	roster.Peers[0].IP = "192.0.2.21"
	roster.Peers[1].IP = "192.0.2.22"
	p := &serviceTestPeer{reportTestPeer: &reportTestPeer{snapshot: roster}}
	o := reportOwner(t, p.reportTestPeer)
	o.options = localTestOptions(t)
	o.options.LocalPeerService = fixtureService
	o.client = p
	return o, p
}

func serviceFinish(t *testing.T, o *Outbound) diagnosticReport {
	t.Helper()
	reportWait(t, func() bool { o.diagMu.Lock(); defer o.diagMu.Unlock(); return !o.diagBusy })
	return reportRead(t, o)
}

func TestLocalServiceRequiresOptionalOwnerAndLiteral(t *testing.T) {
	opts := localTestOptions(t)
	for _, raw := range []string{"192.0.2.255:65535", "203.0.113.1:1", "198.51.100.2:443"} {
		opts.LocalPeerService = raw
		if !validLocalOptions("overlay", opts) {
			t.Fatal("valid service not recognized")
		}
	}
	for _, raw := range []string{"192.0.2.21:0", "192.0.2.21:65536", "192.0.2.21:0443", "192.0.02.21:443", "127.0.0.1:1", net.IPv4zero.String() + ":443", net.IPv4bcast.String() + ":1", net.IPv4allrouter.String() + ":443", net.IPv4(169, 254, 0, 1).String() + ":443", "192.0.2.21/32:443", "[::ffff:192.0.2.21]:443", "peer.example.invalid:443", "192.0.2.21:443 ", "192.0.2.21:443/path", "192.0.2.21"} {
		opts.LocalPeerService = raw
		if validLocalOptions("overlay", opts) {
			t.Fatal("invalid address or port admitted")
		}
	}
	opts.LocalPeerService = fixtureService
	opts.LocalNamespace = ""
	for _, ns := range []string{"", "managed/fixture"} {
		opts.ManagedNamespace = ns
		if validLocalOptions("overlay", opts) {
			t.Fatal("foreign owner accepted a local check")
		}
	}
	o, p := serviceOwner(t)
	o.options.LocalPeerService = ""
	StartDiagnostics()
	if r := serviceFinish(t, o); r.PeerService != "" || strings.Contains(marshal(r), "peer_service") || p.dials.Load() != 0 || p.snapshotCalls.Load() != 1 {
		t.Fatal("absent service changed ordinary diagnostics")
	}
}

func TestLocalServiceSingleTCPIndependentOfEcho(t *testing.T) {
	for _, mode := range []string{"direct", "vless"} {
		t.Run(mode, func(t *testing.T) {
			o, p := serviceOwner(t)
			o.options.ConnectionMode = mode
			if mode == "direct" {
				o.options.Detour = ""
			}
			p.probeFn = func(context.Context, string) (time.Duration, error) { return 0, context.DeadlineExceeded }
			c, other := net.Pipe()
			defer other.Close()
			p.dial = func(context.Context) (net.Conn, error) { return c, nil }
			if r := reportRead(t, o); r.PeerService != "ready" || p.dials.Load() != 0 || p.snapshotCalls.Load() != 0 {
				t.Fatal("a passive view caused service activity")
			}
			StartDiagnostics()
			r := serviceFinish(t, o)
			if r.State != "completed" || r.PeerService != "connected" || len(r.Results) != 2 || r.Results[0].State != "no_reply" || r.Results[1].State != "no_reply" ||
				r.Coverage.Checked != 2 || p.wrong.Load() || strings.Contains(marshal(r), fixtureService) {
				t.Fatal("echo and TCP evidence were conflated or target was copied")
			}
			_ = other.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := other.Read(make([]byte, 1)); err != io.EOF {
				t.Fatal("service must close without writing")
			}
			for range 4 {
				_ = reportRead(t, o)
			}
			if p.dials.Load() != 1 || p.probeCalls.Load() != 2 || p.snapshotCalls.Load() != 3 {
				t.Fatal("unexpected service work")
			}
			o.InterfaceUpdated()
			if r = reportRead(t, o); !r.Stale || r.PeerService != "ready" {
				t.Fatal("old result survived a network update")
			}
		})
	}
}

func TestLocalServiceRequiresUniqueCurrentPeer(t *testing.T) {
	for _, kind := range []string{"missing", "self", "duplicate", "mapped_duplicate", "lost_management", "lost_signal", "invalid_self", "roster_limit"} {
		t.Run(kind, func(t *testing.T) {
			o, p := serviceOwner(t)
			p.snapshotFn = func() embed.ConnectionSnapshot {
				if p.snapshotCalls.Load() == 1 {
					return p.snapshot
				}
				s := p.snapshot
				s.Peers = append([]embed.PeerSnapshot(nil), s.Peers...)
				switch kind {
				case "missing":
					s.Peers = s.Peers[1:]
				case "self":
					s.IP = "192.0.2.21/24"
				case "duplicate":
					s.Peers[1].IP = s.Peers[0].IP
				case "mapped_duplicate":
					s.Peers[1].IP = "::ffff:192.0.2.21"
				case "lost_management":
					s.ManagementConnected = false
				case "lost_signal":
					s.SignalConnected = false
				case "invalid_self":
					s.IP = ""
				case "roster_limit":
					s.Peers = append(s.Peers, make([]embed.PeerSnapshot, ReportRetainedLimit)...)
				}
				return s
			}
			StartDiagnostics()
			r := serviceFinish(t, o)
			want := "not_assigned"
			if kind == "lost_management" || kind == "lost_signal" || kind == "invalid_self" || kind == "roster_limit" {
				want = "unavailable"
			}
			if p.dials.Load() != 0 || r.PeerService != want || r.Coverage.Checked != 2 {
				t.Fatal("service dialed without a unique current assignment or took an echo slot")
			}
		})
	}
}

func TestLocalServiceIndeterminateDialDoesNotPublishSuccess(t *testing.T) {
	for _, kind := range []string{"failed", "nil", "own_ip", "removed", "changed", "signal", "management"} {
		t.Run(kind, func(t *testing.T) {
			o, p := serviceOwner(t)
			p.dial = func(context.Context) (net.Conn, error) {
				if kind == "nil" {
					return nil, nil
				}
				c, other := net.Pipe()
				_ = other.Close()
				if kind == "failed" {
					return c, errors.New("sensitive provider detail")
				}
				return c, nil
			}
			p.snapshotFn = func() embed.ConnectionSnapshot {
				s := p.snapshot
				if p.dials.Load() == 0 {
					return s
				}
				s.Peers = append([]embed.PeerSnapshot(nil), s.Peers...)
				switch kind {
				case "own_ip":
					s.IP = "192.0.2.99"
				case "removed":
					s.Peers = s.Peers[1:]
				case "changed":
					s.Peers[0].FQDN = "changed.example.invalid"
				case "signal":
					s.SignalConnected = false
				case "management":
					s.ManagementConnected = false
				}
				return s
			}
			StartDiagnostics()
			r := serviceFinish(t, o)
			want := "unavailable"
			if kind == "nil" || kind == "failed" {
				want = "unconfirmed"
			}
			if p.dials.Load() != 1 || p.wrong.Load() || r.PeerService != want || strings.Contains(marshal(r), "sensitive provider detail") || r.Results[0].State != "reply" {
				t.Fatal("failure or a changed assignment was published as connected")
			}
		})
	}
}

func TestLocalServiceRetiresLateDialWithJob(t *testing.T) {
	t.Run("blocked_recorder", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			o, p := serviceOwner(t)
			resume := make(chan struct{})
			var released bool
			defer func() {
				if !released {
					close(resume)
				}
			}()
			p.snapshotFn = func() embed.ConnectionSnapshot {
				if p.snapshotCalls.Load() == 2 {
					<-resume
				}
				return p.snapshot
			}
			StartDiagnostics()
			synctest.Wait()
			time.Sleep(4*time.Second - time.Nanosecond)
			synctest.Wait()
			if r := reportRead(t, o); r.PeerService != "pending" || r.Coverage.Checked != 2 {
				t.Fatal("recorder expired early or starved peer checks")
			}
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			r := reportRead(t, o)
			if r.State != "completed" || r.PeerService != "unavailable" || RequestDiagnostics() {
				t.Fatal("expired job still visible as running or allowed another worker")
			}
			close(resume)
			released = true
			synctest.Wait()
			done := serviceFinish(t, o)
			if !done.Finished.Equal(r.Finished) || done.PeerService != "unavailable" || p.dials.Load() != 0 {
				t.Fatal("late recorder result triggered control activity")
			}
		})
	})

	for _, kind := range []string{"cancelled", "network", "lease", "replaced", "deadline"} {
		t.Run(kind, func(t *testing.T) {
			o, p := serviceOwner(t)
			var allowed atomic.Bool
			allowed.Store(true)
			previous := DiagnosticsAllowed
			DiagnosticsAllowed = allowed.Load
			t.Cleanup(func() { DiagnosticsAllowed = previous })
			entered, release := make(chan struct{}), make(chan struct{})
			released := false
			defer func() {
				if !released {
					close(release)
				}
			}()
			p.dial = func(ctx context.Context) (net.Conn, error) {
				close(entered)
				<-release // A late successful SDK return cannot restore an expired result.
				c, other := net.Pipe()
				_ = other.Close()
				return c, nil
			}
			if kind == "deadline" {
				startDiagnosticJob(nil, time.Second, time.Second)
			} else {
				StartDiagnostics()
			}
			select {
			case <-entered:
			case <-time.After(4 * time.Second):
				t.Fatal("manual service did not run")
			}
			r := reportRead(t, o)
			if r.State != "running" || r.PeerService != "pending" || r.JobID == "" {
				t.Fatal("missing bounded running state")
			}
			switch kind {
			case "network":
				o.InterfaceUpdated()
			case "cancelled":
				if !CancelDiagnosticJob(r.JobID) {
					t.Fatal("cancel refused")
				}
			case "lease":
				allowed.Store(false)
			case "replaced":
				runtimePeer.Lock()
				runtimePeer.outbound = nil
				runtimePeer.Unlock()
			case "deadline":
				reportWait(t, func() bool { return reportRead(t, o).State == "partial" })
			}
			if kind == "cancelled" || kind == "deadline" {
				reportWait(t, func() bool { return reportRead(t, o).State != "running" })
				if RequestDiagnostics() {
					t.Fatal("stalled call released the worker slot")
				}
			}
			close(release)
			released = true
			final := serviceFinish(t, o)
			if final.PeerService == "connected" || p.dials.Load() != 1 || p.wrong.Load() {
				t.Fatal("late dial reused across owner, network, lease or deadline")
			}
		})
	}
}

func TestLocalServiceBlocksRetiredSnapshotAndForgedResults(t *testing.T) {
	for _, kind := range []string{"cancel", "epoch", "lease"} {
		t.Run(kind, func(t *testing.T) {
			o, p := serviceOwner(t)
			var allowed atomic.Bool
			allowed.Store(true)
			previous := DiagnosticsAllowed
			DiagnosticsAllowed = allowed.Load
			t.Cleanup(func() { DiagnosticsAllowed = previous })
			p.snapshotFn = func() embed.ConnectionSnapshot {
				if p.snapshotCalls.Load() == 2 {
					switch kind {
					case "cancel":
						CancelDiagnostics()
					case "epoch":
						o.InterfaceUpdated()
					case "lease":
						allowed.Store(false)
					}
				}
				return p.snapshot
			}
			StartDiagnostics()
			final := serviceFinish(t, o)
			if p.dials.Load() != 0 || p.snapshotCalls.Load() != 2 || final.PeerService == "connected" {
				t.Fatal("retired recorder permitted a service attempt")
			}
		})
	}
	o, p := serviceOwner(t)
	p.dial = func(context.Context) (net.Conn, error) { c, other := net.Pipe(); _ = other.Close(); return c, nil }
	StartDiagnostics()
	r := serviceFinish(t, o)
	if r.PeerService != "connected" || !r.validFor(o) || r.validFor(nil) || r.validFor(&Outbound{}) ||
		r.validFor(&Outbound{options: OutboundOptions{LocalNamespace: o.options.LocalNamespace}}) ||
		r.validFor(&Outbound{options: OutboundOptions{ManagedNamespace: "managed", LocalPeerService: fixtureService}}) {
		t.Fatal("missing positive baseline")
	}
	for _, mutate := range []func(*diagnosticReport){
		func(r *diagnosticReport) { r.PeerService = fixtureService },
		func(r *diagnosticReport) { r.State = "running" },
		func(r *diagnosticReport) { r.Stale = true },
		func(r *diagnosticReport) { r.MetadataUnknown = true },
		func(r *diagnosticReport) { r.Finished = r.Started.Add(-time.Millisecond) },
		func(r *diagnosticReport) { r.Started = time.Time{} },
		func(r *diagnosticReport) { r.PeerService = "pending" },
	} {
		copy := r
		mutate(&copy)
		if validDiagnosticReport(copy) {
			t.Fatal("malformed service result accepted")
		}
	}
}
