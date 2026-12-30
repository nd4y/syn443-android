// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/netbirdio/netbird/client/embed"
	netbird "io.syn443/engine-netbird"
)

const cycleServicePort = 18102

type cycleDiagnosticReport struct {
	JobID           string                                                   `json:"job_id"`
	State           string                                                   `json:"state"`
	Started         time.Time                                                `json:"started"`
	Finished        time.Time                                                `json:"finished"`
	PeerService     string                                                   `json:"peer_service"`
	Stale           bool                                                     `json:"stale"`
	MetadataUnknown bool                                                     `json:"metadata_unknown"`
	HasMore         bool                                                     `json:"has_more"`
	Coverage        struct{ Total, Planned, Checked, Unprobed, Omitted int } `json:"coverage"`
	View            struct{ Total, Retained, Shown, Omitted int }            `json:"view"`
	Results         []netbird.ProbeResult                                    `json:"results"`
}

func cycleDiagnosticSnapshot(t *testing.T, raw string) cycleDiagnosticReport {
	t.Helper()
	var report cycleDiagnosticReport
	if json.Unmarshal([]byte(raw), &report) != nil || report.Results == nil {
		t.Fatal("invalid manual diagnostic report")
	}
	return report
}

func requireUnusedCycleDiagnostics(t *testing.T, service string) {
	t.Helper()
	r := cycleDiagnosticSnapshot(t, netbird.RuntimeDiagnostics())
	if r.PeerService != service || !r.Started.IsZero() || !r.Finished.IsZero() ||
		r.JobID != "" || len(r.Results) != 0 || r.Coverage.Total != 0 {
		t.Fatal("unexpected diagnostic or service state across SDK owners")
	}
}

// A's one manual job covers the entire synthetic roster (only B). Start may
// block on the SDK snapshot. Bound that call and the ICMP and TCP phases
// together, and never retry or merge reports from different jobs.
func requireCycleDiagnostics(t *testing.T, parent context.Context, address netip.Addr, exit *cycleURLExit) cycleDiagnosticReport {
	t.Helper()
	requireUnusedCycleDiagnostics(t, "ready")
	if !hostedPeerTransport(address, "vless", exit.tag, true) {
		t.Fatal("diagnostics require the VLESS relay")
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	before := exit.ingress.forwarded.Load()
	start := make(chan string, 1)
	go func() { start <- netbird.StartDiagnostics() }()
	var r cycleDiagnosticReport
	select {
	case raw := <-start:
		r = cycleDiagnosticSnapshot(t, raw)
	case <-ctx.Done():
		t.Fatal("manual diagnostic start exceeded its deadline")
	}

	// A fast job can already be completed. Only running reports carry the
	// cancellable ID. The exact start timestamp survives completion.
	started, id := r.Started, r.JobID
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for r.State == "running" {
		if r.Stale || r.MetadataUnknown || r.PeerService != "pending" || id == "" || r.JobID != id || !r.Started.Equal(started) {
			t.Fatal("manual diagnostic was replaced or invalidated")
		}
		select {
		case <-ctx.Done():
			netbird.CancelDiagnosticJob(id)
			t.Fatal("manual diagnostic exceeded its deadline")
		case <-ticker.C:
			r = cycleDiagnosticSnapshot(t, netbird.RuntimeDiagnostics())
		}
	}
	// An unsent probe yields a partial scan. Expose only fixed failure
	// categories to the isolated runner, without printing a peer or report.
	if !r.Stale && !r.MetadataUnknown && r.Started.Equal(started) && len(r.Results) == 1 &&
		r.Results[0].IPValid && r.Results[0].IP == address.String() {
		switch r.Results[0].State {
		case "not_sent":
			writeDirectMarker(t, "a.diag-cycle-icmp-not-sent")
		case "no_reply":
			writeDirectMarker(t, "a.diag-cycle-icmp-no-reply")
		}
	}
	c, v := r.Coverage, r.View
	if ctx.Err() != nil || r.State != "completed" || r.Stale || r.MetadataUnknown || r.HasMore ||
		started.IsZero() || !r.Started.Equal(started) || r.Finished.Before(started) || r.JobID != "" ||
		c.Total != 1 || c.Planned != 1 || c.Checked != 1 || c.Unprobed != 0 || c.Omitted != 0 ||
		v.Total != 1 || v.Retained != 1 || v.Shown != 1 || v.Omitted != 0 || len(r.Results) != 1 {
		t.Fatal("manual diagnostic did not cover the single authorized peer")
	}
	// A completed scan can include no_reply. This controlled peer must
	// actually echo the SDK nonce, even when its RTT rounds down to zero.
	peer := r.Results[0]
	if !peer.IPValid || peer.IP != address.String() || peer.State != "reply" {
		t.Fatal("manual diagnostic did not confirm the receiver ICMP echo")
	}
	writeDirectMarker(t, "a.diag-cycle-icmp-reply")
	if r.PeerService != "connected" || exit.ingress.forwarded.Load() <= before || !hostedPeerTransport(address, "vless", exit.tag, true) {
		t.Fatal("manual TCP service check lacks VLESS relay evidence")
	}
	writeDirectMarker(t, "a.cycle-diagnostics")
	return r
}

// This job belongs only to the active SDK owner. Starting another owner
// from the same registered profile cannot restore this in-memory result.
func requireSameCycleDiagnostics(t *testing.T, previous cycleDiagnosticReport) {
	t.Helper()
	r := cycleDiagnosticSnapshot(t, netbird.RuntimeDiagnostics())
	if r.State != "completed" || r.Stale || r.MetadataUnknown || !r.Started.Equal(previous.Started) ||
		!r.Finished.Equal(previous.Finished) || len(r.Results) != 1 || r.Results[0].IP != previous.Results[0].IP {
		t.Fatal("proxy failover lost the original SDK owner's diagnostic job")
	}
}

// B's service is distinct from the application nonce listener. It accepts
// only an empty TCP connection from the original overlay sender, and keeps
// counting through the later owner change.
type cycleServiceListener struct {
	listener net.Listener
	accepted atomic.Uint32
	empty    atomic.Bool
	done     chan struct{}
}

func openCycleService(t *testing.T, client *embed.Client, original directIdentity) *cycleServiceListener {
	t.Helper()
	ip, _, _ := strings.Cut(original.remoteIP, "/")
	sender, err := netip.ParseAddr(ip)
	if err != nil || !sender.Is4() {
		t.Fatal("missing original overlay sender address for service check")
	}
	listener, err := client.ListenTCP(":" + strconv.Itoa(cycleServicePort))
	if err != nil {
		t.Fatal("receiver could not open the diagnostic overlay service")
	}
	s := &cycleServiceListener{listener: listener, done: make(chan struct{})}
	go s.observe(sender)
	return s
}

func (s *cycleServiceListener) observe(sender netip.Addr) {
	defer close(s.done)
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		if s.accepted.Add(1) != 1 {
			_ = conn.Close()
			return
		}
		remote, err := netip.ParseAddrPort(conn.RemoteAddr().String())
		if err != nil || remote.Addr().Unmap() != sender || conn.SetReadDeadline(time.Now().Add(4*time.Second)) != nil {
			_ = conn.Close()
			return
		}
		var b [1]byte
		n, err := conn.Read(b[:])
		_ = conn.Close()
		if n != 0 || err != io.EOF {
			return
		}
		s.empty.Store(true)
	}
}

func (s *cycleServiceListener) confirm(t *testing.T, parent context.Context) {
	t.Helper()
	if !hasDirectMarker("a.cycle-diagnostics") {
		t.Fatal("missing sender confirmation for the manual diagnostic")
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	waitDirect(t, ctx, "no empty TCP service connection from the sender", func() bool {
		select {
		case <-s.done:
			t.Fatal("diagnostic service received an invalid or repeated connection")
		default:
		}
		return s.accepted.Load() == 1 && s.empty.Load()
	})
	writeDirectMarker(t, "b.cycle-diagnostics")
}

func (s *cycleServiceListener) close(t *testing.T) {
	t.Helper()
	_ = s.listener.Close()
	select {
	case <-s.done:
		if !t.Failed() && (s.accepted.Load() != 1 || !s.empty.Load()) {
			t.Error("expected exactly one empty overlay service connection across the cycle")
		}
	case <-time.After(5 * time.Second):
		t.Error("diagnostic listener did not stop")
	}
}
