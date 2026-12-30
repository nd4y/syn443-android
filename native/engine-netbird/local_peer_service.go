// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"net/netip"
	"time"

	"github.com/netbirdio/netbird/client/embed"
)

// The endpoint is fixed at import. A job, UI page or shell request cannot
// supply a destination. Never resolve hostnames or use a platform dialer.
func localServiceEndpoint(raw string) (netip.AddrPort, bool) {
	if len(raw) < 9 || len(raw) > 21 {
		return netip.AddrPort{}, false
	}
	target, err := netip.ParseAddrPort(raw)
	if err != nil || !target.Addr().Is4() || target.Port() == 0 || target.String() != raw {
		return netip.AddrPort{}, false
	}
	ip := target.Addr()
	first := ip.As4()[0]
	return target, first > 0 && first < 224 && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
}

// Keep a single fresh assignment, not a network route behind a peer.
// The name is compared only inside the worker. Never expose it in the
// service result. This is a service reachability test, not remote identity.
type peerServiceAssignment struct {
	own      netip.Addr
	peerName string
}

func serviceAssignment(snapshot embed.ConnectionSnapshot, target netip.Addr) (peerServiceAssignment, string) {
	var none peerServiceAssignment
	if !snapshot.ManagementConnected || !snapshot.SignalConnected || len(snapshot.IP) > 64 ||
		len(snapshot.Peers) > ReportRetainedLimit {
		return none, "unavailable"
	}
	own, err := netip.ParseAddr(snapshot.IP)
	if err != nil {
		prefix, err := netip.ParsePrefix(snapshot.IP)
		if err != nil {
			return none, "unavailable"
		}
		own = prefix.Addr()
	}
	if !own.Is4() || !own.IsGlobalUnicast() || own.IsLoopback() || own.IsLinkLocalUnicast() || own.As4()[0] == 0 || own.As4()[0] >= 224 {
		return none, "unavailable"
	}
	if own == target {
		return none, "not_assigned"
	}
	var name string
	found := false
	for _, peer := range snapshot.Peers {
		if len(peer.IP) > 64 {
			return none, "unavailable"
		}
		ip, err := netip.ParseAddr(peer.IP)
		if err != nil {
			return none, "unavailable"
		}
		if ip.Unmap() != target {
			continue
		}
		if found || !ip.Is4() {
			return none, "not_assigned"
		}
		if len(peer.FQDN) > 255 {
			return none, "unavailable"
		}
		name = peer.FQDN
		found = true
	}
	if !found {
		return none, "not_assigned"
	}
	return peerServiceAssignment{own, name}, ""
}

// This runs after all echo workers drain, in the same manual job, under
// its original deadline and admission. No automatic retries. A stuck SDK
// call retains the existing admission; it cannot start a second worker.
func (o *Outbound) checkLocalPeerService(parent context.Context, epoch uint64, job string, client peerClient, recorder observablePeer) string {
	if o.options.LocalPeerService == "" {
		return ""
	}
	target, ok := localServiceEndpoint(o.options.LocalPeerService)
	if !ok || o.options.LocalNamespace == "" || o.options.ManagedNamespace != "" {
		return "unavailable"
	}
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	// ConnectionSnapshot and Close have no context parameter. Expire the
	// visible result on time even when either one ignores the deadline.
	stopWatch := context.AfterFunc(ctx, func() {
		if ctx.Err() != context.DeadlineExceeded {
			return
		}
		o.diagMu.Lock()
		defer o.diagMu.Unlock()
		if parent.Err() == nil && o.diagEpoch == epoch {
			o.finishScannedPeers(job, epoch, "unavailable")
		}
	})
	defer stopWatch()
	deadline, _ := ctx.Deadline()
	current := func() bool {
		o.diagMu.Lock()
		defer o.diagMu.Unlock()
		// Reports describe the original roster, even on a short continuation
		// page. A smaller live roster cannot authorize TCP for an oversized job.
		return o.job.id == job && o.job.State == "running" && !o.job.Stale && ctx.Err() == nil &&
			o.job.total > 0 && o.job.total <= ReportRetainedLimit &&
			time.Now().Before(deadline) && o.diagnosticCurrentLocked(epoch)
	}
	if !current() {
		return "unavailable"
	}
	before, state := serviceAssignment(recorder.ConnectionSnapshot(), target.Addr())
	if !current() {
		return "unavailable"
	}
	if state != "" {
		return state
	}
	conn, err := client.DialContext(ctx, "tcp", target.String())
	if conn != nil {
		_ = conn.Close()
	}
	if !current() {
		return "unavailable"
	}
	after, state := serviceAssignment(recorder.ConnectionSnapshot(), target.Addr())
	if !current() || state != "" || before != after {
		return "unavailable"
	}
	if err != nil || conn == nil {
		return "unconfirmed"
	}
	return "connected"
}

func (o *Outbound) reportLocalService() string {
	if o.options.LocalPeerService == "" || o.options.LocalNamespace == "" || o.options.ManagedNamespace != "" {
		return ""
	}
	if !o.job.Stale {
		switch o.job.State {
		case "preparing", "running":
			return "pending"
		case "completed", "partial":
			switch o.job.service {
			case "connected", "unconfirmed", "not_assigned":
				return o.job.service
			}
			return "unavailable"
		}
	}
	return "ready"
}

// Service results are meaningful only on the same local-only outbound.
// publishDiagnosticReport already fences the producing owner and network.
func (r diagnosticReport) validFor(o *Outbound) bool {
	if !validDiagnosticReport(r) {
		return false
	}
	if r.PeerService == "" {
		return true
	}
	if o == nil || o.options.LocalNamespace == "" || o.options.ManagedNamespace != "" {
		return false
	}
	_, ok := localServiceEndpoint(o.options.LocalPeerService)
	return ok
}

func validServiceReport(r diagnosticReport) bool {
	switch r.PeerService {
	case "":
		return true
	case "ready":
		return r.Stale || r.State != "preparing" && r.State != "running" && r.State != "completed" && r.State != "partial"
	case "pending":
		return !r.Stale && (r.State == "preparing" || r.State == "running")
	case "connected", "unconfirmed", "unavailable", "not_assigned":
		return !r.Stale && !r.MetadataUnknown && (r.State == "completed" || r.State == "partial") && !r.Started.IsZero() && !r.Finished.Before(r.Started) && r.View.Total > 0 && (r.PeerService == "unavailable" || r.View.Total <= ReportRetainedLimit)
	default:
		return false
	}
}
