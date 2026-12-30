package netbird

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/netbirdio/netbird/client/embed"
)

// PhysicalResolver is installed by the Android bridge before a core is created.
// It must resolve on the physical Network, never on the VPN's DNS listener.
var PhysicalResolver func(context.Context, string) ([]net.IPAddr, error)

// Installed once by the single owning runtime; reads only its atomic lease guard.
var DiagnosticsAllowed func() bool

var diagnosticAdmission atomic.Bool

// One optional worker; a blocked SDK snapshot never blocks host control or
// creates an unbounded queue of jobs from repeated UI taps.
func RequestDiagnostics() bool {
	start := reserveDiagnosticStart()
	if start == nil {
		return false
	}
	go start()
	return true
}

const (
	diagnosticLimit     = 2 * time.Minute
	diagnosticPeerLimit = 12 * time.Second
)

// Capture the target before crossing the scheduling boundary. The host must
// never wait for a retiring owner, a report reader or an SDK call. Only the
// returned worker can release the single reservation, including a stale one.
func reserveDiagnosticStart() func() {
	if (DiagnosticsAllowed != nil && !DiagnosticsAllowed()) || !runtimePeer.TryRLock() {
		return nil
	}
	defer runtimePeer.RUnlock()
	o := runtimePeer.outbound
	if o == nil || !o.diagMu.TryLock() {
		return nil
	}
	defer o.diagMu.Unlock()
	if o.diagBusy || !diagnosticAdmission.CompareAndSwap(false, true) {
		return nil
	}
	epoch := o.diagEpoch
	return func() {
		defer diagnosticAdmission.Store(false)
		o.startDiagnosticJob(&epoch, nil, diagnosticLimit, diagnosticPeerLimit)
	}
}

var runtimePeer struct {
	sync.RWMutex
	outbound *Outbound
}

type observablePeer interface {
	ConnectionSnapshot() embed.ConnectionSnapshot
	ProbePeer(context.Context, string) (time.Duration, error)
	NotifyNetworkChange()
}
type ProbeResult struct {
	IP            string `json:"ip"`
	FQDN          string `json:"fqdn"`
	State         string `json:"state"`
	RTTMillis     int64  `json:"rtt_ms,omitempty"`
	IPValid       bool   `json:"ip_valid"`
	FQDNTruncated bool   `json:"fqdn_truncated"`
}
type DiagnosticJob struct {
	Stale                 bool          `json:"stale"`
	State                 string        `json:"state"`
	Started               time.Time     `json:"started,omitempty"`
	Finished              time.Time     `json:"finished,omitempty"`
	Results               []ProbeResult `json:"results"`
	id                    string
	total, planned, start int
	tailPending           bool
	nextAfter             string // One owned address, scoped to this outbound and network epoch.
	unknown               bool
	service               string // Final result only. No target, port, or provider error.
}

func activeOutbound() *Outbound {
	runtimePeer.RLock()
	defer runtimePeer.RUnlock()
	return runtimePeer.outbound
}
func marshal(v any) string { b, _ := json.Marshal(v); return string(b) }

// RuntimeStatus only reads recorder state. No network requests run on a UI poll.
func RuntimeStatus() string {
	o := activeOutbound()
	if o == nil {
		return marshal(unknownConnection(connectionHeader{Mode: "unknown", ConnectionUnknown: true}, reportSelection{}))
	}
	return runtimeStatusFor(o)
}

func runtimeStatusFor(o *Outbound) string {
	client, err := o.getClient()
	if err != nil {
		return marshal(unknownConnection(connectionHeader{Mode: reportMode(o.options.ConnectionMode), ConnectionUnknown: true}, o.reportViews().Peers))
	}
	p, ok := client.(observablePeer)
	if !ok {
		return marshal(unknownConnection(connectionHeader{Mode: reportMode(o.options.ConnectionMode), ConnectionUnknown: true}, o.reportViews().Peers))
	}
	// The SDK owns its full snapshot allocation. Our DTO copies only one page.
	snapshot := p.ConnectionSnapshot()
	return marshal(projectConnection(o, snapshot, o.reportViews().Peers))
}
func RuntimeDiagnostics() string {
	o := activeOutbound()
	if o == nil {
		return unavailableDiagnosticReport(nil, "unavailable")
	}
	return o.diagnosticsSnapshot()
}

// Local job state only. It must remain independent of the SDK recorder and
// belong to this exact outbound, even while another owner is being retired.
func (o *Outbound) diagnosticsSnapshot() string {
	o.diagMu.Lock()
	defer o.diagMu.Unlock()
	return marshal(o.diagnosticReportLocked())
}
func validDiagnosticID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, ch := range id {
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return false
		}
	}
	return true
}

// Cancel only the job observed by the caller. Cancellation never frees an occupied worker.
func CancelDiagnosticJob(id string) bool {
	if !validDiagnosticID(id) {
		return false
	}
	o := activeOutbound()
	if o == nil {
		return false
	}
	o.diagMu.Lock()
	defer o.diagMu.Unlock()
	if o.job.id != id || o.job.Stale || (o.job.State != "preparing" && o.job.State != "running") || o.diagCancel == nil {
		return false
	}
	o.diagCancel()
	return true
}

func CancelDiagnostics() string {
	o := activeOutbound()
	if o != nil {
		o.diagMu.Lock()
		if o.diagCancel != nil {
			o.diagCancel()
		}
		o.diagMu.Unlock()
	}
	return RuntimeDiagnostics()
}
func StartDiagnostics() string {
	return startDiagnostics(nil)
}

// The nil production path has no callback. Tests can order a physical epoch
// change precisely after watcher retirement, without a scheduling sleep.
func startDiagnostics(afterSnapshot func(bool)) string {
	return startDiagnosticJob(afterSnapshot, diagnosticLimit, diagnosticPeerLimit)
}

func startDiagnosticJob(afterSnapshot func(bool), totalLimit, peerLimit time.Duration) string {
	o := activeOutbound()
	if o == nil {
		return unavailableDiagnosticReport(nil, "unavailable")
	}
	return o.startDiagnosticJob(nil, afterSnapshot, totalLimit, peerLimit)
}

// Caller holds diagMu. A replacement owner must neither receive the old
// request nor provide a result for it. The lease guard reads atomic state.
func (o *Outbound) diagnosticCurrentLocked(epoch uint64) bool {
	return o.diagEpoch == epoch && activeOutbound() == o && (DiagnosticsAllowed == nil || DiagnosticsAllowed())
}

func (o *Outbound) startDiagnosticJob(reservedEpoch *uint64, afterSnapshot func(bool), totalLimit, peerLimit time.Duration) string {
	o.diagMu.Lock()
	epoch := o.diagEpoch
	if reservedEpoch != nil {
		epoch = *reservedEpoch
	}
	client, err := o.getClient()
	p, ok := client.(observablePeer)
	if err != nil || !ok || !o.diagnosticCurrentLocked(epoch) {
		o.diagMu.Unlock()
		return unavailableDiagnosticReport(o, "unavailable")
	}
	if o.diagBusy || o.job.State == "running" || o.job.State == "preparing" {
		result := marshal(o.diagnosticReportLocked())
		o.diagMu.Unlock()
		return result
	}
	o.diagBusy = true
	handedOff := false
	defer func() {
		if !handedOff {
			o.diagMu.Lock()
			o.diagBusy = false
			o.diagMu.Unlock()
		}
	}()
	var idBytes [16]byte
	rand.Read(idBytes[:])
	id := hex.EncodeToString(idBytes[:])
	started := time.Now()
	limit := o.diagnosticSnapshotTimeout
	if limit <= 0 || limit > 10*time.Second {
		limit = 10 * time.Second
	}
	deadline := started.Add(totalLimit)
	snapshotDeadline := started.Add(min(limit, totalLimit))
	snapshotContext, snapshotCancel := context.WithDeadline(o.ctx, snapshotDeadline)
	o.diagCancel = snapshotCancel
	after := ""
	if !o.job.Stale {
		after = o.job.nextAfter
	}
	o.job = DiagnosticJob{id: id, nextAfter: after, State: "preparing", Started: started, Results: []ProbeResult{}, unknown: true}
	o.diagMu.Unlock()
	stopSnapshotWatch := context.AfterFunc(snapshotContext, func() {
		o.diagMu.Lock()
		defer o.diagMu.Unlock()
		if o.job.id == id && o.job.State == "preparing" && o.job.Started.Equal(started) {
			o.job.State = "cancelled"
			if !o.diagnosticCurrentLocked(epoch) {
				o.job.Stale = true
			} else if errors.Is(snapshotContext.Err(), context.DeadlineExceeded) {
				o.job.State = "unavailable"
			}
			o.job.Finished = time.Now()
		}
	})
	// The SDK recorder may block. Never hold the lock also used by network
	// updates, teardown or cached diagnostics across an SDK call. Admission
	// remains occupied until this single worker actually returns; the timer only
	// publishes local unavailability and never spawns a replacement SDK reader.
	snapshot := p.ConnectionSnapshot()
	watchStopped := stopSnapshotWatch()
	if afterSnapshot != nil {
		afterSnapshot(watchStopped)
	}
	o.diagMu.Lock()
	snapshotError := snapshotContext.Err()
	late := !time.Now().Before(snapshotDeadline)
	snapshotCancel()
	if !o.diagnosticCurrentLocked(epoch) {
		// The watcher may already have been stopped when InterfaceUpdated cancels
		// the snapshot. Retire only this captured preparing record; otherwise it
		// would block every later request after the actual worker exits.
		if o.job.id == id && o.job.State == "preparing" && o.job.Started.Equal(started) {
			o.job.State = "cancelled"
			o.job.Stale = true
			o.job.unknown = true
			o.job.Finished = time.Now()
		}
		o.diagMu.Unlock()
		// Preserve the legacy ephemeral acknowledgement. Cached/readback state
		// still uses the complete bounded diagnostic projection above.
		return `{"state":"stale","results":[]}`
	}
	if o.job.id != id || !o.job.Started.Equal(started) {
		o.diagMu.Unlock()
		return `{"state":"stale","results":[]}`
	}
	if o.job.State != "preparing" {
		// The snapshot watcher already froze this request's terminal report.
		result := marshal(o.diagnosticReportLocked())
		o.diagMu.Unlock()
		return result
	}
	if snapshotError != nil || late {
		o.job.State = "cancelled"
		if errors.Is(snapshotError, context.DeadlineExceeded) || snapshotError == nil && late {
			o.job.State = "unavailable"
		}
		o.job.Finished = time.Now()
		result := marshal(o.diagnosticReportLocked())
		o.diagMu.Unlock()
		return result
	}
	if _, err := o.getClient(); err != nil {
		o.diagMu.Unlock()
		return unavailableDiagnosticReport(o, "unavailable")
	}
	// A network restart can briefly expose an empty recorder while the control
	// connection is already up. Zero attempted probes is not a completed health
	// check; make this condition explicit and allow a fresh subsequent request.
	if len(snapshot.Peers) == 0 {
		o.setRosterWindow("")
		now := time.Now()
		o.job = DiagnosticJob{State: "no_peers", Started: now, Finished: now, Results: []ProbeResult{}}
		o.diagMu.Unlock()
		return o.diagnosticsSnapshot()
	}
	if len(snapshot.Peers) > reportMaximumTotal {
		o.job = DiagnosticJob{State: "unavailable", Started: started, Finished: time.Now(), Results: []ProbeResult{}, unknown: true}
		result := marshal(o.diagnosticReportLocked())
		o.diagMu.Unlock()
		return result
	}
	// Retain only bounded, owned DTOs and exact valid target strings. Workers do
	// not capture the SDK's full slice or any unbounded FQDN backing allocation.
	type target struct {
		index int
		ip    string
	}
	start := rosterStart(snapshot.Peers, after)
	if start == 0 {
		after = ""
	}
	o.setRosterWindow(after)
	retained := min(len(snapshot.Peers)-start, ReportRetainedLimit)
	results := make([]ProbeResult, retained)
	targets := make([]target, 0, retained)
	for i := 0; i < retained; i++ {
		peer := snapshot.Peers[start+i]
		ip, valid := reportIP(peer.IP)
		fqdn, truncated := reportFQDN(peer.FQDN)
		state := "invalid_target"
		if valid {
			state = "queued"
			targets = append(targets, target{i, ip})
		}
		results[i] = ProbeResult{IP: ip, IPValid: valid, FQDN: fqdn, FQDNTruncated: truncated, State: state}
	}
	ctx, cancel := context.WithDeadline(o.ctx, deadline)
	o.diagCancel = cancel
	// Reserve some time for dispatch. Even a roster of silent peers should
	// get a turn, while small jobs keep their normal per-peer timeout.
	if waves := (len(targets) + 3) / 4; waves > 1 {
		peerLimit = min(peerLimit, time.Until(deadline)/time.Duration(waves+1))
	}
	end := start + retained
	o.job = DiagnosticJob{id: id, start: start, State: "running", Started: started, Results: results,
		total: len(snapshot.Peers), planned: len(targets),
		tailPending: end < len(snapshot.Peers) && embed.DiagnosticOrder(snapshot.Peers[end].IP) != "\xff"}
	snapshot.Peers = nil
	handedOff = true
	o.diagMu.Unlock()
	go func() {
		defer cancel()
		// A native probe may ignore its context. End the visible job on time;
		// its admission slot is released only after all actual workers return.
		stopWatch := context.AfterFunc(ctx, func() {
			o.diagMu.Lock()
			defer o.diagMu.Unlock()
			o.interruptRunningDiagnostic(id, epoch, ctx.Err())
		})
		defer stopWatch()
		var wg sync.WaitGroup
		queue := make(chan target)
		for worker := 0; worker < 4; worker++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for target := range queue {
					i := target.index
					o.diagMu.Lock()
					if !o.runningDiagnosticLocked(id, epoch) || ctx.Err() != nil || !time.Now().Before(deadline) {
						o.diagMu.Unlock()
						continue
					}
					o.job.Results[i].State = "checking"
					o.diagMu.Unlock()
					probeCtx, stop := context.WithTimeout(ctx, peerLimit)
					probeDeadline, _ := probeCtx.Deadline()
					elapsed, err := p.ProbePeer(probeCtx, target.ip)
					expired := probeCtx.Err() != nil || !time.Now().Before(probeDeadline)
					stop()
					state := "no_reply"
					var rtt time.Duration
					if err == nil && !expired {
						state, rtt = "reply", elapsed
					} else if errors.Is(err, context.Canceled) || ctx.Err() != nil {
						state = "cancelled"
					} else if errors.Is(err, embed.ErrProbeNotSent) {
						state = "not_sent"
					}
					o.diagMu.Lock()
					if o.runningDiagnosticLocked(id, epoch) && ctx.Err() == nil && time.Now().Before(deadline) {
						o.job.Results[i].State = state
						o.job.Results[i].RTTMillis = min(reportNumber(rtt.Milliseconds()), 12000)
					}
					o.diagMu.Unlock()
				}
			}()
		}
	sendTargets:
		for _, target := range targets {
			select {
			case queue <- target:
			case <-ctx.Done():
				break sendTargets
			}
		}
		close(queue)
		wg.Wait()
		// In the existing manual job only. Take a new SDK snapshot after
		// the peer workers drain. Never infer service health from ICMP.
		service := o.checkLocalPeerService(ctx, epoch, id, client, p)
		o.diagMu.Lock()
		if ctx.Err() != nil {
			o.interruptRunningDiagnostic(id, epoch, ctx.Err())
		} else if !time.Now().Before(deadline) {
			o.interruptRunningDiagnostic(id, epoch, context.DeadlineExceeded)
		} else if o.job.State == "running" {
			o.finishScannedPeers(id, epoch, service)
		}
		o.diagCancel = nil
		o.diagBusy = false
		o.diagMu.Unlock()
	}()
	return o.diagnosticsSnapshot()
}

// Caller holds diagMu. Changing owner or losing the lease need not cancel a
// probe's context. Freeze only the matching job, keeping already observed rows
// but preventing late results and queued probes from advancing its cursor.
func (o *Outbound) runningDiagnosticLocked(id string, epoch uint64) bool {
	if o.job.id != id || o.job.State != "running" {
		return false
	}
	if !o.job.Stale && o.diagnosticCurrentLocked(epoch) {
		return true
	}
	o.job.Stale = true
	o.job.nextAfter = ""
	o.finishInterruptedDiagnostic(id, context.Canceled)
	if o.diagCancel != nil {
		o.diagCancel()
	}
	return false
}

// The deadline watcher can run after a handover or even after a new job.
func (o *Outbound) interruptRunningDiagnostic(id string, epoch uint64, cause error) {
	if o.runningDiagnosticLocked(id, epoch) {
		o.finishInterruptedDiagnostic(id, cause)
	}
}

// Caller holds diagMu and all echo workers have drained. Ending a visible
// job never frees a worker that is still in a non-cooperative SDK call.
func (o *Outbound) finishScannedPeers(id string, epoch uint64, service string) {
	if !o.runningDiagnosticLocked(id, epoch) {
		return
	}
	if service != "" {
		o.job.service = service
	}
	report := o.diagnosticReportLocked()
	o.job.State = "completed"
	if report.MetadataUnknown || report.Coverage.Checked != report.Coverage.Total || report.Coverage.Planned != report.Coverage.Total || report.Coverage.Omitted != 0 {
		o.job.State = "partial"
		o.advanceDiagnosticWindow()
	}
	o.job.Finished = time.Now()
}

// Caller holds diagMu. Paging stays read-only and preserves the cursor.
// Never carry the previous batch's selected page into a different window.
func (o *Outbound) setRosterWindow(after string) {
	o.viewMu.Lock()
	defer o.viewMu.Unlock()
	if o.views.Peers.after != after {
		o.views.Peers = reportSelection{after: after}
		o.views.Diagnostics = reportSelection{}
	}
}

// Keep the last dispatched address only. A deadline may interrupt calls:
// they remain explicitly unprobed, and cannot starve the tail indefinitely.
// Never combine coverage across jobs or automatically start another batch.
func (o *Outbound) advanceDiagnosticWindow() {
	if o.job.Stale {
		return
	}
	pending := o.job.tailPending
	for i := len(o.job.Results) - 1; i >= 0; i-- {
		row := o.job.Results[i]
		if !row.IPValid {
			continue
		}
		if row.State == "queued" || row.State == "cancelled" {
			pending = true
			continue
		}
		if pending {
			o.job.nextAfter = row.IP
		}
		return
	}
}

// Caller holds diagMu. Preserve completed observations and the original finish
// time if a late SDK worker returns after cancellation or the shared deadline.
func (o *Outbound) finishInterruptedDiagnostic(id string, cause error) {
	if o.job.id != id || o.job.State != "running" {
		return
	}
	o.job.State = "cancelled"
	if errors.Is(cause, context.DeadlineExceeded) {
		o.job.State = "partial"
		o.advanceDiagnosticWindow()
	}
	for i := range o.job.Results {
		row := &o.job.Results[i]
		if row.State == "checking" || row.State == "queued" {
			row.State, row.RTTMillis = "cancelled", 0
		}
	}
	o.job.Finished = time.Now()
}
