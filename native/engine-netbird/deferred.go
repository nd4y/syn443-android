// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
)

// Optional overlay startup must never hold the global sing-box start barrier.
// A failed/starting overlay remains selected by its private route and fails closed.
type Deferred struct {
	adapter.Outbound
	mu             sync.RWMutex
	current        *Outbound
	assigned       managedNames
	probeCancel    context.CancelFunc   // occupied through actual management probe completion
	controlReady   *restrictedReadiness // last unspent management sample, guarded by mu
	returnReady    *directReturnSample  // the reverse transition shares the same probe slot
	reportEpoch    uint64               // guarded by mu, including final sampler publication
	reportUpdates  int                  // overlapping physical updates keep both caches fenced
	makePeer       func() (*Outbound, error)
	ctx            context.Context
	cancel         context.CancelFunc
	done           chan struct{}
	closeErr       error // written only by run, read only after done closes
	once           sync.Once
	state          atomic.Value
	report         atomic.Value
	header         atomic.Value // last bounded connection header, independent of paged JSON validity
	diagnostics    atomic.Value
	failure        atomic.Value
	startupCodes   atomic.Value
	options        OutboundOptions
	startupTimeout time.Duration
	cleanupTimeout time.Duration
}

// The sampler owns this timer. Even an update completed entirely between
// ticks starts a new interval. Unknown or dropped samples never advance it.
type controlSample struct {
	epoch     uint64
	connected bool
}

type controlStability struct {
	epoch uint64
	since time.Time
}

func (s *controlStability) observe(sample controlSample, now time.Time) bool {
	if !sample.connected {
		s.since = time.Time{}
		return false
	}
	if s.since.IsZero() || s.epoch != sample.epoch {
		s.epoch = sample.epoch
		s.since = now
	}
	return now.Sub(s.since) >= 30*time.Second
}

type retryState struct {
	Attempt int   `json:"attempt"`
	Next    int64 `json:"next_at_ms"`
}
type moduleState struct {
	Active           bool       `json:"active"`
	Phase            string     `json:"phase"`
	Reason           string     `json:"reason"`
	Mode             string     `json:"mode"`
	Retry            retryState `json:"retry"`
	Sampled          int64      `json:"sampled_at_ms"`
	Failure          string     `json:"last_failure,omitempty"`
	FailureTruncated bool       `json:"last_failure_truncated,omitempty"`
}

var deferredPeer struct {
	sync.RWMutex
	current *Deferred
}

var errCleanupUnconfirmed = errors.New("netbird cleanup_unconfirmed")

func NewDeferredOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options OutboundOptions) (adapter.Outbound, error) {
	ctx, cancel := context.WithCancel(ctx)
	makePeer := func() (*Outbound, error) {
		peer, err := NewOutbound(ctx, router, logger, tag, options)
		if err != nil {
			return nil, err
		}
		return peer.(*Outbound), nil
	}
	peer, err := makePeer()
	if err != nil {
		cancel()
		return nil, err
	}
	d := &Deferred{Outbound: peer, current: peer, makePeer: makePeer, ctx: ctx, cancel: cancel, done: make(chan struct{}), options: peer.options, startupTimeout: 46 * time.Second, cleanupTimeout: 16 * time.Second}
	d.state.Store(moduleState{Active: true, Phase: "Configured", Mode: peer.options.ConnectionMode})
	header := connectionHeader{Mode: reportMode(peer.options.ConnectionMode), ConnectionUnknown: true}
	d.header.Store(header)
	d.report.Store(marshal(unknownConnection(header, reportSelection{})))
	d.diagnostics.Store(marshal(unknownDiagnostics(reportSelection{}, false)))
	d.failure.Store("")
	d.startupCodes.Store([]string(nil))
	deferredPeer.Lock()
	deferredPeer.current = d
	deferredPeer.Unlock()
	return d, nil
}
func (d *Deferred) set(phase, reason string, retry retryState) {
	// The stability sampler may finish a checkpoint write after shutdown.
	// Never let it replace a terminal cleanup failure.
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.state.Load().(moduleState).Reason == "cleanup_unconfirmed" {
		return
	}
	d.state.Store(moduleState{Active: true, Phase: phase, Reason: reason, Mode: d.options.ConnectionMode, Retry: retry, Sampled: time.Now().UnixMilli(), Failure: d.failure.Load().(string)})
}
func (d *Deferred) Start(stage adapter.StartStage) error {
	if stage == adapter.StartStateStarted {
		d.once.Do(func() { go d.run() })
	}
	return nil
}
func (d *Deferred) getClient() (peerClient, error) {
	d.mu.RLock()
	peer := d.current
	d.mu.RUnlock()
	if peer == nil {
		return nil, net.ErrClosed
	}
	return peer.getClient()
}
func (d *Deferred) DialContext(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
	d.mu.RLock()
	peer := d.current
	d.mu.RUnlock()
	if peer == nil {
		return nil, net.ErrClosed
	}
	return peer.DialContext(ctx, network, address)
}
func (d *Deferred) ListenPacket(ctx context.Context, address M.Socksaddr) (net.PacketConn, error) {
	d.mu.RLock()
	peer := d.current
	d.mu.RUnlock()
	if peer == nil {
		return nil, net.ErrClosed
	}
	return peer.ListenPacket(ctx, address)
}
func (d *Deferred) InterfaceUpdated() {
	d.assigned.reset()
	defer d.assigned.reset()
	d.mu.Lock()
	d.controlReady, d.returnReady = nil, nil
	peer := d.current
	if peer == nil {
		d.mu.Unlock()
		return
	}
	// The outbound can survive a handover. Retire both cached pages and the
	// fallback header before waiting for its job lock or the underlay reset.
	d.reportUpdates++
	if d.probeCancel != nil {
		d.probeCancel()
	}
	d.header.Store(connectionHeader{Mode: reportMode(d.options.ConnectionMode), ConnectionUnknown: true})
	d.resetReportViewsLocked()
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.reportEpoch++
		d.reportUpdates--
		d.mu.Unlock()
	}()
	peer.InterfaceUpdated()
}
func stopBounded(peer *Outbound, timeout time.Duration) error {
	result := make(chan error, 1)
	go func() { result <- peer.Close() }()
	select {
	case err := <-result:
		return err
	case <-time.After(timeout):
		return errors.New("overlay cleanup deadline")
	}
}

const (
	sharedRetryFile = "syn443-retry.json"
	directRetryFile = "syn443-direct-retry.json"
	vlessRetryFile  = "syn443-vless-retry.json"
)

// Use one enrollment budget until the controller has durably acknowledged
// ownership. For an enrolled local peer the two underlays fail independently:
// a failed detour cannot delay direct recovery, or clear its retry budget.
func retryCheckpoint(options OutboundOptions) string {
	name := sharedRetryFile
	if options.LocalNamespace != "" && options.LocalIdentityEvidence != "" {
		switch options.ConnectionMode {
		case "direct":
			name = directRetryFile
		case "vless":
			name = vlessRetryFile
		}
	}
	return filepath.Join(options.StateDirectory, name)
}

func (d *Deferred) run() {
	defer close(d.done)
	if d.options.HoldForPath {
		d.runHeldPeer()
		return
	}
	retry := retryState{}
	if d.options.CredentialPending {
		d.set("Recovering", "credentials_pending", retry)
		<-d.ctx.Done()
		return
	}
	if d.options.RecoverExisting {
		if _, err := os.Stat(filepath.Join(d.options.StateDirectory, "config.json")); err != nil {
			d.set("NeedsAction", "identity_unavailable", retry)
			return
		}
	}
	if d.options.LocalNamespace != "" && !validLocalStorage(d.options) {
		d.set("NeedsAction", "identity_unavailable", retry)
		return
	}
	if d.options.LocalRecoveryEvidence == "" {
		if err := os.MkdirAll(d.options.StateDirectory, 0700); err != nil {
			d.set("NeedsAction", "state_unavailable", retry)
			return
		}
	}
	path := retryCheckpoint(d.options)
	if data, err := os.ReadFile(path); err == nil {
		if len(data) > 4096 || json.Unmarshal(data, &retry) != nil || retry.Attempt < 0 || retry.Attempt > 30 || retry.Next < 0 {
			d.set("NeedsAction", "retry_checkpoint_invalid", retryState{})
			return
		}
	} else if !os.IsNotExist(err) {
		d.set("NeedsAction", "state_unavailable", retry)
		return
	}
	for {
		now := time.Now().UnixMilli()
		if retry.Next > now+60_000 {
			retry.Next = now + 60_000
			if writeRetry(path, retry) != nil {
				d.set("NeedsAction", "state_unavailable", retry)
				return
			}
		}
		if wait := time.Duration(retry.Next-now) * time.Millisecond; wait > 0 {
			d.set("Recovering", "retry_scheduled", retry)
			select {
			case <-d.ctx.Done():
				return
			case <-time.After(wait):
			}
		}
		if d.ctx.Err() != nil {
			return
		}
		if d.options.LocalNamespace == "" && strings.TrimSpace(d.options.SetupKey) == "" {
			if _, err := os.Stat(filepath.Join(d.options.StateDirectory, "config.json")); err != nil {
				d.set("NeedsAction", "enrollment_required", retry)
				return
			}
		}
		d.mu.RLock()
		peer := d.current
		d.mu.RUnlock()
		if peer == nil {
			var err error
			peer, err = d.makePeer()
			if err != nil {
				d.set("NeedsAction", "capability_invalid", retry)
				return
			}
			d.mu.Lock()
			d.resetReportViewsLocked()
			d.controlReady, d.returnReady = nil, nil
			d.current = peer
			d.mu.Unlock()
		}
		d.set("Starting", "overlay_start", retry)
		result := make(chan error, 1)
		go func() { result <- peer.Start(adapter.StartStateStarted) }()
		var err error
		select {
		case err = <-result:
		case <-d.ctx.Done():
			err = d.ctx.Err()
		case <-time.After(d.startupTimeout):
			err = errors.New("overlay startup deadline")
		}
		if err == nil {
			d.failure.Store("")
			d.set("Started", "client_started", retry)
			// Diagnostic progress is local, bounded state. A stalled SDK roster
			// read must not hide a completed/cancelled job from the UI.
			go d.sampleDiagnostics(peer, 5*time.Second)
			// One sampler only. If recorder access stalls, cache age reveals stale
			// diagnostics; neither the native host heartbeat nor other routes block.
			go func() {
				ticker := time.NewTicker(5 * time.Second)
				defer ticker.Stop()
				var stability controlStability
				for {
					report, current := d.sampleConnectionReport(peer)
					if !current {
						return
					}
					if stability.observe(report, time.Now()) && retry.Attempt > 0 && d.reportEpochReady(peer, report.epoch) {
						retry = retryState{}
						if writeRetry(path, retry) != nil {
							d.set("NeedsAction", "state_unavailable", retry)
							return
						}
						d.set("Started", "control_session_stable", retry)
					}
					select {
					case <-d.ctx.Done():
						return
					case <-ticker.C:
					}
				}
			}()
			<-d.ctx.Done()
		} else {
			d.startupCodes.Store(peer.startup.snapshot())
		}
		if stopBounded(peer, d.cleanupTimeout) != nil {
			// Preserve the original owner and its locks. A second Close cannot
			// establish that an earlier Stop finished or safely reuse its keys.
			d.closeErr = errCleanupUnconfirmed
			d.failure.Store("")
			d.mu.Lock()
			d.controlReady, d.returnReady = nil, nil
			d.header.Store(connectionHeader{Mode: reportMode(d.options.ConnectionMode), ConnectionUnknown: true})
			d.resetReportViewsLocked()
			d.mu.Unlock()
			// The sampler owns retry after a successful start.
			d.set("NeedsAction", "cleanup_unconfirmed", d.state.Load().(moduleState).Retry)
			return
		}
		if err == nil {
			return
		}
		d.failure.Store(redactStartupFailure(err, d.options.SetupKey))
		d.mu.Lock()
		if d.probeCancel != nil {
			d.probeCancel()
		}
		d.controlReady, d.returnReady = nil, nil
		d.assigned.reset()
		d.current = nil
		d.mu.Unlock()
		if d.ctx.Err() != nil {
			return
		}
		if errors.Is(err, errPeerHostname) {
			d.set("NeedsAction", "identity_metadata_unavailable", retry)
			return
		}
		// Stop has drained Start. Its result may have arrived after the
		// startup deadline. Do not retry with a pending setup credential
		// when the SDK succeeded but could not commit the start marker.
		if peer.startRecordFailed.Load() || errors.Is(err, errManagedIdentity) || errors.Is(err, errLocalIdentity) {
			d.set("NeedsAction", "identity_unavailable", retry)
			return
		}
		switch status.Code(err) {
		case codes.Unauthenticated, codes.PermissionDenied, codes.InvalidArgument, codes.FailedPrecondition:
			// After a lost reply the SDK may surface the guard's rejection of
			// its own retry. Back off and let a new owner try the sealed keys.
			if peer.setupAdmitted.Load() {
				break
			}
			reason := "enrollment_rejected"
			if peer.recoveringSetup.Load() {
				reason = "enrollment_unconfirmed"
			}
			d.set("NeedsAction", reason, retry)
			return
		}
		retry.Attempt = min(30, retry.Attempt+1)
		delay := min(60_000.0, float64(int64(1000)<<min(retry.Attempt-1, 6))) * (0.8 + 0.4*rand.Float64())
		retry.Next = time.Now().UnixMilli() + int64(max(1000.0, min(60_000.0, delay)))
		if writeRetry(path, retry) != nil {
			d.set("NeedsAction", "state_unavailable", retry)
			return
		}
		d.set("Recovering", "overlay_unavailable", retry)
	}
}

var failureUUID = regexp.MustCompile(`[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}`)
var failureKey = regexp.MustCompile(`[A-Za-z0-9+/]{43}=`)
var failureUserinfo = regexp.MustCompile(`([a-z][a-z0-9+.-]*://)[^\s/"<>]+:[^\s/"<>]+@`)

// Authorized runtime diagnostics only. No error text goes into durable logs.
func redactStartupFailure(err error, setupKey string) string {
	message := err.Error()
	if setupKey != "" {
		for _, key := range []string{setupKey, strings.ToLower(setupKey), strings.ToUpper(setupKey)} {
			message = strings.ReplaceAll(message, key, "[redacted]")
		}
	}
	message = failureUUID.ReplaceAllString(message, "[redacted-id]")
	message = failureKey.ReplaceAllString(message, "[redacted-key]")
	message = failureUserinfo.ReplaceAllString(message, "${1}[redacted]@")
	message = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, message)
	runes := []rune(message)
	if len(runes) > 512 {
		message = string(runes[:512])
	}
	return message
}
func writeRetry(path string, state retryState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".retry-")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	if _, err = file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err = file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
func (d *Deferred) Close() error {
	d.cancel()
	d.assigned.reset()
	defer d.assigned.reset()
	d.mu.Lock()
	d.controlReady, d.returnReady = nil, nil
	d.mu.Unlock()
	d.once.Do(func() { close(d.done) })
	select {
	case <-d.done:
		if d.closeErr != nil {
			return d.closeErr
		}
		deferredPeer.Lock()
		if deferredPeer.current == d {
			deferredPeer.current = nil
		}
		deferredPeer.Unlock()
		return nil
	case <-time.After(d.cleanupTimeout + time.Second):
		return errors.New("overlay stop deadline")
	}
}

// This source reads only the exact owner's local job state, never an SDK.
type localDiagnosticSource interface{ diagnosticsSnapshot() string }

func (d *Deferred) sampleDiagnostics(peer localDiagnosticSource, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		owner, _ := peer.(*Outbound)
		epoch, current := d.beginReport(owner)
		if !current || !d.publishDiagnosticReport(owner, epoch, peer.diagnosticsSnapshot()) {
			return
		}
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Host never calls a recorder. Both sections are bounded DTOs before the final
// marshal, so an invalid cached component cannot erase a good connection header.
func DeferredStatus() string {
	deferredPeer.RLock()
	peer := deferredPeer.current
	deferredPeer.RUnlock()
	if peer == nil {
		return `{"active":false,"phase":"Off"}`
	}
	state, ok := peer.state.Load().(moduleState)
	if !ok {
		state = moduleState{Active: true, Phase: "Unknown", Mode: peer.options.ConnectionMode}
	}
	state = boundedModule(state)
	views := reportSelections{}
	peer.mu.RLock()
	current := peer.current
	if current != nil {
		views = current.reportViews()
	}
	header := peer.boundedHeader()
	epoch := peer.reportEpoch
	peerRaw, _ := peer.report.Load().(string)
	diagnosticRaw, _ := peer.diagnostics.Load().(string)
	peer.mu.RUnlock()
	connection := unknownConnection(header, views.Peers)
	if peerRaw != "" {
		var owned connectionReport
		if decodeReport(peerRaw, &owned) && owned.validFor(current) {
			connection = owned
		}
	}
	diagnostics := unknownDiagnostics(views.Diagnostics, false)
	if diagnosticRaw != "" {
		var owned diagnosticReport
		if decodeReport(diagnosticRaw, &owned) && owned.validFor(current) {
			diagnostics = owned
		}
	}
	startup, _ := peer.startupCodes.Load().([]string)
	result := struct {
		moduleState
		PeerState    connectionReport `json:"peer_state"`
		Diagnostics  diagnosticReport `json:"diagnostics"`
		StartupCodes []string         `json:"startup_codes,omitempty"`
	}{state, connection, diagnostics, boundedStartupCodes(startup)}
	if current != nil {
		// Only our bounded collector lock; never call an SDK recorder here.
		if codes := current.startup.snapshot(); len(codes) > 0 {
			result.StartupCodes = boundedStartupCodes(codes)
		}
	}
	// A stopped owner may remain visible while SDK cleanup is pending.
	// Recheck after decoding, without invoking an SDK or keeping old paths
	// in the fallback header. Preserve the stop reason and diagnostics.
	if result.PeerState.TCPPath != nil && !peer.livePathOwner(current, epoch) {
		header = connectionHeader{Mode: reportMode(peer.options.ConnectionMode), ConnectionUnknown: true}
		result.PeerState = unknownConnection(header, views.Peers)
	}
	data, err := json.Marshal(result)
	if err != nil || len(data) > ReportMaximumBytes {
		result.PeerState = unknownConnection(header, views.Peers)
		result.Diagnostics = unknownDiagnostics(views.Diagnostics, false)
		data, _ = json.Marshal(result) // fixed-size typed fallback, never a whole-roster splice
	}
	return string(data)
}
