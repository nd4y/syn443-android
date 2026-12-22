package netbird

import (
	"context"
	"reflect"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// ControlReadiness is a single-use handle to an observation owned by one
// Deferred. The non-zero size gives each allocation a distinct address.
// No SDK, identity or network details travel with the handle.
type ControlReadiness struct{ _ byte }

func (ControlReadiness) String() string   { return "ControlReadiness([redacted])" }
func (ControlReadiness) GoString() string { return "ControlReadiness([redacted])" }

type controlIdentity struct {
	namespace, evidence string
	client              reflect.Value
}

// Only inspect the existing client's local state. Never call the SDK here.
func liveDirectIdentity(owner *Outbound) controlIdentity {
	if owner == nil || !owner.mu.TryRLock() {
		return controlIdentity{}
	}
	defer owner.mu.RUnlock()
	opts := owner.options
	client := reflect.ValueOf(owner.client)
	if opts.HoldForPath || opts.HoldIdentityEvidence != "" || owner.closed || !owner.ready || client.Kind() != reflect.Pointer || client.IsNil() ||
		opts.ConnectionMode != "direct" || opts.Detour != "" || opts.ManagedNamespace == "" || opts.CredentialPending || opts.RecoverExisting ||
		opts.SetupKey != "" || !managedDigest(owner.identityEvidence) {
		return controlIdentity{}
	}
	return controlIdentity{opts.ManagedNamespace, owner.identityEvidence, client}
}

// This is a management-path observation only. Never infer peer reachability,
// control of the identity or permission to change SDKs from this sample.
type restrictedReadiness struct {
	owner            *Outbound
	identity         controlIdentity
	ticket           *ControlReadiness
	consuming        bool // guarded by Deferred.mu
	epoch            uint64
	held             bool
	origin           string
	revoked          <-chan struct{}
	detour, selected string
	leaf             reflect.Value
	sampled          time.Time
}

func (*restrictedReadiness) String() string   { return "restrictedReadiness([redacted])" }
func (*restrictedReadiness) GoString() string { return "restrictedReadiness([redacted])" }

// The existing dialer validates every reachable branch. Resolve its TCP
// choice from the same captured objects, then dial that exact VLESS object.
// A second manager lookup or dispatch through the group could probe another
// exit. Only stable pointer identities are eligible for this new operation.
func managementLeaf(manager adapter.OutboundManager, detour string) (string, adapter.Outbound) {
	if manager == nil || detour == "" || len(detour) > 64 {
		return "", nil
	}
	graph := &reportProxyGraph{OutboundManager: manager, nodes: make(map[string]adapter.Outbound)}
	tag := graph.selectedTCP(detour)
	leaf := graph.nodes[tag]
	value := reflect.ValueOf(leaf)
	if tag == "" || value.Kind() != reflect.Pointer || value.IsNil() {
		return "", nil
	}
	return tag, leaf
}

func (p *restrictedReadiness) current(d *Deferred, detour string) bool {
	if p == nil || d == nil || p.owner == nil || p.detour != detour || !d.reportEpochReady(p.owner, p.epoch) {
		return false
	}
	selected, leaf := managementLeaf(p.owner.manager, detour)
	age := time.Since(p.sampled)
	if selected == "" || selected != p.selected || reflect.ValueOf(leaf) != p.leaf ||
		age < 0 || age >= 30*time.Second {
		return false
	}
	if p.held {
		d.mu.RLock()
		defer d.mu.RUnlock()
		return p.liveLocked(d)
	}
	if _, err := p.owner.getClient(); err != nil {
		return false
	}
	return d.reportEpochReady(p.owner, p.epoch)
}

// ProbeRestrictedManagement checks the requested VLESS path without starting
// another client. The controller must bind the tag to its signed grant and
// independently verify physical continuity, detection and policy lease.
func (d *Deferred) ProbeRestrictedManagement(ctx context.Context, namespace, detour string) *ControlReadiness {
	return d.probeRestrictedManagement(ctx, namespace, detour, probeManagement)
}

func (d *Deferred) probeRestrictedManagement(ctx context.Context, namespace, detour string,
	probe func(context.Context, string, tcpDialer) bool) *ControlReadiness {
	if d == nil || namespace == "" || namespace != d.options.ManagedNamespace {
		return nil
	}
	sample := d.observeRestrictedControl(ctx, detour, probe)
	if sample == nil {
		return nil
	}
	return sample.ticket
}

// liveLocked fences the unlocked outbound lookup on both publication and
// consumption. d.mu is held, only a non-blocking local identity read is allowed.
func (p *restrictedReadiness) liveLocked(d *Deferred) bool {
	if d.current != p.owner || d.reportEpoch != p.epoch || d.reportUpdates != 0 ||
		d.options.ManagedNamespace != p.identity.namespace || d.ctx.Err() != nil || d.options.HoldForPath != p.held {
		return false
	}
	select {
	case <-p.revoked:
		return false
	default:
	}
	if p.held {
		if p.identity != d.heldPathLocked(p.identity.namespace, p.origin, p.detour) {
			return false
		}
	} else if d.options.HoldIdentityEvidence != "" || p.identity != liveDirectIdentity(p.owner) {
		return false
	}
	age := time.Since(p.sampled)
	return age >= 0 && age < 30*time.Second
}

// ConsumeRestrictedManagement spends the exact ticket even on mismatch. A
// copied handle cannot spend it. A newer probe may supersede this one while
// resolving the selected leaf, but the old receipt cannot clear the new one.
func (d *Deferred) ConsumeRestrictedManagement(ticket *ControlReadiness, namespace, detour string) bool {
	if d == nil || ticket == nil {
		return false
	}
	d.mu.Lock()
	p := d.controlReady
	if p == nil || p.ticket != ticket || p.consuming {
		d.mu.Unlock()
		return false
	}
	p.consuming = true
	d.mu.Unlock()

	valid := namespace == p.identity.namespace && p.current(d, detour)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.controlReady != p {
		return false
	}
	d.controlReady = nil
	return valid && p.liveLocked(d)
}

func (d *Deferred) observeRestrictedControl(parent context.Context, detour string,
	probe func(context.Context, string, tcpDialer) bool) *restrictedReadiness {
	if d == nil || parent == nil || parent.Err() != nil || !d.mu.TryLock() {
		return nil
	}
	owner, epoch := d.current, d.reportEpoch
	if owner == nil || d.ctx == nil || d.ctx.Err() != nil || d.reportUpdates != 0 || d.probeCancel != nil {
		d.mu.Unlock()
		return nil
	}
	d.controlReady, d.returnReady = nil, nil
	held, origin := d.options.HoldForPath, owner.options.ManagementURL
	var identity controlIdentity
	if held {
		identity = d.heldPathLocked(d.options.ManagedNamespace, origin, detour)
	} else if d.options.HoldIdentityEvidence == "" {
		identity = liveDirectIdentity(owner)
	}
	if identity.namespace == "" || identity.namespace != d.options.ManagedNamespace {
		d.mu.Unlock()
		return nil
	}
	started := time.Now()
	ctx, cancel := context.WithDeadline(parent, started.Add(managementProbeTimeout))
	d.probeCancel = cancel
	d.mu.Unlock()
	stop := context.AfterFunc(d.ctx, cancel)
	defer func() {
		stop()
		cancel()
		d.mu.Lock()
		d.probeCancel = nil
		d.mu.Unlock()
	}()
	selected, leaf := managementLeaf(owner.manager, detour)
	if leaf == nil || !d.reportEpochReady(owner, epoch) || ctx.Err() != nil {
		return nil
	}
	proof := &restrictedReadiness{owner: owner, identity: identity, epoch: epoch, detour: detour, selected: selected,
		held: held, origin: origin, revoked: parent.Done(), leaf: reflect.ValueOf(leaf), sampled: started}
	var dial tcpDialer = singDialer{leaf}
	if held {
		dial = &heldManagementDialer{deferred: d, proof: proof, leaf: singDialer{leaf}}
	}
	if !probe(ctx, origin, dial) || !proof.current(d, detour) || ctx.Err() != nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if ctx.Err() != nil || !proof.liveLocked(d) {
		return nil
	}
	proof.ticket = &ControlReadiness{}
	d.controlReady = proof
	return proof
}
