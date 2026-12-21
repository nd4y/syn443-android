package netbird

import (
	"context"
	"reflect"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// This is a management-path observation only. Never infer peer reachability,
// control of the identity or permission to change SDKs from this sample.
type restrictedReadiness struct {
	owner            *Outbound
	epoch            uint64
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
	if _, err := p.owner.getClient(); err != nil || selected == "" || selected != p.selected || reflect.ValueOf(leaf) != p.leaf ||
		age < 0 || age >= 30*time.Second {
		return false
	}
	return d.reportEpochReady(p.owner, p.epoch)
}

// Internal only. The controller must independently bind the requested tag
// to its signed grant and verify the physical path, detection and policy lease.
func (d *Deferred) probeRestrictedControl(ctx context.Context, detour string) *restrictedReadiness {
	return d.observeRestrictedControl(ctx, detour, probeManagement)
}

func (d *Deferred) observeRestrictedControl(parent context.Context, detour string,
	probe func(context.Context, string, tcpDialer) bool) *restrictedReadiness {
	if parent == nil || parent.Err() != nil || !d.mu.TryLock() {
		return nil
	}
	owner, epoch := d.current, d.reportEpoch
	if owner == nil || d.ctx.Err() != nil || d.reportUpdates != 0 || d.probeCancel != nil ||
		owner.options.ConnectionMode != "direct" || owner.options.ManagedNamespace == "" ||
		owner.options.CredentialPending || owner.options.SetupKey != "" {
		d.mu.Unlock()
		return nil
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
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
	if _, err := owner.getClient(); err != nil {
		return nil
	}
	selected, leaf := managementLeaf(owner.manager, detour)
	if leaf == nil || !d.reportEpochReady(owner, epoch) || ctx.Err() != nil {
		return nil
	}
	proof := &restrictedReadiness{owner: owner, epoch: epoch, detour: detour, selected: selected,
		leaf: reflect.ValueOf(leaf), sampled: time.Now()}
	if !probe(ctx, owner.options.ManagementURL, singDialer{leaf}) || !proof.current(d, detour) || ctx.Err() != nil {
		return nil
	}
	return proof
}
