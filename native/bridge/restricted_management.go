// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"encoding/base64"
	"reflect"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	netbird "io.syn443/engine-netbird"

	"github.com/sagernet/sing-box/adapter"
)

type restrictedManagementPeer interface {
	adapter.Outbound
	ProbeRestrictedManagement(context.Context, string, string) *netbird.ControlReadiness
	ConsumeRestrictedManagement(*netbird.ControlReadiness, string, string) bool
}

var restrictedManagementTag = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

const (
	managementReady int32 = iota
	managementRunning
	managementObserved
	managementConsuming
	managementRetired
)

// RestrictedManagementCheck is opaque to the host. It cannot change mode,
// stop a peer, construct an SDK or issue a second observation. The controller
// must supply tags from the signed plan and independently validate the current
// detector, selected network, admission and stop receipt before a handoff.
type RestrictedManagementCheck struct {
	binding *managementBinding
}

type managementBinding struct {
	state                         atomic.Int32
	ctx                           context.Context
	cancel                        context.CancelFunc
	routes                        *routeRunner
	routeEpoch                    uint64
	owner                         *privateAdaptiveOwner
	epoch                         uint64
	lease                         *leaseGuard
	authority                     *leaseState
	created, deadline, modeUntil  int64
	scope, tag, namespace, detour string
	peer                          restrictedManagementPeer
	observed                      *netbird.ControlReadiness // published by the running -> observed CAS
}

func (*RestrictedManagementCheck) String() string   { return "RestrictedManagementCheck([redacted])" }
func (*RestrictedManagementCheck) GoString() string { return "RestrictedManagementCheck([redacted])" }

func managedOverlayNamespace(s string) bool {
	const prefix = "managed-netbird/"
	if len(s) != len(prefix)+43 || !strings.HasPrefix(s, prefix) {
		return false
	}
	encoded := s[len(prefix):]
	b, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	return err == nil && len(b) == 32
}

// No global current-peer lookup. A runtime can only probe its own Deferred
// and only under a time-bounded restricted cellular mode.
func (e *Runtime) NewRestrictedManagementCheck(tag, namespace, detour string, nativeEpoch int64, scope string, deadline int64) *RestrictedManagementCheck {
	if e == nil || e.adaptive == nil || e.routes == nil || e.routes.ctx == nil || e.routes.ctx.Err() != nil ||
		e.routes.lookup == nil || e.platform == nil || !privateManagedLease(e.platform.lease) ||
		!restrictedManagementTag.MatchString(tag) || !restrictedManagementTag.MatchString(detour) || tag == detour ||
		!managedOverlayNamespace(namespace) || nativeEpoch <= 0 || !privateScopeID.MatchString(scope) {
		return nil
	}
	lease := e.platform.lease
	authority := lease.state.Load()
	now := lease.clock()
	if now < 0 || deadline <= now || deadline-now > 30000 || deadline > authority.deadline {
		return nil
	}
	epoch := e.routes.ownerEpoch.Load()
	outbound, ok := e.routes.lookup(tag)
	peer, isPeer := outbound.(restrictedManagementPeer)
	if !ok || !isPeer || reflect.ValueOf(peer).Kind() != reflect.Pointer || reflect.ValueOf(peer).IsNil() || peer.Tag() != tag {
		return nil
	}
	ctx, cancel := context.WithTimeout(e.routes.ctx, time.Duration(deadline-now)*time.Millisecond)
	owner := e.adaptive
	owner.mu.Lock()
	until := owner.modeUntilBootMS
	valid := owner.epoch == uint64(nativeEpoch) && owner.scope == scope && owner.mode == "CELLULAR_RESTRICTED" &&
		deadline <= until && owner.currentLocked() && owner.hub.pool.lease == lease
	if valid {
		// Register under the same lock that changes the grant. Restoring
		// a previous mode or deadline cannot revive an older exchange.
		owner.retireManagementLocked()
		owner.cancelManagement = cancel
		if prev := e.routes.management.Swap(&cancel); prev != nil {
			(*prev)()
		}
	}
	owner.mu.Unlock()
	if !valid {
		cancel()
		return nil
	}
	b := &managementBinding{ctx: ctx, cancel: cancel, routes: e.routes, routeEpoch: epoch, owner: owner, epoch: uint64(nativeEpoch),
		lease: lease, authority: authority, created: now, deadline: deadline, modeUntil: until, scope: scope, tag: tag, namespace: namespace, detour: detour, peer: peer}
	if !b.live() {
		cancel()
		return nil
	}
	return &RestrictedManagementCheck{binding: b}
}

// Neither cancellation path waits for the peer, nor does it acquire
// another owner lock. Only the latest bounded exchange can be active.
func (o *privateAdaptiveOwner) retireManagementLocked() {
	if o.cancelManagement != nil {
		o.cancelManagement()
		o.cancelManagement = nil
	}
}

func (r *routeRunner) retireManagement() {
	if c := r.trial.Load(); c != nil {
		c.Cancel()
	}
	if cancel := r.management.Swap(nil); cancel != nil {
		(*cancel)()
	}
}

func (b *managementBinding) live() bool {
	if b.ctx.Err() != nil || b.routes.ownerEpoch.Load() != b.routeEpoch || b.lease.state.Load() != b.authority {
		return false
	}
	out, ok := b.routes.lookup(b.tag)
	if !ok || reflect.ValueOf(out) != reflect.ValueOf(b.peer) {
		return false
	}
	o := b.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	if b.epoch != o.epoch || b.scope != o.scope || o.mode != "CELLULAR_RESTRICTED" ||
		b.modeUntil != o.modeUntilBootMS || !o.currentLocked() {
		return false
	}
	now := b.lease.clock()
	return now >= b.created && now < b.deadline && b.lease.state.Load() == b.authority &&
		b.routes.ownerEpoch.Load() == b.routeEpoch && b.ctx.Err() == nil
}

// Probe executes one bounded TLS control exchange. Call from the host worker,
// never from the host lifecycle thread. Cancellation never waits for the SDK.
func (c *RestrictedManagementCheck) Probe() bool {
	if c == nil || c.binding == nil {
		return false
	}
	b := c.binding
	if !b.state.CompareAndSwap(managementReady, managementRunning) {
		return false
	}
	if b.live() {
		b.observed = b.peer.ProbeRestrictedManagement(b.ctx, b.namespace, b.detour)
		if b.observed != nil && b.live() && b.state.CompareAndSwap(managementRunning, managementObserved) {
			return true
		}
	}
	c.Cancel()
	return false
}

// Consume is terminal even if freshness or the current TCP leaf check fails.
func (c *RestrictedManagementCheck) Consume() bool {
	if c == nil || c.binding == nil {
		return false
	}
	b := c.binding
	if !b.state.CompareAndSwap(managementObserved, managementConsuming) {
		return false
	}
	defer c.Cancel()
	return b.live() && b.peer.ConsumeRestrictedManagement(b.observed, b.namespace, b.detour) && b.live() &&
		b.state.CompareAndSwap(managementConsuming, managementRetired)
}

func (c *RestrictedManagementCheck) Cancel() {
	if c != nil && c.binding != nil {
		c.binding.state.Store(managementRetired)
		c.binding.cancel()
	}
}
