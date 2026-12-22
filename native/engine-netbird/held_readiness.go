// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"net"
	"reflect"
	"sync/atomic"
)

// Called with d.mu held. A path hold is an explicit local launch mode, not
// a fallback for a failed SDK. It never authorizes a different detour or
// management server. Identity ownership is checked again at consumption.
func (d *Deferred) heldPathLocked(namespace, origin, detour string) controlIdentity {
	opts := d.options
	if !opts.HoldForPath || d.current == nil || d.ctx == nil || d.ctx.Err() != nil || d.reportUpdates != 0 ||
		opts.ConnectionMode != "vless" || detour == "" || opts.Detour != detour || opts.ManagementURL != origin ||
		namespace == "" || opts.ManagedNamespace != namespace || opts.SetupKey != "" ||
		opts.CredentialPending || opts.RecoverExisting {
		return controlIdentity{}
	}
	identity, ok := d.heldIdentityLocked(namespace)
	if !ok || identity.namespace != namespace || !managedDigest(identity.evidence) ||
		identity.evidence != opts.HoldIdentityEvidence ||
		identity.client != reflect.ValueOf(d.current) {
		return controlIdentity{}
	}
	return identity
}

// The held peer has no SDK underlay. Dispatch to the exact observed leaf,
// only after rechecking ownership and selection at the actual dial boundary.
type heldManagementDialer struct {
	deferred *Deferred
	proof    *restrictedReadiness
	leaf     singDialer
	taken    atomic.Bool
}

func (h *heldManagementDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	_, target, ok := managementProbeTarget(h.proof.origin)
	if !ok || network != "tcp" || address != target || !h.taken.CompareAndSwap(false, true) ||
		ctx.Err() != nil || !h.proof.current(h.deferred, h.proof.detour) || ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	return h.leaf.DialContext(ctx, network, address)
}
