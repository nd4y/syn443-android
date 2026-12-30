// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"crypto/x509"
	"encoding/json"
	"reflect"

	"github.com/sagernet/sing-box/adapter"
)

// Set once by NewTrialRuntime from the same internal rendering used by the
// SDK. No per-request tag, candidate bytes or alternative dialer is accepted.
// All mutations are under routes.mu. The outbound and authority are immutable
// from the first successful bind until the process exits.
type runningTrialRoute struct {
	hash, final string
	outbound    adapter.Outbound
	authority   *leaseState
	epoch       uint64
	spent       bool
}

func renderedTrialRoute(config []byte, hash string) *runningTrialRoute {
	var signed struct {
		Route struct {
			Final string `json:"final"`
		} `json:"route"`
	}
	if !privateScopeID.MatchString(hash) || json.Unmarshal(config, &signed) != nil ||
		!privateHopID.MatchString(signed.Route.Final) || signed.Route.Final == "direct" {
		return nil
	}
	return &runningTrialRoute{hash: hash, final: signed.Route.Final}
}

// Resolve the signed tag AND the SDK default. Two adapters with the same
// tag in separate runtimes cannot stand in for one another.
func (e *Runtime) registeredTrialOutboundLocked() adapter.Outbound {
	b := e.runningTrial
	r := e.routes
	if b == nil || e.box == nil || r.lookup == nil || b.final == "direct" || !privateHopID.MatchString(b.final) {
		return nil
	}
	registered, found := r.lookup(b.final)
	if !found || registered == nil {
		return nil
	}
	obj := reflect.ValueOf(registered)
	if obj.Kind() != reflect.Pointer || obj.IsNil() || registered != e.box.Outbound().Default() || registered.Tag() != b.final {
		return nil
	}
	switch registered.Type() {
	case "http", "socks", "ssh", "vless":
		return registered
	default:
		return nil
	}
}

func (e *Runtime) bindRunningTrialLocked() bool {
	r, b := e.routes, e.runningTrial
	if b == nil || !privateScopeID.MatchString(b.hash) || b.outbound != nil || b.spent ||
		e.platform == nil || e.trialBase || e.adaptive != nil || e.routeGroups != nil ||
		r == nil || r.trialReady || r.ctx == nil || r.ctx.Err() != nil || r.trial.Load() != nil ||
		r.busy || r.assigned != nil || r.ownerEpoch.Load() != 0 {
		return false
	}
	lease := e.platform.lease
	if lease == nil || !lease.trial || !lease.allowed() {
		return false
	}
	authority := lease.state.Load()
	outbound := e.registeredTrialOutboundLocked()
	if outbound == nil || r.ownerEpoch.Load() != 0 || r.ctx.Err() != nil || !lease.allowed() || lease.state.Load() != authority {
		return false
	}
	b.outbound, b.authority, b.epoch = outbound, authority, 0
	return true
}

// NewRunningTrialCheck is the one post-start proof for a temporary host.
// A cancelled, expired or unsuccessful reservation is never reissued.
func (e *Runtime) NewRunningTrialCheck(target, candidateHash string, deadline int64) *TrialServiceCheck {
	return e.newTrialServiceCheck(target, candidateHash, deadline, true)
}

// ExchangeRunning uses only the live registered trial outbound. The bridge
// does not accept a replacement candidate or a trust root.
func (c *TrialServiceCheck) ExchangeRunning() []byte {
	return c.exchangeRunning(nil)
}

func (c *TrialServiceCheck) exchangeRunning(roots *x509.CertPool) []byte {
	return c.exchangeOn(nil, roots, true)
}
