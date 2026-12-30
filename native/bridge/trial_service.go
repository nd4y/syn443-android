// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

// TrialServiceCheck belongs to one started static managed runtime. It can
// perform exactly one anonymous exchange on a private candidate path. It
// cannot install policy, use the active default route or verify signatures.
// The host must bind target and hash to its own permit and bootstrap.
type TrialServiceCheck struct {
	routes            *routeRunner
	router            adapter.Router
	lease             *leaseGuard
	authority         *leaseState
	epoch             uint64
	created, deadline int64
	target, hash      string
	ctx               context.Context
	cancel            context.CancelFunc
	used, retired     atomic.Bool
}

func (*TrialServiceCheck) String() string     { return "TrialServiceCheck([redacted])" }
func (c *TrialServiceCheck) GoString() string { return c.String() }

// A named first hop uses the runtime's resolver. Do not silently substitute
// a baseline resolver for one selected by the candidate.
func trialServiceBaseline(config []byte) bool {
	budget := 65536
	value, ok := readPrivateAdaptiveJSON(config, &budget, privateAdaptiveJSONLimits{rootMembers: 16, arrayItems: 256, maxBytes: 524288})
	root, object := value.(map[string]any)
	if !ok || !object || !privateCatalogueFields(root, "inbounds outbounds route dns log") {
		return false
	}
	encoded, err := json.Marshal(root["dns"])
	return err == nil && string(encoded) == trialServiceDNS
}

func (e *Runtime) NewTrialServiceCheck(target, candidateHash string, deadline int64) *TrialServiceCheck {
	if e == nil || e.box == nil || e.routes == nil || e.platform == nil || e.adaptive != nil ||
		e.routeGroups != nil || !privateManagedLease(e.platform.lease) || !privateScopeID.MatchString(candidateHash) {
		return nil
	}
	if _, err := trialServiceURL(target); err != nil {
		return nil
	}
	lease := e.platform.lease
	r := e.routes
	r.mu.Lock()
	defer r.mu.Unlock()
	authority := lease.state.Load()
	now := lease.clock()
	if !r.trialReady || r.ctx == nil || r.ctx.Err() != nil || r.trial.Load() != nil || r.busy || r.assigned != nil ||
		authority == nil || authority.expired || now < 0 || deadline <= now || deadline > authority.deadline || deadline-now > 20_000 {
		return nil
	}
	ctx, cancel := context.WithTimeout(r.ctx, time.Duration(deadline-now)*time.Millisecond)
	ctx = context.WithValue(ctx, privateAdaptiveWorkDeadlineKey{}, deadline)
	c := &TrialServiceCheck{routes: r, router: e.box.Router(), lease: lease, authority: authority,
		epoch: r.ownerEpoch.Load(), created: now, deadline: deadline, target: target, hash: candidateHash,
		ctx: ctx, cancel: cancel}
	// Reserve on creation. A later caller cannot race in between returning
	// the handle and starting the isolated worker. Also retire abandoned
	// handles on timeout or owner death before the first exchange.
	if !r.trial.CompareAndSwap(nil, c) {
		cancel()
		return nil
	}
	context.AfterFunc(ctx, c.Cancel)
	if !c.current() {
		c.Cancel()
		return nil
	}
	return c
}

func (c *TrialServiceCheck) current() bool {
	if c.ctx.Err() != nil || c.routes.trial.Load() != c || c.routes.ownerEpoch.Load() != c.epoch || c.lease.state.Load() != c.authority {
		return false
	}
	now := c.lease.clock()
	until, ok := c.ctx.Deadline()
	return now >= c.created && now < c.deadline && ok && time.Now().Before(until)
}

func (c *TrialServiceCheck) acquire() bool {
	r := c.routes
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.trialReady && !r.busy && r.assigned == nil && c.current()
}

// Exchange returns untrusted descriptor bytes only after both the socket
// and every temporary adapter have retired. Run on a bounded worker.
func (c *TrialServiceCheck) Exchange(candidate []byte) []byte {
	return c.exchange(candidate, nil)
}

// Tests use a private loopback CA. There is deliberately no CA argument on
// the bridge, no alternate transport and no attempt on another route.
func (c *TrialServiceCheck) exchange(candidate []byte, roots *x509.CertPool) (body []byte) {
	if c == nil || c.cancel == nil || !c.used.CompareAndSwap(false, true) {
		return nil
	}
	defer c.cancel()
	if !c.acquire() {
		c.release()
		return nil
	}
	var pool *privatePathPool
	defer func() {
		clean := recover() == nil
		if pool != nil {
			clean = retireTrialPool(pool) && clean
		}
		fresh := clean && c.current()
		if !clean || !c.release() {
			fresh = false
		}
		if !fresh {
			clear(body)
			body = nil
		}
	}()
	profiles, hops, err := trialServiceRoute(candidate, c.hash)
	defer clearTrialProfiles(profiles)
	if err != nil || !c.current() {
		return nil
	}
	catalogue, err := newPrivatePathCatalogue(c.ctx, c.router, profiles)
	if err != nil {
		return nil
	}
	defer clearTrialProfiles(catalogue.profiles)
	if !c.current() {
		return nil
	}
	pool, err = newPrivatePathPool(catalogue.ctx, c.hash, 128, c.lease)
	if err != nil || !c.current() {
		return nil
	}
	pool.modeUntilBootMS.Store(c.deadline)
	path, err := pool.prepareWithContext(c.ctx, c.hash, hops, catalogue.create)
	if err != nil {
		return nil
	}
	defer path.Close()
	if !c.current() {
		return nil
	}
	u, err := trialServiceURL(c.target)
	if err != nil {
		return nil
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	conn, err := path.dialTCP(c.hash, c.ctx, "tcp", M.ParseSocksaddr(net.JoinHostPort(u.Hostname(), port)))
	if err != nil || conn == nil {
		return nil
	}
	// Some proxy streams do not implement socket deadlines. Cancellation
	// always closes the same leased flow, including a stalled TLS handshake.
	stop := context.AfterFunc(c.ctx, func() { _ = conn.Close() })
	defer func() {
		stopped := stop()
		if conn.Close() != nil || !stopped || !c.current() {
			clear(body)
			body = nil
		}
	}()
	until, _ := c.ctx.Deadline()
	_ = conn.SetDeadline(until)
	if !c.current() {
		return nil
	}
	// Go monotonic time can pause across suspend. Check CLOCK_BOOTTIME
	// and the exact lease identity on every TLS record, including the GET.
	securePath := &authorizedRouteConn{Conn: conn, allowed: c.current}
	reply, err := trialServiceHTTPS(c.ctx, securePath, c.target, roots)
	if err != nil {
		clear(reply)
		return nil
	}
	return reply
}

func clearTrialProfiles(profiles map[string]json.RawMessage) {
	for _, raw := range profiles {
		clear(raw)
	}
}

func retireTrialPool(p *privatePathPool) bool {
	p.Close()
	// Cancellation can arrive before Close reaches the retirement worker.
	// A stuck or failed close retains its reservation and prevents reuse.
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case <-p.workerExited:
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.closed && !p.building && !p.probing && p.used == 0 && len(p.entries) == 0 && p.holds == 0 && p.operations == 0
	case <-timer.C:
		return false
	}
}

func (c *TrialServiceCheck) release() bool {
	if !c.routes.trial.CompareAndSwap(c, nil) {
		return false
	}
	c.retired.Store(true)
	return true
}

// Cancel never waits for a socket or constructor. A blocked worker cannot
// be replaced until its owning host has been retired.
func (c *TrialServiceCheck) Cancel() {
	if c != nil && c.cancel != nil {
		unstarted := c.used.CompareAndSwap(false, true)
		c.cancel()
		if unstarted {
			c.release()
		}
	}
}
func (c *TrialServiceCheck) Retired() bool { return c != nil && c.retired.Load() }
