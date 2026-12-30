// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

// TrialServiceCheck belongs to one started runtime. A managed baseline
// checks an isolated candidate path. A temporary host checks its own fixed
// outbound once. The two capabilities cannot be interchanged.
// The host must bind target and hash to its own permit and bootstrap.
type TrialServiceCheck struct {
	routes                     *routeRunner
	router                     adapter.Router
	running                    *runningTrialRoute
	lease                      *leaseGuard
	authority                  *leaseState
	epoch                      uint64
	created, deadline          int64
	target, hash               string
	ctx                        context.Context
	cancel                     context.CancelFunc
	used, retired, closeFailed atomic.Bool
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
	return e.newTrialServiceCheck(target, candidateHash, deadline, false)
}
func (e *Runtime) newTrialServiceCheck(target, candidateHash string, deadline int64, running bool) *TrialServiceCheck {
	if e == nil || e.box == nil || e.routes == nil || e.platform == nil || e.adaptive != nil ||
		e.routeGroups != nil || e.platform.lease == nil || !privateScopeID.MatchString(candidateHash) {
		return nil
	}
	if _, err := trialServiceURL(target); err != nil {
		return nil
	}
	lease := e.platform.lease
	r := e.routes
	r.mu.Lock()
	defer r.mu.Unlock()
	var bound *runningTrialRoute
	if running {
		bound = e.runningTrial
		if !lease.trial || r.trialReady || !lease.allowed() || bound == nil || bound.spent ||
			bound.hash != candidateHash || bound.authority != lease.state.Load() || bound.epoch != r.ownerEpoch.Load() ||
			bound.outbound == nil || bound.outbound != e.registeredTrialOutboundLocked() {
			return nil
		}
	} else if lease.trial || !r.trialReady || e.runningTrial != nil || !privateManagedLease(lease) {
		return nil
	}
	authority := lease.state.Load()
	now := lease.clock()
	if r.ctx == nil || r.ctx.Err() != nil || r.trial.Load() != nil || r.busy || r.assigned != nil ||
		authority == nil || authority.expired || now < 0 || deadline <= now || deadline > authority.deadline || deadline-now > 20_000 {
		return nil
	}
	ctx, cancel := context.WithTimeout(r.ctx, time.Duration(deadline-now)*time.Millisecond)
	ctx = context.WithValue(ctx, privateAdaptiveWorkDeadlineKey{}, deadline)
	c := &TrialServiceCheck{routes: r, router: e.box.Router(), lease: lease, authority: authority,
		running: bound, epoch: r.ownerEpoch.Load(), created: now, deadline: deadline, target: target, hash: candidateHash,
		ctx: ctx, cancel: cancel}
	// Reserve on creation. A later caller cannot race in between returning
	// the handle and starting the isolated worker. Also retire abandoned
	// handles on timeout or owner death before the first exchange.
	if !r.trial.CompareAndSwap(nil, c) {
		cancel()
		return nil
	}
	if bound != nil {
		bound.spent = true
	}
	context.AfterFunc(ctx, c.Cancel)
	if !c.current() {
		c.Cancel()
		return nil
	}
	return c
}

func (c *TrialServiceCheck) current() bool {
	if c.running != nil && (c.running.epoch != c.epoch || c.running.authority != c.authority || !c.lease.allowed()) {
		return false
	}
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
	return r.trialReady == (c.running == nil) && !r.busy && r.assigned == nil && c.current()
}

// Exchange returns untrusted descriptor bytes only after both the socket
// and every temporary adapter have retired. Run on a bounded worker.
func (c *TrialServiceCheck) Exchange(candidate []byte) []byte {
	return c.exchange(candidate, nil)
}

// Tests use a private loopback CA. There is deliberately no CA argument on
// the bridge, no alternate transport and no attempt on another route.
func (c *TrialServiceCheck) exchange(candidate []byte, roots *x509.CertPool) []byte {
	return c.exchangeOn(candidate, roots, false)
}
func (c *TrialServiceCheck) exchangeOn(candidate []byte, roots *x509.CertPool, running bool) (body []byte) {
	if c == nil || c.cancel == nil || !c.used.CompareAndSwap(false, true) {
		return nil
	}
	defer c.cancel()
	if running != (c.running != nil) || !c.acquire() {
		c.release()
		return nil
	}
	var pool *privatePathPool
	defer func() {
		clean := recover() == nil && !c.closeFailed.Load()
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
	if running {
		return c.exchangeHTTPS(roots, c.running.outbound.DialContext)
	}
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
	return c.exchangeHTTPS(roots, func(ctx context.Context, network string, to M.Socksaddr) (net.Conn, error) {
		return path.dialTCP(c.hash, ctx, network, to)
	})
}

func (c *TrialServiceCheck) exchangeHTTPS(roots *x509.CertPool, dial func(context.Context, string, M.Socksaddr) (net.Conn, error)) (body []byte) {
	u, err := trialServiceURL(c.target)
	if err != nil {
		return nil
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if !c.current() {
		return nil
	}
	conn, err := dial(c.ctx, "tcp", M.ParseSocksaddr(net.JoinHostPort(u.Hostname(), port)))
	if err != nil && conn != nil {
		_ = conn.Close()
	}
	if err != nil || conn == nil {
		return nil
	}
	// Some proxy streams do not implement socket deadlines. Cancellation
	// always closes the same leased flow, including a stalled TLS handshake.
	closeConn := trialCloseOnce(conn.Close)
	stop := context.AfterFunc(c.ctx, func() { _ = closeConn() })
	defer func() {
		stopped := stop()
		if closeConn() != nil {
			c.closeFailed.Store(true)
		}
		if c.closeFailed.Load() || !stopped || !c.current() {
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

// Cancellation and normal retirement join the same Close. A second
// Close on some transports can return before the first one has finished.
func trialCloseOnce(closeSocket func() error) func() error {
	return sync.OnceValue(func() (err error) {
		defer func() {
			if recover() != nil {
				err = errPrivatePath
			}
		}()
		return closeSocket()
	})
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
