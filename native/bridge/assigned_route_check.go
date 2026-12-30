package bridge

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"math"
	"sync/atomic"
)

const assignedRouteMaxMillis int64 = 30_000

type assignedRouteKey struct{}

type assignedRouteReport struct {
	Request          string                `json:"request"`
	State            string                `json:"state"`
	SampledElapsedMS int64                 `json:"sampledElapsedMs,omitempty"`
	CheckPlan        *routeCheckPlanReport `json:"checkPlan,omitempty"`
}

// AssignedRouteCheck owns one native attempt, not permission to run a remote
// command. The future host must authorize the exact policy/session/foreground
// owner before Start and call Cancel when that authority ends. This object
// cannot start an engine, replace a profile, or supply endpoints or leaf checks.
// Its immutable runtime generation and BOOTTIME deadline cannot be renewed.
type AssignedRouteCheck struct {
	runner   *routeRunner
	plan     routePlan
	epoch    uint64
	created  int64
	deadline int64
	attempt  atomic.Bool
	revoked  atomic.Bool
	report   assignedRouteReport // guarded by runner.mu
}

// NewAssignedRouteCheck captures one whole, already approved, static profile.
// No Android entry point is wired to this seam. Policy revision, login, local
// consent and foreground authority remain separate mandatory host checks.
func (e *Runtime) NewAssignedRouteCheck(outbound, profileID string, profileRevision, deadline int64) *AssignedRouteCheck {
	if e == nil || e.routes == nil || e.adaptive != nil {
		return nil
	}
	return e.routes.newAssignedRouteCheck(outbound, profileID, profileRevision, deadline)
}

func (r *routeRunner) newAssignedRouteCheck(outbound, profileID string, profileRevision, deadline int64) *AssignedRouteCheck {
	if len(outbound) < 1 || len(outbound) > 64 || len(profileID) < 1 || len(profileID) > 64 || profileRevision <= 0 {
		return nil
	}
	now := bootMillis()
	if now < 0 || now > math.MaxInt64-assignedRouteMaxMillis || deadline <= now || deadline > now+assignedRouteMaxMillis {
		return nil
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil || r.limit == nil || !r.allowed() || r.selectionGroup != "" || len(r.selectors) != 0 {
		return nil
	}
	for _, node := range r.nodes {
		if node.Kind == privateAdaptiveOutboundType {
			return nil
		}
	}
	plan, found := r.profilePlans[outbound]
	if !found || plan.Profile == nil || plan.Profile.ID != profileID || plan.Profile.Revision != profileRevision || len(r.v2ConcretePath(outbound)) == 0 {
		return nil
	}
	owned, err := newRouteCheckProgram(nil, plan.Profile)
	if err != nil {
		return nil
	}
	plan.Profile = owned.profile
	return &AssignedRouteCheck{runner: r, plan: plan, epoch: r.ownerEpoch.Load(), created: now, deadline: deadline,
		report: assignedRouteReport{Request: hex.EncodeToString(nonce[:]), State: "ready"}}
}

func (a *AssignedRouteCheck) current() bool {
	if a == nil || a.runner == nil || a.revoked.Load() {
		return false
	}
	now := bootMillis()
	if a.runner.ctx.Err() != nil || a.runner.ownerEpoch.Load() != a.epoch || now < a.created || now >= a.deadline || !a.runner.allowed() {
		a.revoked.Store(true)
		return false
	}
	return true
}

// Start consumes this handle even when the shared runner is busy. An admitted
// owner never queues a second attempt or retries after a cancellation.
func (a *AssignedRouteCheck) Start() bool {
	if a == nil || a.runner == nil || !a.attempt.CompareAndSwap(false, true) {
		return false
	}
	if a.runner.startPlans(routeRequest{Request: a.report.Request, Routes: []routePlan{a.plan}}, a) {
		return true
	}
	a.runner.mu.Lock()
	defer a.runner.mu.Unlock()
	if !a.current() {
		a.clearLocked("cancelled")
	} else {
		a.clearLocked("unavailable")
	}
	return false
}

func (a *AssignedRouteCheck) clearLocked(state string) {
	a.report.State = state
	a.report.SampledElapsedMS = 0
	a.report.CheckPlan = nil
}

// Cancel revokes this handle before taking the runner lock. A late owner cannot
// cancel another attempt, clear ordinary health, or release a blocked worker's
// slot. Global engine stop/network invalidation still cancel every kind of work.
func (a *AssignedRouteCheck) Cancel() {
	if a == nil || a.runner == nil {
		return
	}
	a.revoked.Store(true)
	r := a.runner
	r.mu.Lock()
	defer r.mu.Unlock()
	a.clearLocked("cancelled")
	if r.assigned == a && r.cancel != nil {
		r.cancel()
	}
}

// Status is passive and request-specific. It exports only the existing bounded
// profile projection, never an ordinary route receipt, path, target or selector
// proof. Expired or replaced owners cannot read a historical success as current.
func (a *AssignedRouteCheck) Status() string {
	if a == nil || a.runner == nil {
		return `{"state":"unavailable"}`
	}
	a.runner.mu.Lock()
	defer a.runner.mu.Unlock()
	if !a.current() {
		a.clearLocked("cancelled")
		if a.runner.assigned == a && a.runner.cancel != nil {
			a.runner.cancel()
		}
	}
	raw, _ := json.Marshal(a.report)
	return string(raw)
}

func (r *routeRunner) cancelOrdinary() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.assigned == nil && r.trial.Load() == nil {
		r.stopLocked()
	}
}
