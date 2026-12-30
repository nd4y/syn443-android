package bridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	boxdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/protocol/group"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	netbird "io.syn443/engine-netbird"
)

type routeCheck struct {
	Method             string `json:"method"`
	Target             string `json:"target"`
	ExpectedIP         string `json:"expected_ip,omitempty"`
	ExpectedExitClass  string `json:"expected_exit_class,omitempty"`
	HTTPMethod         string `json:"http_method,omitempty"`
	ExpectedStatus     int    `json:"expected_status,omitempty"`
	ExpectedBodySHA256 string `json:"expected_body_sha256,omitempty"`
}
type routePlan struct {
	ID       string             `json:"id"`
	Outbound string             `json:"outbound"`
	Checks   []routeCheck       `json:"checks"`
	Profile  *routeCheckProfile `json:"profile,omitempty"`
}
type routeRequest struct {
	Request string      `json:"request"`
	Routes  []routePlan `json:"routes"`
}
type routeSelectionPlan struct {
	Selector string      `json:"selector"`
	Paths    []routePlan `json:"paths"`
}
type routeResult struct {
	ID               string             `json:"id"`
	Complete         bool               `json:"complete"`
	OK               bool               `json:"ok"`
	Code             string             `json:"code"`
	Cause            string             `json:"cause,omitempty"`
	ElapsedMS        int64              `json:"elapsedMs"`
	SampledElapsedMS int64              `json:"sampledElapsedMs"`
	Path             []string           `json:"path"`
	AttemptedChecks  int                `json:"attemptedChecks,omitempty"`
	AdaptiveDial     *routeAdaptiveDial `json:"adaptiveDial,omitempty"`
	outbound         string
	selectionProof   bool
	CheckPlan        *routeCheckPlanReport `json:"checkPlan,omitempty"`
}
type routeNode struct{ ID, Detour, Kind string }
type routeReport struct {
	Request string        `json:"request"`
	Running bool          `json:"running"`
	Results []routeResult `json:"results"`
}

type routeRunner struct {
	mu             sync.Mutex
	ctx            context.Context
	lookup         func(string) (adapter.Outbound, bool)
	cancel         context.CancelFunc
	serial         uint64
	busy           bool
	assigned       *AssignedRouteCheck
	ownerEpoch     atomic.Uint64
	management     atomic.Pointer[context.CancelFunc]
	trial          atomic.Pointer[TrialServiceCheck]
	trialReady     bool
	report         routeReport
	exits          routeProbeExits
	nodes          map[string]routeNode       // Immutable once a runtime starts.
	selectors      map[string]map[string]bool // Membership of noninterrupting selectors.
	selectionGroup string
	selectionPlans map[string]routePlan // Immutable approved checks, indexed by concrete member.
	profilePlans   map[string]routePlan // V2 metadata owned before SDK construction.
	selectionUsed  bool
	restore        map[string]string
	limit          func() time.Duration
}

// Keep the historical path (even a partial prefix) for ordinary reporting.
// Only a fully resolved, fixed path can attribute a sequential NetBird check.
func (r *routeRunner) path(tag string, expectedChoices map[string]string) ([]string, bool) {
	path := []string{}
	seen := map[string]bool{}
	fixed := true
	for tag != "" && !seen[tag] && len(path) < 64 {
		seen[tag] = true
		node, ok := r.nodes[tag]
		if !ok {
			break
		}
		path = append(path, node.ID)
		outbound, ok := r.lookup(tag)
		if !ok {
			break
		}
		fixed = fixed && node.ID != "" && node.Kind != "" && outbound != nil && node.Kind != "selector" && node.Kind != "urltest"
		next := node.Detour
		if selected, ok := outbound.(interface{ Now() string }); ok {
			fixed = false
			next = selected.Now()
		}
		if expectedChoices != nil && (node.Kind == "selector" || node.Kind == "urltest") {
			expectedChoices[tag] = next
		}
		tag = next
	}
	return path, fixed && tag == "" && len(path) > 0
}

// One check may dial through nested groups. Record only the groups in its
// sampled path. A competing observation for the same group makes it ambiguous.
type routeChoiceWitness struct {
	mu       sync.Mutex
	expected map[string]string
	observed map[string]bool
	changed  bool
}

func (w *routeChoiceWitness) observe(groupTag, memberTag string) {
	expected, owned := w.expected[groupTag]
	if !owned {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if memberTag == "" || memberTag != expected {
		w.changed = true
		return
	}
	w.observed[groupTag] = true
}

func (w *routeChoiceWitness) status() (complete, changed bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.expected) == len(w.observed), w.changed
}

func newRouteRunner(ctx context.Context, lookup func(string) (adapter.Outbound, bool)) *routeRunner {
	return &routeRunner{ctx: ctx, lookup: lookup, report: routeReport{Results: []routeResult{}}}
}

// Called before starting a runtime. A diagnostic request cannot set these checks.
func (r *routeRunner) configureSelection(raw string) bool {
	if raw == "" {
		return true
	}
	if len(raw) > 32768 {
		return false
	}
	var selection routeSelectionPlan
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&selection) != nil || decoder.Decode(new(any)) != io.EOF {
		return false
	}
	members := r.selectors[selection.Selector]
	if len(members) < 2 || len(members) > 8 || len(selection.Paths) != len(members) ||
		!validRouteRequest(routeRequest{Request: "approved", Routes: selection.Paths}) {
		return false
	}
	approved := make(map[string]routePlan, len(members))
	for _, path := range selection.Paths {
		// V2 selector failover needs a separately pinned selector generation.
		// A changing selector can never assemble a profile from mixed paths.
		if path.Profile != nil || (&routeCheckProgram{checks: path.Checks}).statusAloneCanPass() ||
			!r.exits.permits(path.Outbound, path.Checks, nil) {
			return false
		}
		if !members[path.Outbound] || path.ID != r.nodes[path.Outbound].ID || len(r.fixedPath(path.Outbound)) == 0 {
			return false
		}
		if _, duplicate := approved[path.Outbound]; duplicate {
			return false
		}
		approved[path.Outbound] = path
	}
	r.selectionGroup, r.selectionPlans = selection.Selector, approved
	return true
}

func (r *routeRunner) snapshot() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	report := r.report
	hasAdaptive := slices.ContainsFunc(report.Results, func(row routeResult) bool { return row.AdaptiveDial != nil })
	if hasAdaptive {
		report.Results = slices.Clone(report.Results)
		for i, row := range report.Results {
			if row.AdaptiveDial != nil {
				if !r.currentAdaptiveDial(row) {
					r.report.Results[i].AdaptiveDial = nil
					report.Results[i].AdaptiveDial = nil
				} else if report.Running {
					report.Results[i].AdaptiveDial = nil
				}
			}
		}
	}
	if slices.ContainsFunc(report.Results, func(row routeResult) bool { return row.AttemptedChecks > 0 }) &&
		(report.Running || r.ctx == nil || r.ctx.Err() != nil || !r.allowed()) {
		report.Results = slices.Clone(report.Results)
		for i := range report.Results {
			report.Results[i].AttemptedChecks = 0
		}
	}
	b, _ := json.Marshal(report)
	// Never push an existing Android snapshot past its wire limit for
	// optional attribution. Preserve the original report in its entirety.
	if hasAdaptive && len(b) > 16_384 {
		for i := range report.Results {
			report.Results[i].AdaptiveDial = nil
		}
		b, _ = json.Marshal(report)
	}
	return string(b)
}

// retire closes admission and revokes existing work in the same critical
// section. Keep this frame distinct from a lease change for stop diagnostics.
func (r *routeRunner) retire() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.trialReady = false
	r.stopLocked()
}

func (r *routeRunner) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
}
func (r *routeRunner) stopLocked() {
	r.ownerEpoch.Add(1)
	r.retireManagement()
	if r.assigned != nil {
		r.assigned.revoked.Store(true)
		r.assigned.clearLocked("cancelled")
	}
	if r.cancel != nil {
		r.cancel()
		r.cancel = nil
	}
	r.serial++
	r.selectionUsed = false
	r.report = routeReport{Results: []routeResult{}}
}

type routeSelector interface {
	Now() string
	SelectOutbound(string) bool
}

func (r *routeRunner) networkChanged() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
	for group, previous := range r.restore {
		outbound, ok := r.lookup(group)
		if !ok || !r.selectors[group][previous] {
			continue
		}
		if selector, ok := outbound.(routeSelector); ok {
			selector.SelectOutbound(previous)
		}
	}
	r.restore = nil
}

// The check must cover one concrete end-to-end path, not a group whose
// selected member can change between evidence and selection.
func (r *routeRunner) fixedPath(tag string) []string {
	path := []string{}
	seen := map[string]bool{}
	for tag != "" {
		node, ok := r.nodes[tag]
		if !ok || seen[tag] || len(path) == 4 {
			return nil
		}
		switch node.Kind {
		case "http", "socks", "vless", "ssh":
		default:
			return nil
		}
		seen[tag] = true
		path = append(path, node.ID)
		tag = node.Detour
	}
	return path
}

// V2 ordinary checks permit owned direct only as a terminal. Keep the legacy
// selection-proof filter above unchanged; selectors/overlay are not pinned here.
func (r *routeRunner) v2ConcretePath(tag string) []string {
	path, seen := []string{}, map[string]bool{}
	for tag != "" {
		node, ok := r.nodes[tag]
		if !ok || seen[tag] || len(path) == 4 {
			return nil
		}
		switch node.Kind {
		case "http", "socks", "vless", "ssh":
		case "direct":
			if node.Detour != "" {
				return nil
			}
		default:
			return nil
		}
		seen[tag] = true
		path = append(path, node.ID)
		tag = node.Detour
	}
	return path
}

func (r *routeRunner) selectVerified(request, checkID, group, previous, candidate string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if request == "" || request != r.report.Request || r.busy || r.selectionUsed ||
		r.ctx.Err() != nil || !r.allowed() || group != r.selectionGroup || candidate == previous ||
		!r.selectors[group][candidate] || !r.selectors[group][previous] {
		return false
	}
	path := r.fixedPath(candidate)
	if len(path) == 0 {
		return false
	}
	var verified bool
	now := bootMillis()
	for _, result := range r.report.Results {
		if result.ID == checkID && result.outbound == candidate && result.selectionProof && result.OK && result.Complete &&
			now != math.MaxInt64 && result.SampledElapsedMS > 0 && result.SampledElapsedMS <= now &&
			now-result.SampledElapsedMS < 15_000 && strings.Join(result.Path, "/") == strings.Join(path, "/") {
			verified = true
			break
		}
	}
	if !verified {
		return false
	}
	outbound, ok := r.lookup(group)
	if !ok {
		return false
	}
	selector, ok := outbound.(routeSelector)
	if !ok || selector.Now() != previous || !r.allowed() || !selector.SelectOutbound(candidate) {
		return false
	}
	r.selectionUsed = true
	if r.restore == nil {
		r.restore = map[string]string{}
	}
	if _, restored := r.restore[group]; !restored {
		r.restore[group] = previous
	}
	return true
}
func validRouteRequest(q routeRequest) bool {
	if len(q.Request) < 1 || len(q.Request) > 80 || len(q.Routes) < 1 || len(q.Routes) > 64 {
		return false
	}
	seen := map[string]bool{}
	count := 0
	for _, p := range q.Routes {
		if len(p.ID) < 1 || len(p.ID) > 24 || seen[p.ID] || len(p.Outbound) < 1 || len(p.Outbound) > 256 {
			return false
		}
		seen[p.ID] = true
		program, err := newRouteCheckProgram(p.Checks, p.Profile)
		if err != nil {
			return false
		}
		count += program.count() // Every declared leaf, not only visited branches.
	}
	return count <= 64
}

// Use the same signed URI grammar for legacy probes, V2 leaves and direct dispatch.
func routeTargetHost(value string, bracketed bool) bool {
	ip, e := netip.ParseAddr(value)
	if e == nil {
		return ip.Zone() == "" && ip.Is6() == bracketed
	}
	if bracketed || len(value) < 1 || len(value) > 253 || value != strings.ToLower(value) || strings.HasSuffix(value, ".") {
		return false
	}
	labels := strings.Split(value, ".")
	for _, l := range labels {
		if len(l) < 1 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if r != '-' && (r < 'a' || r > 'z') && (r < '0' || r > '9') {
				return false
			}
		}
	}
	// Android URI requires an alphabetic start for the final DNS label
	// of a dotted name. Its IPv4 parser also accepts zero-padded octets.
	if len(labels) == 1 || labels[len(labels)-1][0] >= 'a' {
		return true
	}
	if len(labels) != 4 {
		return false
	}
	for _, label := range labels {
		if _, err := strconv.ParseUint(label, 10, 8); err != nil {
			return false
		}
	}
	return true
}

func validRoutePort(value string) bool {
	n, e := strconv.Atoi(value)
	return e == nil && n > 0 && n <= 65535 && len(value) <= 5 && strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) < 0
}

func routeHTTPSTarget(raw string, rootOnly bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || !routeTargetHost(u.Hostname(), strings.HasPrefix(u.Host, "[")) ||
		strings.HasSuffix(u.Host, ":") || u.Port() != "" && !validRoutePort(u.Port()) {
		return false
	}
	// net/url folds the scheme and escapes invalid path characters on
	// output. Android parses the original signed bytes, so inspect those.
	suffix, ok := strings.CutPrefix(raw, "https://"+u.Host)
	if !ok {
		return false
	}
	if rootOnly {
		return suffix == "" || suffix == "/"
	}
	// validRouteCheck already limits the input to printable ASCII. Java URI
	// permits literal brackets in a query, but not in the path.
	path, query, _ := strings.Cut(suffix, "?")
	if strings.ContainsAny(suffix, "\"#<>\\^`{|}") || strings.ContainsAny(path, "[]") {
		return false
	}
	// Parse checks escapes in the path but leaves the query untouched.
	_, err = url.QueryUnescape(query)
	return err == nil
}

func validRouteCheck(c routeCheck) bool {
	raw := c.Target
	if len(raw) < 1 || len(raw) > 2048 || strings.IndexFunc(raw, func(r rune) bool { return r <= 32 || r > 126 }) >= 0 {
		return false
	}
	if c.Method == "https_status" {
		if (c.HTTPMethod != "GET" && c.HTTPMethod != "HEAD") || c.ExpectedStatus < 200 || c.ExpectedStatus > 599 {
			return false
		}
	} else if c.HTTPMethod != "" || c.ExpectedStatus != 0 {
		return false
	}
	if c.Method == "https_exit_ip" {
		if _, ok := routeExitIP(c.ExpectedIP); !ok {
			return false
		}
	} else if c.ExpectedIP != "" {
		return false
	}
	if c.Method == "https_exit_country" {
		if c.ExpectedExitClass != "RU" && c.ExpectedExitClass != "NON_RU" {
			return false
		}
	} else if c.ExpectedExitClass != "" {
		return false
	}
	if c.Method == "https_body" {
		if !validHTTPSBodyDigest(c.ExpectedBodySHA256) {
			return false
		}
	} else if c.ExpectedBodySHA256 != "" {
		return false
	}
	switch c.Method {
	case "tcp", "ssh_banner":
		h, p, e := net.SplitHostPort(raw)
		return e == nil && routeTargetHost(h, strings.HasPrefix(raw, "[")) && validRoutePort(p)
	case "tls", "https_204", "https_exit_ip", "https_exit_country", "https_status", "https_body":
		return routeHTTPSTarget(raw, c.Method == "https_exit_country")
	default:
		return false
	}
}

func routeExitIP(raw string) (netip.Addr, bool) {
	if len(raw) < 2 || len(raw) > 45 {
		return netip.Addr{}, false
	}
	address, err := netip.ParseAddr(raw)
	return address, err == nil && address.Zone() == "" && !address.Is4In6()
}
func (r *routeRunner) start(raw string) bool {
	if len(raw) > 32768 {
		return false
	}
	var q routeRequest
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF || !validRouteRequest(q) {
		return false
	}
	return r.startPlans(q, nil)
}

// Ordinary checks, assigned checks and anonymous trials share the same slot and drain boundary.
func (r *routeRunner) startPlans(q routeRequest, assigned *AssignedRouteCheck) bool {
	for _, p := range q.Routes {
		if !r.exits.permits(p.Outbound, p.Checks, p.Profile) {
			return false
		}
		if _, ok := r.lookup(p.Outbound); !ok {
			return false
		}
	}
	r.mu.Lock()
	// One batch at a time; a stuck or cancelled dial cannot grow worker count.
	if r.busy || r.trial.Load() != nil || r.ctx.Err() != nil || assigned != nil && !assigned.current() {
		r.mu.Unlock()
		return false
	}
	duration := 30 * time.Second
	if r.limit != nil {
		duration = r.limit()
	}
	if assigned != nil {
		remaining := assigned.deadline - bootMillis()
		if remaining <= 0 || remaining > assignedRouteMaxMillis {
			r.mu.Unlock()
			return false
		}
		duration = min(duration, time.Duration(remaining)*time.Millisecond)
	}
	if duration <= 0 {
		r.mu.Unlock()
		return false
	}
	ctx, cancel := context.WithTimeout(r.ctx, duration)
	startedBoot := bootMillis()
	if startedBoot == math.MaxInt64 {
		cancel()
		r.mu.Unlock()
		return false
	}
	ctx = context.WithValue(ctx, routeDeadlineKey{}, startedBoot+duration.Milliseconds())
	if assigned != nil {
		ctx = context.WithValue(ctx, assignedRouteKey{}, assigned)
	}
	r.cancel = cancel
	r.serial++
	serial := r.serial
	r.busy = true
	r.assigned = assigned
	if assigned == nil {
		r.selectionUsed = false
		r.report = routeReport{Request: q.Request, Running: true, Results: []routeResult{}}
	} else {
		assigned.report.State = "running"
	}
	r.mu.Unlock()
	go func() {
		defer cancel()
		tasks := make(chan routePlan)
		var workers sync.WaitGroup
		for i := 0; i < 2; i++ {
			workers.Add(1)
			go func() {
				defer workers.Done()
				for p := range tasks {
					result := r.runPlan(ctx, p)
					r.mu.Lock()
					if r.serial == serial {
						if assigned == nil {
							r.report.Results = append(r.report.Results, result)
						} else if assigned.current() {
							assigned.report.CheckPlan = result.CheckPlan
							if assigned.report.CheckPlan == nil {
								assigned.report.CheckPlan = assigned.plan.Profile.emptyReport()
							}
							assigned.report.SampledElapsedMS = result.SampledElapsedMS
						}
					}
					r.mu.Unlock()
				}
			}()
		}
		for _, p := range q.Routes {
			select {
			case tasks <- p:
			case <-ctx.Done():
			}
		}
		close(tasks)
		workers.Wait()
		r.mu.Lock()
		r.busy = false
		r.assigned = nil
		if r.serial == serial {
			if assigned == nil {
				r.report.Running = false
				if !routeBudgetCurrent(ctx) {
					for i := range r.report.Results {
						r.report.Results[i].AttemptedChecks = 0
						r.report.Results[i].AdaptiveDial = nil
					}
				}
			} else if assigned.current() && ctx.Err() == nil && assigned.report.CheckPlan != nil {
				assigned.report.State = "completed"
			} else if !assigned.current() || ctx.Err() != nil {
				assigned.clearLocked("cancelled")
			} else {
				assigned.clearLocked("unavailable")
			}
			r.cancel = nil
		}
		r.mu.Unlock()
	}()
	return true
}

type routeDial func(context.Context, string, M.Socksaddr) (net.Conn, error)

func (r *routeRunner) allowed() bool { return r.limit == nil || r.limit() > 0 }

type routeDeadlineKey struct{}

func routeBudgetCurrent(ctx context.Context) bool {
	deadline, present := ctx.Value(routeDeadlineKey{}).(int64)
	assigned, _ := ctx.Value(assignedRouteKey{}).(*AssignedRouteCheck)
	return ctx.Err() == nil && (!present || bootMillis() < deadline) && (assigned == nil || assigned.current())
}

type authorizedRouteConn struct {
	net.Conn
	allowed func() bool
}

func (c *authorizedRouteConn) Read(b []byte) (int, error) {
	if !c.allowed() {
		return 0, errLeaseExpired
	}
	n, e := c.Conn.Read(b)
	if !c.allowed() {
		return 0, errLeaseExpired
	}
	return n, e
}
func (c *authorizedRouteConn) Write(b []byte) (int, error) {
	if !c.allowed() {
		return 0, errLeaseExpired
	}
	return c.Conn.Write(b)
}
func (c *authorizedRouteConn) NeedHandshakeForWrite() bool { return N.NeedHandshakeForWrite(c.Conn) }
func (r *routeRunner) runPlan(ctx context.Context, p routePlan) (result routeResult) {
	start := time.Now()
	owner := r.ownerEpoch.Load()
	approved := r.selectionPlans[p.Outbound]
	program, programErr := newRouteCheckProgram(p.Checks, p.Profile)
	approvedProgram, _ := newRouteCheckProgram(approved.Checks, approved.Profile)
	result = routeResult{ID: p.ID, Complete: true, OK: true, Code: "ok", outbound: p.Outbound,
		selectionProof: p.ID == approved.ID && program.equal(approvedProgram)}
	profileStarted := bootMillis()
	defer func() {
		if recover() != nil {
			result.OK = false
			result.Complete = false
			result.Code = "probe_unavailable"
			result.CheckPlan = result.CheckPlan.unknown()
		}
		// CLOCK_BOOTTIME authorization remains decisive after suspend, even when a
		// normal monotonic timer did not advance. Never publish an expired success.
		profileExpired := p.Profile != nil && (profileStarted < 0 || bootMillis() < profileStarted || bootMillis()-profileStarted >= p.Profile.DeadlineMS)
		if !routeBudgetCurrent(ctx) || !r.allowed() || profileExpired {
			result.OK = false
			result.Complete = false
			result.Code = "cancelled"
			result.CheckPlan = result.CheckPlan.unknown()
		}
		result.ElapsedMS = time.Since(start).Milliseconds()
		if result.OK || !result.Complete {
			result.Cause = ""
		}
		if !result.Complete {
			result.Path = []string{}
		}
		result.SampledElapsedMS = bootMillis()
		if result.AttemptedChecks > 0 && (!result.Complete || len(result.Path) == 0 ||
			result.SampledElapsedMS < profileStarted || result.SampledElapsedMS == math.MaxInt64 ||
			r.ctx == nil || r.ctx.Err() != nil || r.ownerEpoch.Load() != owner) {
			result.AttemptedChecks = 0
		}
		if result.AdaptiveDial != nil && (!result.OK || !result.Complete || result.Code != "ok" ||
			result.SampledElapsedMS < profileStarted || result.SampledElapsedMS == math.MaxInt64 ||
			r.ctx == nil || r.ctx.Err() != nil || r.ownerEpoch.Load() != owner) {
			result.AdaptiveDial = nil
		}
	}()
	if programErr != nil {
		result.OK, result.Complete, result.Code = false, false, "unsupported"
		return
	}
	if !r.allowed() || !routeBudgetCurrent(ctx) {
		result.OK = false
		result.Complete = false
		result.Code = "cancelled"
		return
	}
	expectedChoices := map[string]string{}
	var fixed bool
	result.Path, fixed = r.path(p.Outbound, expectedChoices)
	outbound, ok := r.lookup(p.Outbound)
	if !ok {
		result.OK = false
		result.Complete = false
		result.Code = "outbound_unavailable"
		return
	}
	if program.profile != nil {
		bound := r.v2ConcretePath(p.Outbound)
		result.CheckPlan = program.profile.emptyReport()
		approved := r.profilePlans[p.Outbound]
		approvedProgram, _ := newRouteCheckProgram(approved.Checks, approved.Profile)
		if len(bound) == 0 || approved.ID != p.ID || !program.equal(approvedProgram) {
			result.OK, result.Complete, result.Code = false, false, "unsupported"
			return
		}
		current := func() bool {
			now := bootMillis()
			return now >= profileStarted && now-profileStarted < program.profile.DeadlineMS && r.ctx.Err() == nil && r.allowed() && routeBudgetCurrent(ctx) && slices.Equal(bound, r.v2ConcretePath(p.Outbound))
		}
		evaluation := evaluateRouteCheckProfile(ctx, program.profile, bootMillis, current, func(checkContext context.Context, check routeCheck) routeCheckProbeResult {
			observation := &privateProbeDialObservation{}
			checkContext = context.WithValue(checkContext, privateProbeDialKey{}, observation)
			var cause string
			code, complete := probeRouteWithDetail(checkContext, func(dialContext context.Context, network string, target M.Socksaddr) (net.Conn, error) {
				if dialContext.Err() != nil || !current() {
					return nil, errLeaseExpired
				}
				conn, err, _ := privateSafeTCPDial(outbound, dialContext, network, target)
				if !current() {
					if conn != nil {
						_ = conn.Close()
					}
					return nil, errLeaseExpired
				}
				if conn == nil || err != nil {
					return conn, err
				}
				return &authorizedRouteConn{Conn: conn, allowed: current}, nil
			}, check, nil, bootMillis, &cause)
			return routeCheckProbeResult{code: code, complete: complete, witness: observation.observedFailure(), cause: cause}
		})
		result.CheckPlan, result.Code = evaluation.report, evaluation.code
		result.OK, result.Complete = evaluation.report.Outcome == checkTrue, evaluation.complete()
		if evaluation.witness >= 0 {
			result.Cause = evaluation.report.Leaves[evaluation.witness].cause
		}
		return
	}
	pathChanged := false
	pin := r.adaptivePin(p.Outbound, result.Path, expectedChoices)
	attested := 0
	observePath := func() {
		if !pathChanged {
			path, concrete := r.path(p.Outbound, nil)
			fixed = fixed && concrete
			pathChanged = !slices.Equal(result.Path, path)
		}
	}
	dial := func(c context.Context, n string, a M.Socksaddr) (net.Conn, error) {
		if !r.allowed() || !routeBudgetCurrent(ctx) {
			fixed = false
			return nil, errLeaseExpired
		}
		observePath()
		var adaptive *routeAdaptiveWitness
		if pin != nil {
			c, adaptive = pin.witness(c)
		}
		conn, err := outbound.DialContext(c, n, a)
		if pin != nil {
			if err == nil && pin.confirmed(adaptive, conn) {
				attested++
			} else {
				pin = nil
			}
		}
		observePath()
		if err != nil {
			return nil, err
		}
		if conn == nil {
			return nil, nil
		} // Invalid adapter result is contained by probeRoute.
		if !r.allowed() || !routeBudgetCurrent(ctx) {
			fixed = false
			conn.Close()
			return nil, errLeaseExpired
		}
		return &authorizedRouteConn{Conn: conn, allowed: func() bool { return r.allowed() && routeBudgetCurrent(ctx) }}, nil
	}
	pathUnconfirmed := false
	attempted := 0
	for _, c := range p.Checks {
		probeCtx := ctx
		var witness *routeChoiceWitness
		if len(expectedChoices) != 0 {
			witness = &routeChoiceWitness{expected: expectedChoices, observed: map[string]bool{}}
			probeCtx = group.WithTCPChoiceObserver(ctx, witness.observe)
		}
		code, complete := probeRouteWithDetail(probeCtx, dial, c, nil, bootMillis, &result.Cause)
		if complete {
			attempted++
		}
		if witness != nil {
			observed, changed := witness.status()
			pathChanged = pathChanged || changed
			pathUnconfirmed = pathUnconfirmed || !observed
		}
		if code != "ok" {
			result.OK = false
			result.Complete = complete
			result.Code = code
			break
		}
	}
	observePath()
	if pathChanged {
		result.OK = false
		result.Complete = false
		result.Code = "path_changed"
	} else if pathUnconfirmed {
		result.Path = []string{}
		if result.OK {
			result.OK, result.Complete, result.Code = false, false, "probe_unavailable"
		}
	} else if pin != nil && result.OK && result.Complete && attempted > 0 && attested == len(p.Checks) &&
		attempted == len(p.Checks) && result.Path[0] == p.ID && pin.current() {
		// Copy the bounded identifiers only. No private owner or flow escapes.
		dial := pin.dial
		result.AdaptiveDial = &dial
	} else if node := r.nodes[p.Outbound]; fixed && result.Complete && len(p.Checks) > 1 &&
		node.Kind == netbird.Type && node.ID == p.ID {
		// The prefix includes the first definitive failure. This is diagnostic
		// evidence only, never a vote for a route or an additional dial.
		result.AttemptedChecks = attempted
	}
	return
}

func probeRoute(parent context.Context, dial routeDial, c routeCheck) (string, bool) {
	return probeRouteWithRoots(parent, dial, c, nil)
}
func probeRouteWithRoots(parent context.Context, dial routeDial, c routeCheck, roots *x509.CertPool) (string, bool) {
	return probeRouteWithClock(parent, dial, c, roots, bootMillis)
}
func probeRouteWithClock(parent context.Context, dial routeDial, c routeCheck, roots *x509.CertPool, clock func() int64) (code string, complete bool) {
	return probeRouteWithDetail(parent, dial, c, roots, clock, nil)
}

// Both fresh and cached lookups in sing-box return a typed DNS response
// code. A proxy may resolve at dial or defer it until the first TLS write.
func routeDNSFailureCause(err error) string {
	var dns *net.DNSError
	if errors.As(err, &dns) && dns != nil {
		switch {
		case dns.IsTimeout:
			return "dns_timeout"
		case dns.IsNotFound:
			return "dns_not_found"
		default:
			return "dns_failed"
		}
	}
	var code boxdns.RcodeError
	if errors.As(err, &code) && code > 0 && code <= 0xfff {
		if code == boxdns.RcodeNameError {
			return "dns_not_found"
		}
		return "dns_failed"
	}
	return ""
}

// Report only typed causes observed by the dialer or the destination TLS check.
// Error text may contain addresses, hostnames and credentials.
func setRouteFailureCause(cause *string, stage string, err error) {
	if cause == nil {
		return
	}
	if stage == "dial_failed" {
		if value := routeDNSFailureCause(err); value != "" {
			*cause = value
			return
		}
	}
	var timeout net.Error
	var host x509.HostnameError
	var authority x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	switch {
	case stage == "dial_failed" && errors.Is(err, syscall.ECONNREFUSED):
		*cause = "connection_refused"
	case stage == "tls_failed" && errors.As(err, &host):
		*cause = "certificate_name_mismatch"
	case stage == "tls_failed" && errors.As(err, &authority):
		*cause = "certificate_untrusted"
	case stage == "tls_failed" && errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		*cause = "certificate_not_current"
	case errors.As(err, &timeout) && timeout.Timeout():
		*cause = "timeout"
	}
}

// A route check uses one connection and one request for all response blocks.
const maxRouteInformationalResponses = 4
const routeStatusHeaderLimit = 8192

func interimRouteStatus(code int) bool {
	return code >= 100 && code < 200 && code != http.StatusSwitchingProtocols
}

func finalRouteResponse(reader *bufio.Reader, req *http.Request) (*http.Response, error) {
	for n := 0; n <= maxRouteInformationalResponses; n++ {
		response, err := http.ReadResponse(reader, req)
		if err != nil || !interimRouteStatus(response.StatusCode) {
			return response, err
		}
	}
	return nil, io.ErrUnexpectedEOF
}

func probeRouteWithDetail(parent context.Context, dial routeDial, c routeCheck, roots *x509.CertPool, clock func() int64, cause *string) (code string, complete bool) {
	if cause != nil {
		*cause = ""
	}
	started := clock()
	if started < 0 || started == math.MaxInt64 {
		return "probe_unavailable", false
	}
	defer func() {
		now := clock()
		if now < started || now-started > 3000 {
			code = "check_timeout"
			complete = false
		}
		if cause != nil && (!complete || code != "dial_failed" && code != "tls_failed") {
			*cause = ""
		}
	}()
	if !validRouteCheck(c) {
		return "unsupported", false
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	target := c.Target
	var u *url.URL
	if c.Method == "tls" || c.Method == "https_204" || c.Method == "https_exit_ip" || c.Method == "https_exit_country" || c.Method == "https_status" || c.Method == "https_body" {
		u, _ = url.Parse(target)
		port := u.Port()
		if port == "" {
			port = "443"
		}
		target = net.JoinHostPort(u.Hostname(), port)
	}
	// A local family restriction can surface at dial or on the first write
	// through a lazy proxy. It provides no evidence about peer health.
	dialFailure := func(err error) (string, bool) {
		if parent.Err() != nil {
			return "cancelled", false
		}
		if errors.Is(err, C.ErrSOCKS4AddressFamily) {
			return "unsupported", false
		}
		setRouteFailureCause(cause, "dial_failed", err)
		return "dial_failed", true
	}
	conn, err := dial(ctx, "tcp", M.ParseSocksaddr(target))
	if err != nil {
		return dialFailure(err)
	}
	if conn == nil {
		return "outbound_unavailable", false
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	after := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer after()
	if parent.Err() != nil {
		return "cancelled", false
	}
	if ctx.Err() != nil {
		return "check_timeout", true
	}
	if c.Method == "tcp" {
		if N.NeedHandshakeForWrite(conn) {
			if _, err := conn.Write(nil); err != nil {
				return dialFailure(err)
			}
		}
		if ctx.Err() != nil {
			return "check_timeout", true
		}
		return "ok", true
	}
	if c.Method == "ssh_banner" {
		// VLESS lazy streams must send their request before a server-first banner.
		if N.NeedHandshakeForWrite(conn) {
			if _, err := conn.Write(nil); err != nil {
				return dialFailure(err)
			}
		}
		raw, err := bufio.NewReader(io.LimitReader(conn, 256)).ReadString('\n')
		if parent.Err() != nil {
			return "cancelled", false
		}
		if ctx.Err() != nil {
			return "check_timeout", true
		}
		if err != nil || !strings.HasPrefix(raw, "SSH-2.0-") {
			return "ssh_banner_mismatch", true
		}
		return "ok", true
	}
	secure := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12, RootCAs: roots})
	if err := secure.HandshakeContext(ctx); err != nil {
		if parent.Err() != nil {
			return "cancelled", false
		}
		if errors.Is(err, C.ErrSOCKS4AddressFamily) {
			return "unsupported", false
		}
		// A lazy proxy can perform its DNS lookup on the first TLS write.
		// A typed resolver failure at that boundary is still a dial failure,
		// not evidence of a failed TLS peer or certificate.
		if value := routeDNSFailureCause(err); value != "" {
			if ctx.Err() != nil {
				return "check_timeout", false
			}
			if cause != nil {
				*cause = value
			}
			return "dial_failed", true
		}
		setRouteFailureCause(cause, "tls_failed", err)
		return "tls_failed", true
	}
	if ctx.Err() != nil {
		return "check_timeout", true
	}
	if c.Method == "tls" {
		return "ok", true
	}
	method := http.MethodGet
	if c.Method == "https_status" {
		method = c.HTTPMethod
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Target, nil)
	if err != nil {
		return "unsupported", false
	}
	req.Header.Set("Connection", "close")
	if c.Method == "https_exit_ip" || c.Method == "https_exit_country" || c.Method == "https_status" || c.Method == "https_body" {
		req.Header.Set("Cache-Control", "no-cache, no-store")
		req.Header.Set("Accept-Encoding", "identity")
	}
	if req.Write(secure) != nil {
		return "request_failed", true
	}
	if c.Method == "https_exit_country" {
		return probeExitCountryResponse(parent, ctx, secure, req, c.ExpectedExitClass)
	}
	if c.Method == "https_exit_ip" {
		return finishHTTPSProof(parent, ctx, readExitIPProof(secure, req, c.ExpectedIP), time.Now())
	}
	if c.Method == "https_body" {
		return probeHTTPSBodyResponse(parent, ctx, secure, req, c.ExpectedBodySHA256)
	}
	if c.Method == "https_204" {
		return probeHTTPS204Response(parent, ctx, secure, req)
	}
	response, err := finalRouteResponse(bufio.NewReader(io.LimitReader(secure, routeStatusHeaderLimit)), req)
	if parent.Err() != nil {
		return "cancelled", false
	}
	if ctx.Err() != nil {
		return "check_timeout", true
	}
	if err != nil {
		return "response_failed", true
	}
	if c.Method == "https_status" {
		// Closing the socket first avoids draining a GET response body.
		_ = conn.Close()
		_ = response.Body.Close()
		if response.StatusCode == c.ExpectedStatus {
			return "ok", true
		}
		return "http_response_mismatch", true
	}
	return "unsupported", false
}

// Each proof uses one Connection: close request. The caller closes its socket
// even when the response is rejected without draining a potentially long body.
// A framed body EOF alone cannot prove that the peer sent no more bytes.
func exitProofEOF(reader *bufio.Reader, limited *io.LimitedReader) string {
	// Do not add this byte to the header or body allowance. Read from the
	// original parser buffer first, including bytes it may have prefetched.
	limited.N = 1
	switch confirmHTTPSProofEOF(reader, limited) {
	case "http_response_mismatch":
		return "exit_evidence_invalid"
	case "ok":
		return "ok"
	default:
		return "response_failed"
	}
}

func readExitIPProof(conn io.Reader, req *http.Request, expectedIP string) string {
	limited := &io.LimitedReader{R: conn, N: 8193}
	reader := bufio.NewReader(limited)
	response, err := finalRouteResponse(reader, req)
	if err != nil {
		return "response_failed"
	}
	// An empty first field can hide another Age or Content-Encoding value.
	if response.StatusCode != http.StatusOK || response.ContentLength < 2 || response.ContentLength > 47 ||
		len(response.TransferEncoding) > 0 || len(response.Trailer) != 0 ||
		len(response.Header.Values("Content-Encoding")) != 0 || len(response.Header.Values("Age")) != 0 {
		return "exit_evidence_invalid"
	}
	body, readErr := io.ReadAll(response.Body)
	reported, ok := routeExitIP(strings.TrimSuffix(strings.TrimSuffix(string(body), "\n"), "\r"))
	if readErr != nil || int64(len(body)) != response.ContentLength || !ok {
		return "exit_evidence_invalid"
	}
	if code := exitProofEOF(reader, limited); code != "ok" {
		return code
	}
	expected, _ := routeExitIP(expectedIP)
	if reported != expected {
		return "exit_ip_mismatch"
	}
	return "ok"
}
