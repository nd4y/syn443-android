package bridge

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

type routeAdaptiveFixture struct {
	runner      *routeRunner
	hub         *privateAdaptiveHub
	now         *atomic.Int64
	plan        routePlan
	selector    adapter.Outbound
	choose      routeSelector
	entry, exit *wireFixture
	mismatch    atomic.Bool
}

func newRouteAdaptiveFixture(t *testing.T) *routeAdaptiveFixture {
	t.Helper()
	f := &routeAdaptiveFixture{}
	target := listenWire(t, func(c net.Conn) {
		banner := "SSH-2.0-synthetic\r\n"
		if f.mismatch.Load() {
			banner = "unverified\r\n"
		}
		_, _ = io.WriteString(c, banner)
		_, _ = io.Copy(io.Discard, c)
	})
	address := target.listener.Addr().String()
	f.exit = httpWire(t, address, "", "")
	f.entry = socksWire(t, f.exit.listener.Addr().String())
	ref, instance := privateAdaptiveOutboundFixture(t, map[string]string{"managed": "inside"}, []map[string]any{
		{"type": "selector", "tag": "choice", "outbounds": []string{"managed", "existing"}, "default": "managed"},
		{"type": privateAdaptiveOutboundType, "tag": "managed", "group": "inside"},
		{"type": "direct", "tag": "existing"},
	})
	catalogue := privateAdaptiveOutboundCatalogue(t, ref.ctx, instance.Router(), map[string]map[string]any{
		"entry": f.entry.node("socks", "entry"), "exit": f.exit.node("http", "exit"),
	})
	graph := privateAdaptiveMetadata(t, [][]string{{"entry", "exit"}}, "INTERNAL", []string{"TCP", "IPV4"})
	f.hub, f.now = privateAdaptiveNewHub(t, catalogue, graph, map[string][]routeCheck{
		"inside": {{Method: "tcp", Target: address}},
	}, 8)
	if !ref.initialize(f.hub) || instance.Start() != nil {
		t.Fatal("cannot start mixed selector and managed adapter")
	}
	f.runner = newRouteRunner(ref.ctx, instance.Outbound().Outbound)
	f.runner.nodes = map[string]routeNode{
		"choice":   {ID: "route-1", Kind: "selector"},
		"managed":  {ID: "route-2", Kind: privateAdaptiveOutboundType},
		"existing": {ID: "route-3", Kind: "direct"},
	}
	f.plan = routePlan{ID: "route-1", Outbound: "choice", Checks: []routeCheck{
		{Method: "tcp", Target: address}, {Method: "ssh_banner", Target: address},
	}}
	f.selector, _ = f.runner.lookup("choice")
	f.choose = f.selector.(routeSelector)
	return f
}

func (f *routeAdaptiveFixture) selectPath(t *testing.T) uint64 {
	t.Helper()
	ids := []string{"entry", "exit"}
	receipt, err := f.hub.prepareProbe(context.Background(), "inside", ids)
	ids[0] = "not-the-selected-node"
	if err != nil || !f.hub.commit(receipt, 1000) || receipt.proof.selectionToken == 0 {
		t.Fatal("the actual two-hop chain was not committed")
	}
	return receipt.proof.selectionToken
}

func (f *routeAdaptiveFixture) check() routeResult {
	return f.runner.runPlan(context.Background(), f.plan)
}

func (f *routeAdaptiveFixture) capture(t *testing.T) routeResult {
	t.Helper()
	row := f.check()
	if !row.OK || !row.Complete || row.AdaptiveDial == nil {
		t.Fatal("ordinary selector check did not attest the selected path")
	}
	f.runner.report = routeReport{Request: "check", Results: []routeResult{row}}
	return row
}

func TestRouteAdaptiveDialAttestsOnlyObservedSelectorChain(t *testing.T) {
	f := newRouteAdaptiveFixture(t)
	if row := f.check(); row.OK || row.AdaptiveDial != nil || f.entry.calls.Load() != 0 {
		t.Fatal("a graph with no active owner acquired dial evidence")
	}
	token := f.selectPath(t)
	entry, exit := f.entry.calls.Load(), f.exit.calls.Load()
	row := f.capture(t)
	got := row.AdaptiveDial
	if got.SchemaVersion != 1 || got.Group != "inside" || got.Scope != f.hub.scope || got.SelectionToken != token ||
		!slices.Equal(got.Hops, []string{"entry", "exit"}) || !slices.Equal(row.Path, []string{"route-1", "route-2"}) ||
		row.selectionProof || row.AttemptedChecks != 0 || row.CheckPlan != nil {
		t.Fatal("mixed path identity, order or authority changed")
	}
	if f.entry.calls.Load()-entry != 2 || f.exit.calls.Load()-exit != 2 {
		t.Fatal("separate or bypassed measurements cannot establish the actual chain")
	}
	raw := f.runner.snapshot()
	var report routeReport
	if json.Unmarshal([]byte(raw), &report) != nil || len(report.Results) != 1 || report.Results[0].AdaptiveDial == nil ||
		strings.Contains(raw, f.plan.Checks[0].Target) || strings.Contains(raw, "managed") ||
		strings.Contains(raw, "choice") || strings.Contains(raw, "candidate-") || strings.Contains(raw, "exitClass") ||
		strings.Contains(fmt.Sprintf("%v %#v", got, got), got.Scope) {
		t.Fatal("unexpected report, sensitive data, or inferred exit")
	}
	f.mismatch.Store(true)
	if failed := f.check(); failed.OK || !failed.Complete || failed.Code != "ssh_banner_mismatch" || failed.AdaptiveDial != nil {
		t.Fatal("partial success exposed a verified path")
	}
	f.mismatch.Store(false)
	if !f.choose.SelectOutbound("existing") {
		t.Fatal("cannot switch ordinary member")
	}
	if normal := f.check(); !normal.OK || normal.AdaptiveDial != nil || !slices.Equal(normal.Path, []string{"route-1", "route-3"}) {
		t.Fatal("ordinary direct choice unexpectedly inherited a private route")
	}
}

func TestRouteAdaptiveDialRejectsStaleAndSubstitutedStreams(t *testing.T) {
	f := newRouteAdaptiveFixture(t)
	f.selectPath(t)
	lookup := f.runner.lookup
	for _, kind := range []string{"sibling", "late-sibling", "substitution", "new-commit", "selector-change"} {
		t.Run(kind, func(t *testing.T) {
			var started int
			var previous context.Context
			wrapper := routeTestGroup{selected: f.choose.Now, routeTestOutbound: routeTestOutbound{dial: func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
				started++
				if previous != nil {
					// A second stream claiming the preceding check after its dial
					// already returned also invalidates the combined report.
					sibling, err := f.selector.DialContext(previous, network, dst)
					if err != nil {
						t.Fatal("cannot open delayed stream")
					}
					_ = sibling.Close()
				}
				first, err := f.selector.DialContext(ctx, network, dst)
				if err != nil || started != 1 {
					return first, err
				}
				switch kind {
				case "late-sibling":
					previous = context.WithoutCancel(ctx)
				case "sibling":
					sibling, e := f.selector.DialContext(ctx, network, dst)
					if e != nil {
						t.Fatal("cannot open second stream")
					}
					_ = sibling.Close()
				case "substitution":
					// The real selector was observed, but its socket was discarded.
					_ = first.Close()
					return f.selector.DialContext(context.Background(), network, dst)
				case "new-commit":
					f.selectPath(t)
				case "selector-change":
					if !f.choose.SelectOutbound("existing") {
						t.Fatal("cannot change the selector")
					}
				}
				return first, nil
			}}}
			f.runner.lookup = func(tag string) (adapter.Outbound, bool) {
				if tag == "choice" {
					return wrapper, true
				}
				return lookup(tag)
			}
			got := f.check()
			if started == 0 || got.AdaptiveDial != nil {
				t.Fatal("unrelated stream or stale selection attested the path")
			}
			if kind == "selector-change" {
				if got.OK || got.Complete || got.Code != "path_changed" || len(got.Path) != 0 {
					t.Fatal("outer selector change lost existing invalidation")
				}
			} else if !got.OK || !got.Complete {
				t.Fatal("optional metadata altered the legacy decision")
			}
		})
	}
}

func TestRouteAdaptiveDialWithdrawsEvidenceOnReselectionAndExpiry(t *testing.T) {
	f := newRouteAdaptiveFixture(t)
	first := f.selectPath(t)
	f.capture(t)
	hasDial := func() bool { return strings.Contains(f.runner.snapshot(), `"adaptiveDial"`) }
	f.runner.report.Running = true
	if hasDial() {
		t.Fatal("unfinished batch exposed a path")
	}
	f.runner.report.Running = false
	if !hasDial() {
		t.Fatal("completed batch lost a current observation")
	}
	if f.selectPath(t) == first || hasDial() {
		t.Fatal("a same-path commit retained the previous dial")
	}
	f.capture(t)
	if !f.choose.SelectOutbound("existing") || hasDial() || !f.choose.SelectOutbound("managed") || hasDial() {
		t.Fatal("a changed selector resurrected a stale report")
	}
	f.capture(t)
	f.now.Add(1_000_001)
	if hasDial() || !f.runner.report.Results[0].OK {
		t.Fatal("expiry retained attribution or changed the historical check result")
	}
}

func TestRouteAdaptiveDialPreservesLegacyWireBudget(t *testing.T) {
	f := newRouteAdaptiveFixture(t)
	f.selectPath(t)
	row := f.capture(t)
	// Repeat a real observation only to exercise the snapshot size boundary.
	// The legacy fields fit even at the maximum number of check rows.
	legacy := routeReport{Request: "bounded"}
	f.runner.report = routeReport{Request: legacy.Request}
	for i := 0; i < 64; i++ {
		f.runner.report.Results = append(f.runner.report.Results, row)
		without := row
		without.AdaptiveDial = nil
		legacy.Results = append(legacy.Results, without)
	}
	large, _ := json.Marshal(f.runner.report)
	plain, _ := json.Marshal(legacy)
	if len(large) <= 16_384 || len(plain) > 16_384 || f.runner.snapshot() != string(plain) {
		t.Fatal("optional dial metadata broke a previously valid snapshot")
	}
}
