// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/group"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	netbird "io.syn443/engine-netbird"
)

const selectorFixture = `{"log":{"disabled":true},
    "outbounds":[{"type":"direct","tag":"first-exit"},{"type":"direct","tag":"second-exit"},
      {"type":"selector","tag":"manual-path","outbounds":["second-exit","first-exit"],"default":"first-exit"}],
    "route":{"final":"manual-path"},"dns":{"servers":[{"type":"local","tag":"physical"}],"final":"physical"}}`

func TestLocalCacheLeavesSelectionToControllerAndPersistsRuleSets(t *testing.T) {
	allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
	path, err := json.Marshal(filepath.Join(t.TempDir(), "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := `{"experimental":{"cache_file":{"enabled":true,"cache_id":"fixture","path":` + string(path) + `}},` + selectorFixture[1:]
	// Each round runs a new engine with the same cache and no Clash API.
	run := func(local bool, check func(*Runtime, adapter.CacheFile, *group.Selector)) {
		t.Helper()
		r, err := NewRoutedRuntime(cfg, "", 0, &testProtector{}, nil, "first", 1, 0, local)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		if err := r.Start(); err != nil {
			t.Fatal(err)
		}
		cache := service.FromContext[adapter.CacheFile](r.routes.ctx)
		outbound, _ := r.routes.lookup("manual-path")
		selector, ok := outbound.(*group.Selector)
		if cache == nil || !ok {
			t.Fatal("expected cache and selector")
		}
		check(r, cache, selector)
	}
	run(false, func(_ *Runtime, cache adapter.CacheFile, selector *group.Selector) {
		if selector.Now() != "first-exit" || !selector.SelectOutbound("second-exit") ||
			cache.StoreGroupExpand("manual-path", true) != nil {
			t.Fatal("could not seed prior choices")
		}
	})
	run(true, func(r *Runtime, cache adapter.CacheFile, selector *group.Selector) {
		if selector.Now() != "first-exit" || cache.LoadSelected("manual-path") != "" {
			t.Fatal("local JSON default was overridden")
		}
		if !r.SelectLocalGroup(2, 0) || !r.SelectLocalGroup(2, 1) ||
			cache.StoreGroupExpand("manual-path", false) != nil {
			t.Fatal("local in-memory switch failed")
		}
		if err := cache.SaveRuleSet("rules", &adapter.SavedBinary{Content: []byte("fixture"), LastUpdated: time.Now()}); err != nil {
			t.Fatal(err)
		}
	})
	run(false, func(_ *Runtime, cache adapter.CacheFile, selector *group.Selector) {
		expanded, found := cache.LoadGroupExpand("manual-path")
		if selector.Now() != "second-exit" || !found || !expanded {
			t.Fatal("local switch modified the external cache")
		}
		if saved := cache.LoadRuleSet("rules"); saved == nil || string(saved.Content) != "fixture" {
			t.Fatal("rule-set persistence lost")
		}
	})
}

func TestLocalGroupsAreIndexedAndBoundToOneLiveSession(t *testing.T) {
	allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
	denied := func(r *Runtime) {
		t.Helper()
		if r.LocalGroups() != "[]" || r.SelectLocalGroup(2, 0) {
			t.Fatal("unowned selector accessible")
		}
	}
	for _, tc := range []struct {
		allowGroups bool
		deadline    int64
	}{{false, 0}, {true, bootMillis() + 60_000}} {
		r, err := NewRoutedRuntime(selectorFixture, "", 0, &testProtector{}, nil, "first", 1, tc.deadline, tc.allowGroups)
		if err != nil {
			t.Fatal(err)
		}
		if err = r.Start(); err != nil {
			t.Fatal(err)
		}
		denied(r)
		_ = r.Close()
	}
	r := syntheticRoutedRuntime(t, selectorFixture, nil)
	denied(r)
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	read := func(want int) {
		t.Helper()
		raw := r.LocalGroups()
		var got []localGroupView
		if strings.Contains(raw, "exit") || strings.Contains(raw, "path") || json.Unmarshal([]byte(raw), &got) != nil ||
			len(got) != 1 || got[0] != (localGroupView{Index: 2, Size: 2, Selected: want, UDP: want, Manual: true}) {
			t.Fatal("wrong selection or private group label exposed")
		}
	}
	read(1)
	for _, pair := range [][2]int32{{-1, 0}, {0, 0}, {2, -1}, {2, 2}, {3, 0}, {2147483647, 0}} {
		if r.SelectLocalGroup(pair[0], pair[1]) {
			t.Fatal("foreign group or member accepted")
		}
	}
	read(1)
	if !r.SelectLocalGroup(2, 0) || !r.SelectLocalGroup(2, 0) {
		t.Fatal("selection or idempotent retry rejected")
	}
	read(0)
	if err := r.UpdateNetwork("second", 2); err != nil {
		t.Fatal(err)
	}
	read(0)
	var workers sync.WaitGroup
	for i := range 4 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for j := range 16 {
				if !r.SelectLocalGroup(2, int32((i+j)%2)) || r.LocalGroups() == "[]" {
					t.Error("concurrent selection lost")
				}
			}
		}()
	}
	workers.Wait()
	if err := r.SetLeaseDeadline(bootMillis() + 60_000); err != nil {
		t.Fatal(err)
	}
	denied(r)
	if err := r.SetLeaseDeadline(0); err != nil {
		t.Fatal(err)
	}
	denied(r)
}

func TestLocalGroupsHideFailedURLTestChoiceBeforeNextScan(t *testing.T) {
	var tcpCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tcpCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	dns, udpCalls := dnsWire(t, "udp")
	udpURL := "udp://127.0.0.1:" + strconv.Itoa(dns["server_port"].(int)) + "?name=probe.example.invalid"
	cfg := strings.Replace(selectorFixture, `"default":"first-exit"}`,
		`"default":"first-exit"},{"type":"urltest","tag":"automatic","outbounds":["first-exit"],"url":"`+server.URL+`","udp_url":"`+udpURL+`"}`, 1)
	allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
	r, err := NewRoutedRuntime(cfg, "", 0, dnsProtector{}, nil, "first", 1, 0, true)
	if err != nil {
		t.Fatal("local runtime unavailable")
	}
	t.Cleanup(func() { _ = r.Close() })
	if r.Start() != nil {
		t.Fatal("local runtime did not start")
	}
	outbound, _ := r.routes.lookup("automatic")
	pool, ok := outbound.(*group.URLTest)
	if !ok {
		t.Fatal("automatic group missing")
	}
	until := time.Now().Add(5 * time.Second)
	for pool.NowTCP() != "first-exit" || pool.NowUDP() != "first-exit" {
		if time.Now().After(until) {
			t.Fatal("initial group selection did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	read := func(tcp int) {
		t.Helper()
		var rows []localGroupView
		if json.Unmarshal([]byte(r.LocalGroups()), &rows) != nil || len(rows) != 2 ||
			rows[0] != (localGroupView{Index: 2, Size: 2, Selected: 1, UDP: 1, Manual: true}) ||
			rows[1] != (localGroupView{Index: 3, Size: 1, Selected: tcp, UDP: 0}) {
			t.Fatal("wrong manual or automatic selection after a group observation")
		}
	}
	read(0)
	streams, packets := tcpCalls.Load(), udpCalls.Load()
	if streams == 0 || packets == 0 {
		t.Fatal("both loopback probes must succeed before the dial")
	}
	// Port zero cannot have a listener. The caller stays live so the
	// failed TCP connection retires only that transport's history.
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, err := pool.DialContext(ctx, "tcp", M.ParseSocksaddr("127.0.0.1:0"))
	if conn != nil {
		_ = conn.Close()
		t.Fatal("unexpected loopback connection")
	}
	if err == nil || ctx.Err() != nil {
		t.Fatal("missing independent TCP failure")
	}
	read(-1)
	read(-1)
	if pool.NowTCP() != "first-exit" || tcpCalls.Load() != streams || udpCalls.Load() != packets {
		t.Fatal("observation changed the published winner or rechecked a member")
	}
}

func TestLocalGroupsObserveURLTestButCannotOverrideIt(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(server.Close)
	cfg := strings.Replace(selectorFixture, `"default":"first-exit"}`,
		`"default":"first-exit"},{"type":"urltest","tag":"automatic","outbounds":["first-exit"],"url":"`+server.URL+`"}`, 1)
	allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
	r, err := NewRoutedRuntime(cfg, "", 0, dnsProtector{}, nil, "first", 1, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if err = r.Start(); err != nil {
		t.Fatal(err)
	}
	if r.SelectLocalGroup(3, 0) {
		t.Fatal("URLTest accepted a manual override")
	}
	until := time.Now().Add(5 * time.Second)
	for {
		var rows []localGroupView
		if json.Unmarshal([]byte(r.LocalGroups()), &rows) != nil || len(rows) != 2 || rows[1].Index != 3 ||
			rows[1].Manual || rows[1].Size != 1 || rows[1].Selected < -1 || rows[1].Selected > 0 ||
			rows[1].UDP < -1 || rows[1].UDP > 0 {
			t.Fatal("invalid automatic selection snapshot")
		}
		if rows[1].Selected == 0 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("URLTest did not report its verified member")
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.Cancel()
	if r.LocalGroups() != "[]" || r.SelectLocalGroup(2, 0) {
		t.Fatal("cancelled session retained selector authority")
	}
}
