// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/group"
	netbird "io.syn443/engine-netbird"
)

func TestFinalTCPRecheckConfiguration(t *testing.T) {
	const a = `{"type":"vless","tag":"a"}`
	const b = `{"type":"vless","tag":"b","network":"tcp","transport":{"type":"xhttp"}}`
	const pool = `{"type":"urltest","tag":"pool","outbounds":["b","a"],"interrupt_exist_connections":true}`
	const rule = `{"port":53,"action":"hijack-dns"}`
	const route = `{"final":"pool","auto_detect_interface":true,"rules":[` + rule + `]}`
	const raw = `{"route":` + route + `,"outbounds":[` + a + `,` + pool + `,` + b + `]}`
	change := func(old, replacement string) string {
		if strings.Count(raw, old) != 1 {
			t.Fatal("invalid mutation in final route fixture")
		}
		return strings.Replace(raw, old, replacement, 1)
	}
	for _, tc := range []struct {
		name   string
		config string
		want   string
	}{
		{"rendered", raw, "pool"},
		{"explicit", change(route, `{"final":"pool"}`), "pool"},
		{"empty-rules", change(rule, ""), "pool"},
		{"dual", change(`"tcp"`, `["udp","tcp"]`), "pool"},
		{"disjoint", change(a, a+`,{"type":"vless","tag":"c"},{"type":"urltest","tag":"other","outbounds":["c"]}`), "pool"},
		{"implicit", change(route, `{}`), ""},
		{"wrong-final", change(route, `{"final":"a"}`), ""},
		{"duplicate-final", change(route, `{"final":"a","final":"pool"}`), ""},
		{"aliased-final", change(route, `{"Final":"a","final":"pool"}`), ""},
		{"extra-rule", change(rule, rule+`,{"outbound":"a"}`), ""},
		{"repeated-dns", change(rule, rule+","+rule), ""},
		{"dns-extra-field", change(rule, `{"port":53,"action":"hijack-dns","outbound":"a"}`), ""},
		{"not-dns", change(rule, `{"port":443,"action":"hijack-dns"}`), ""},
		{"route-options", change(route, `{"final":"pool","rule_set":[]}`), ""},
		{"adaptive", change(route, route+`,"adaptive_routes":{}`), ""},
		{"failover", change(route, route+`,"route_failover":{}`), ""},
		{"selector", change(a, a+`,{"type":"selector","tag":"other","outbounds":["b"]}`), ""},
		{"adaptive-outbound", change(a, a+`,{"type":"syn443-adaptive","tag":"other"}`), ""},
		{"shared-member", change(a, a+`,{"type":"urltest","tag":"other","outbounds":["a"]}`), ""},
		{"nested", change(a, `{"type":"urltest","tag":"a","outbounds":["b"]}`), ""},
		{"single", change(`["b","a"]`, `["a"]`), ""},
		{"duplicate-member", change(`["b","a"]`, `["b","b"]`), ""},
		{"unknown-member", change(`["b","a"]`, `["b","missing"]`), ""},
		{"duplicate-tag", change(b, a), ""},
		{"non-vless", change(a, `{"type":"http","tag":"a"}`), ""},
		{"detour", change(a, `{"type":"vless","tag":"a","detour":"b"}`), ""},
		{"alias", change(a, `{"type":"vless","tag":"a","DeTour":"b"}`), ""},
		{"udp-only", change(`"tcp"`, `"udp"`), ""},
		{"udp-list", change(`"tcp"`, `["udp"]`), ""},
		{"null", change(`"tcp"`, `null`), ""},
		{"trailing", raw + `{}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if finalTCPTag([]byte(tc.config)) != tc.want {
				t.Fatal("unexpected eligibility for a final TCP hint")
			}
		})
	}
}

func TestFinalTCPRecheckRequiresLiveOwner(t *testing.T) {
	var absent *Runtime
	if absent.RecheckFinalTcp() || new(Runtime).RecheckFinalTcp() || absent.FinalTcpObservation(1) != 0 || new(Runtime).FinalTcpObservation(1) != 0 {
		t.Fatal("absent engine accepted a signal")
	}
	for _, name := range []string{"pre-start", "foreign", "lease-owner", "no-lease", "retired", "expired", "cancelled", "busy", "stopped"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			lease := &leaseGuard{clock: func() int64 { return 10 }}
			if err := lease.set(20); err != nil {
				t.Fatal(err)
			}
			runner := newRouteRunner(ctx, func(string) (adapter.Outbound, bool) {
				t.Fatal("rejected hint reached the outbound manager")
				return nil, false
			})
			r := &Runtime{box: new(box.Box), cancel: cancel, platform: &platform{lease: lease}, routes: runner}
			r.finalTCP = &finalTCPBinding{owner: r, lease: lease, tag: "pool", target: new(group.URLTest)}
			switch name {
			case "pre-start":
				r.finalTCP.target = nil
			case "foreign":
				r.finalTCP.owner = new(Runtime)
			case "lease-owner":
				r.platform.lease = new(leaseGuard)
			case "no-lease":
				_ = lease.set(0)
			case "retired":
				_ = r.SetLeaseDeadline(1)
			case "expired":
				_ = lease.set(10)
			case "cancelled":
				cancel()
			case "busy":
				runner.mu.Lock()
				defer runner.mu.Unlock()
			case "stopped":
				r.Cancel()
			}
			if r.RecheckFinalTcp() || r.ArmFinalTcp(strings.Repeat("a", 64)) || r.FinalTcpObservation(1) != 0 {
				t.Fatal("invalid owner accepted TCP recheck")
			}
		})
	}
}

func TestFinalTCPWindowRequiresUnchangedLease(t *testing.T) {
	for _, reason := range []string{"renew", "replace", "stop", "expire", "cancel"} {
		t.Run(reason, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			now := int64(10)
			lease := &leaseGuard{clock: func() int64 { return now }}
			if err := lease.set(20); err != nil {
				t.Fatal(err)
			}
			b := &finalTCPBinding{lease: lease}
			s := lease.state.Load()
			if !b.liveWindow(ctx, s) || b.liveWindow(ctx, nil) || b.liveWindow(nil, s) {
				t.Fatal("window owner mismatch")
			}
			switch reason {
			case "renew":
				_ = lease.set(30)
			case "replace":
				_ = lease.set(20)
			case "stop":
				b.retired.Store(true)
			case "expire":
				now = 20
			case "cancel":
				cancel()
			}
			if b.liveWindow(ctx, s) {
				t.Fatal("retired observation remained authorized")
			}
		})
	}
}

func TestFinalTCPRecheckSignalsManagedURLTest(t *testing.T) {
	// Use the real SDK registry, two independently authenticated loopback
	// exits, and only the destination already configured on the URLTest.
	var requests atomic.Int32
	ready := listenWire(t, func(conn net.Conn) {
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil || req.RequestURI != "/health" || req.Method != http.MethodHead && req.Method != http.MethodGet {
			return
		}
		requests.Add(1)
		time.Sleep(10 * time.Millisecond) // Non-zero history even on fast loopback.
		_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
	})
	first, _ := vlessWire(t, "tls")
	second, _ := vlessWire(t, "tls")
	second["tag"], second["network"] = "backup", "tcp"
	pool := map[string]any{"type": "urltest", "tag": "pool", "outbounds": []string{"exit", "backup"},
		"interrupt_exist_connections": true, "url": "http://" + ready.listener.Addr().String() + "/health"}
	raw, err := json.Marshal(map[string]any{
		"log":       map[string]any{"disabled": true},
		"outbounds": []any{first, pool, second},
		"route": map[string]any{"final": "pool", "auto_detect_interface": true,
			"rules": []any{map[string]any{"port": 53, "action": "hijack-dns"}}},
		"dns": map[string]any{"servers": []any{map[string]any{"type": "local", "tag": "physical-dns"}}, "final": "physical-dns"},
	})
	if err != nil {
		t.Fatal(err)
	}
	allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
	protector := dnsProtector{exchange: func([]byte) ([]byte, error) {
		t.Error("IP-only fixture unexpectedly requested DNS")
		return nil, errPrivatePath
	}}
	r, err := NewRuntime(string(raw), "", 0, protector, "fixture", 1, bootMillis()+60_000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if r.RecheckFinalTcp() || r.RecheckFinalTcpReserve(strings.Repeat("a", 64)) {
		t.Fatal("unstarted runtime accepted a signal")
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "https://probe.example.org/", strings.Repeat("z", 64), strings.Repeat("f", 64)} {
		if r.RecheckFinalTcpReserve(bad) || r.ArmFinalTcp(bad) {
			t.Fatal("invalid or unrelated proof admitted")
		}
	}
	limit := time.Now().Add(8 * time.Second)
	for !r.RecheckFinalTcp() {
		if time.Now().After(limit) {
			t.Fatalf("no accepted signal after initial checks: %d requests", requests.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if r.RecheckFinalTcp() {
		t.Fatal("duplicate signal was not coalesced")
	}
	for requests.Load() < 3 && time.Now().Before(limit) {
		time.Sleep(10 * time.Millisecond)
	}
	if requests.Load() != 3 {
		t.Fatal("expected exactly two initial checks and one targeted TCP check")
	}
	r.Cancel()
	if r.RecheckFinalTcp() || r.RecheckFinalTcpReserve(strings.Repeat("a", 64)) {
		t.Fatal("retired runtime accepted a signal")
	}
}

func TestObservedFinalTCPChangesStayInOneEpoch(t *testing.T) {
	var o finalTCPObservation
	for i, step := range []struct {
		epoch  int64
		member string
		want   int64
	}{
		{0, "a", 0}, {1, "", 0}, {1, "a", 1}, {1, "a", 1},
		{1, "b", 2}, {1, "", 0}, {1, "b", 2}, {1, "a", 3},
		{2, "b", 1}, {1, "a", 0}, {2, "b", 1}, {2, "c", 2},
	} {
		if got := o.sample(step.epoch, step.member); got != step.want {
			t.Fatalf("step %d: unexpected observed selection serial %d", i, got)
		}
	}
}
