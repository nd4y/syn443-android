package bridge

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
)

func TestPrivateIngressRefusalDistinguishesActualRootFromDownstreamCONNECT(t *testing.T) {
	for _, stage := range []string{"root", "downstream", "connect-rejection"} {
		t.Run(stage, func(t *testing.T) {
			target := listenWire(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
			address := target.listener.Addr().String()
			exit := httpWire(t, address, "", "")
			if stage == "connect-rejection" {
				exit = listenWire(t, func(c net.Conn) { _, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n") })
			}
			entry := socksWire(t, exit.listener.Addr().String())
			r, instance := privateAdaptiveOutboundFixture(t, map[string]string{"managed": "inside"}, nil)
			catalogue := privateAdaptiveOutboundCatalogue(t, r.ctx, instance.Router(), map[string]map[string]any{
				"entry": entry.node("socks", "entry"), "exit": exit.node("http", "exit"),
			})
			path := []string{"entry", "exit"}
			h, _ := privateAdaptiveNewHub(t, catalogue, privateAdaptiveMetadata(t, [][]string{path}, "INTERNAL", []string{"TCP", "IPV4"}),
				map[string][]routeCheck{"inside": {{Method: "tcp", Target: address}}}, 8)
			if !r.initialize(h) {
				t.Fatal("reference not initialized")
			}
			o, err := newPrivateAdaptiveOwner(r, strings.Repeat("b", 64), "WIFI", strings.Repeat("c", 64), nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(o.Close)
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			if stage == "root" {
				_ = entry.listener.Close()
			}
			if stage == "downstream" {
				_ = exit.listener.Close()
			}
			epoch, scope, _ := o.context()
			if !o.start("exact-root", epoch, scope, "inside", path) {
				t.Fatal("check not admitted")
			}
			report := awaitPrivateAdaptiveOwner(t, o)
			if report.Code != "check_failed" || report.CheckCode != "dial_failed" || report.Receipt != "" {
				t.Fatal("actual wire failure lost its generic outcome")
			}
			if stage == "root" {
				if report.IngressFailure == nil || *report.IngressFailure != (privateIngressFailure{1, 0, "tcp_refused"}) || entry.calls.Load() != 0 || exit.calls.Load() != 0 || target.calls.Load() != 0 {
					t.Fatal("root refusal did not precede every downstream hop")
				}
			} else if report.IngressFailure != nil || entry.calls.Load() != 1 {
				t.Fatal("downstream/CONNECT error was promoted to shared ingress refusal")
			}
			first := o.snapshot()
			for i := 0; i < 3; i++ {
				if o.snapshot() != first {
					t.Fatal("passive status read mutated the completed batch")
				}
			}
			if strings.Contains(first, "127.0.0.1") || strings.Contains(first, "connection refused") || strings.Contains(first, "Bad Gateway") {
				t.Fatal("raw transport detail leaked")
			}
			if !o.cancelProbe("exact-root", epoch, scope) || readPrivateAdaptiveOwner(t, o).IngressFailure != nil {
				t.Fatal("cancel retained ingress authority")
			}
		})
	}
}

func TestPrivateIngressRefusalCannotOutliveExactOwnerCompletion(t *testing.T) {
	for _, staleAtRelease := range []bool{false, true} {
		var f privateAdaptiveOwnerFixture
		f = newPrivateAdaptiveOwnerFixture(t, func(bool) (func(), bool) {
			return func() {
				if staleAtRelease {
					f.now.Add(30_000)
				}
			}, true
		})
		_ = f.entry.listener.Close()
		epoch, scope, _ := f.owner.context()
		if !f.owner.start("bounded", epoch, scope, "inside", f.path) {
			t.Fatal("check not admitted")
		}
		report := awaitPrivateAdaptiveOwner(t, f.owner)
		if staleAtRelease {
			if report.IngressFailure != nil || report.Code != "probe_unavailable" {
				t.Fatal("expired completion retained root attribution")
			}
		} else {
			if report.IngressFailure == nil {
				t.Fatal("actual root refusal was not observed")
			}
			f.now.Add(30_001)
			if readPrivateAdaptiveOwner(t, f.owner).IngressFailure != nil {
				t.Fatal("late polling renewed old ingress evidence")
			}
		}
	}
}

func TestCheckPlanV2IngressFailureIsOnlyTheDecisiveLeaf(t *testing.T) {
	checks := []routeCheck{{Method: "tcp", Target: "192.0.2.1:443"}, {Method: "tcp", Target: "192.0.2.2:443"}}
	p := checkPlanProgram(t, checks, []string{}, []routeCheckExpr{{Any: []routeCheckExpr{checkPlanLeaf("l0"), checkPlanLeaf("l1")}}})
	calls := 0
	evaluation := evaluateRouteCheckProfile(context.Background(), p.profile, func() int64 { return 1000 }, func() bool { return true }, func(context.Context, routeCheck) routeCheckProbeResult {
		calls++
		if calls == 1 {
			return routeCheckProbeResult{code: "dial_failed", complete: true, witness: true, ingressRefused: true}
		}
		return routeCheckProbeResult{code: "ok", complete: true, witness: true}
	})
	if evaluation.report.Outcome != checkTrue || evaluation.ingressRefused {
		t.Fatal("recovered alternative poisoned ingress")
	}
	calls = 0
	evaluation = evaluateRouteCheckProfile(context.Background(), p.profile, func() int64 { return 1000 }, func() bool { return true }, func(context.Context, routeCheck) routeCheckProbeResult {
		calls++
		if calls == 1 {
			return routeCheckProbeResult{code: "dial_failed", complete: true, witness: true, ingressRefused: true}
		}
		return routeCheckProbeResult{code: "dial_failed", complete: true, witness: true, ingressSucceeded: true}
	})
	if evaluation.report.Outcome != checkFalse || evaluation.ingressRefused {
		t.Fatal("later actual root success left an earlier leaf's shared failure authority")
	}
	ctx, cancel := context.WithCancel(context.Background())
	evaluation = evaluateRouteCheckProfile(ctx, p.profile, func() int64 { return 1000 }, func() bool { return true }, func(context.Context, routeCheck) routeCheckProbeResult {
		cancel()
		return routeCheckProbeResult{code: "dial_failed", complete: true, witness: true, ingressRefused: true}
	})
	if evaluation.report.Outcome != checkUnknown || evaluation.ingressRefused {
		t.Fatal("cancelled leaf retained attribution")
	}
	// The optional wire is finite metadata rather than an address/error carrier.
	raw, err := json.Marshal(privateIngressFailure{1, 0, "tcp_refused"})
	if err != nil || string(raw) != `{"schemaVersion":1,"hopIndex":0,"kind":"tcp_refused"}` {
		t.Fatal("optional report contract drift")
	}
}
