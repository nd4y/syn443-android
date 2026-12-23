package bridge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

type routeFamilyRefusalConn struct{ net.Conn }

func (routeFamilyRefusalConn) NeedHandshake() bool { return true }
func (routeFamilyRefusalConn) Write([]byte) (int, error) {
	return 0, fmt.Errorf("lazy detour: %w", C.ErrSOCKS4AddressFamily)
}

func TestRouteProbeSOCKS4FamilyRefusalIsIncomplete(t *testing.T) {
	check := routeCheck{Method: "tcp", Target: "[2001:db8::9]:443"}
	for _, tc := range []struct {
		name     string
		err      error
		cancel   bool
		complete bool
		code     string
		cause    string
	}{
		{"direct", C.ErrSOCKS4AddressFamily, false, false, "unsupported", ""},
		{"wrapped", fmt.Errorf("detour: %w", C.ErrSOCKS4AddressFamily), false, false, "unsupported", ""},
		{"same text", errors.New(C.ErrSOCKS4AddressFamily.Error()), false, true, "dial_failed", ""},
		{"peer refused", syscall.ECONNREFUSED, false, true, "dial_failed", "connection_refused"},
		{"cancelled during dial", C.ErrSOCKS4AddressFamily, true, false, "cancelled", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			out := routeTestOutbound{dial: func(_ context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
				calls++
				if network != "tcp" || !dst.Addr.Is6() {
					t.Fatal("probe changed the requested network or family")
				}
				if tc.cancel {
					cancel()
				}
				return nil, tc.err
			}}
			runner := newRouteRunner(ctx, func(tag string) (adapter.Outbound, bool) { return out, tag == "legacy" })
			runner.nodes = map[string]routeNode{"legacy": {ID: "hop", Kind: "socks"}}
			result := runner.runPlan(ctx, routePlan{ID: "route-1", Outbound: "legacy", Checks: []routeCheck{check}})
			if calls != 1 || result.OK || result.Complete != tc.complete || result.Code != tc.code || result.Cause != tc.cause ||
				(len(result.Path) != 0) != tc.complete || result.AttemptedChecks != 0 {
				t.Fatalf("unexpected route attribution: code=%s complete=%t calls=%d", result.Code, result.Complete, calls)
			}
		})
	}
	for _, probe := range []routeCheck{check, {Method: "ssh_banner", Target: check.Target}, {Method: "tls", Target: "https://probe.example.invalid/"}} {
		t.Run("lazy "+probe.Method, func(t *testing.T) {
			conn, peer := net.Pipe()
			defer peer.Close()
			code, complete := probeRoute(context.Background(), func(context.Context, string, M.Socksaddr) (net.Conn, error) {
				return routeFamilyRefusalConn{conn}, nil
			}, probe)
			if complete || code != "unsupported" {
				t.Fatal("local rejection on first write was attributed to the peer", code)
			}
		})
	}
}
