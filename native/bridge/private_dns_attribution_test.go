package bridge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	boxdns "github.com/sagernet/sing-box/dns"
	M "github.com/sagernet/sing/common/metadata"
)

// A fixture adapter preserves the actual configured route when DNS is
// healthy. Its admitted check can return a typed resolver failure without
// making a network request to an external DNS server.
type privateDNSFaultOutbound struct {
	adapter.Outbound
	name, address string
	fault         *atomic.Int32
	checks        *atomic.Int32
	lazyWrites    *atomic.Int32
	now           *atomic.Int64
}

func (d *privateDNSFaultOutbound) Start(stage adapter.StartStage) error {
	return adapter.LegacyStart(d.Outbound, stage)
}

func (d *privateDNSFaultOutbound) Close() error {
	if closer, ok := d.Outbound.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

type privateDNSFaultLazyConn struct {
	net.Conn
	err    error
	now    *atomic.Int64
	writes *atomic.Int32
	expire bool
}

func (*privateDNSFaultLazyConn) NeedHandshake() bool { return true }
func (c *privateDNSFaultLazyConn) Write([]byte) (int, error) {
	c.writes.Add(1)
	if c.expire {
		c.now.Add(3001)
	}
	return 0, c.err
}

func (d *privateDNSFaultOutbound) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	if dst.String() == d.name {
		d.checks.Add(1)
		switch d.fault.Load() {
		case 1:
			return nil, &net.DNSError{Err: "private-fixture-text", Name: "private-fixture.invalid", Server: "private-resolver", IsNotFound: true}
		case 2:
			return nil, &net.DNSError{Err: "private-fixture-text", Name: "private-fixture.invalid", Server: "private-resolver", IsTimeout: true}
		case 3:
			return nil, &net.DNSError{Err: "private-fixture-text", Name: "private-fixture.invalid", Server: "private-resolver"}
		case 4:
			return nil, errors.New("dns_timeout private-resolver private-fixture-text")
		case 5:
			d.now.Add(31_000)
			return nil, &net.DNSError{Err: "private-fixture-text", IsTimeout: true}
		case 11:
			return nil, fmt.Errorf("private-resolver: %w", boxdns.RcodeNameError)
		case 12:
			return nil, boxdns.RcodeRefused
		case 6, 7, 8, 9, 10, 13, 14:
			fault := d.fault.Load()
			conn, err := d.Outbound.DialContext(ctx, network, M.ParseSocksaddr(d.address))
			if err != nil {
				return nil, err
			}
			var failure error = &net.DNSError{Err: "private-fixture-text", IsTimeout: true}
			switch fault {
			case 8:
				failure = errors.New("dns_timeout private-resolver private-fixture-text")
			case 9:
				failure = &net.DNSError{Err: "private-fixture-text", Name: "private-fixture.invalid", IsNotFound: true}
			case 13:
				failure = fmt.Errorf("private-resolver: %w", boxdns.RcodeNameError)
			case 14:
				failure = boxdns.RcodeRefused
			case 10:
				failure = &net.DNSError{Err: "private-fixture-text", Server: "private-resolver"}
			}
			return &privateDNSFaultLazyConn{Conn: conn, err: failure, now: d.now, writes: d.lazyWrites, expire: fault == 7}, nil
		}
		dst = M.ParseSocksaddr(d.address)
	}
	return d.Outbound.DialContext(ctx, network, dst)
}

type privateDNSAttributionFixture struct {
	owner                         *privateAdaptiveOwner
	managed                       *privateAdaptiveOutbound
	now                           *atomic.Int64
	fault, dispatched, lazyWrites *atomic.Int32
	entry, exit                   *wireFixture
	path                          []string
	address, target               string
}

func newPrivateDNSAttributionFixture(t *testing.T, method string, composed bool) privateDNSAttributionFixture {
	t.Helper()
	echo := listenWire(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
	address := echo.listener.Addr().String()
	exit := httpWire(t, address, "", "")
	entry := socksWire(t, exit.listener.Addr().String())
	r, instance := privateAdaptiveOutboundFixture(t, map[string]string{"managed": "inside"}, nil)
	catalogue := privateAdaptiveOutboundCatalogue(t, r.ctx, instance.Router(), map[string]map[string]any{
		"entry": entry.node("socks", "entry"), "exit": exit.node("http", "exit"),
	})
	const dialTarget = "health-check.example.invalid:443"
	target := dialTarget
	if method != "tcp" {
		target = "https://health-check.example.invalid/"
	}
	path := []string{"entry", "exit"}
	checks := []routeCheck{{Method: method, Target: target}}
	program, err := newRouteCheckProgram(checks, nil)
	if err != nil {
		t.Fatal("fixture has invalid legacy check")
	}
	if composed {
		program = checkPlanProgram(t, checks, []string{"l0"}, []routeCheckExpr{})
	}
	var now atomic.Int64
	now.Store(bootMillis())
	lease := &leaseGuard{clock: now.Load}
	if err := lease.set(now.Load() + 1_000_000); err != nil {
		t.Fatal(err)
	}
	hub, err := newPrivateAdaptiveHubWithPrograms(catalogue, privateAdaptiveMetadata(t, [][]string{path}, "INTERNAL", []string{"TCP", "IPV4"}),
		map[string]*routeCheckProgram{"inside": program}, strings.Repeat("a", 64), "WIFI", 8, lease)
	if err != nil {
		t.Fatal("fixture hub failed", err)
	}
	cleanupPrivatePool(t, hub.pool)
	t.Cleanup(hub.Close)
	var fault, dispatched, lazyWrites atomic.Int32
	create := hub.create
	hub.create = func(ctx context.Context, hop, tag, previous string) (adapter.Outbound, error) {
		node, err := create(ctx, hop, tag, previous)
		if err != nil || hop != "exit" {
			return node, err
		}
		return &privateDNSFaultOutbound{Outbound: node, name: dialTarget, address: address, fault: &fault, checks: &dispatched, lazyWrites: &lazyWrites, now: &now}, nil
	}
	if !r.initialize(hub) {
		t.Fatal("fixture reference initialization failed")
	}
	owner, err := newPrivateAdaptiveOwner(r, strings.Repeat("b", 64), "WIFI", strings.Repeat("c", 64), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	return privateDNSAttributionFixture{owner: owner, managed: privateAdaptiveOutboundNode(t, instance, "managed"),
		now: &now, fault: &fault, dispatched: &dispatched, lazyWrites: &lazyWrites, entry: entry, exit: exit, path: path, address: address, target: target}
}

func TestPrivateLazyTLSHandshakeDNSFailureKeepsFiniteCauseWithoutProof(t *testing.T) {
	for _, method := range []string{"tls", "https_204"} {
		for _, composed := range []bool{false, true} {
			name := method + "/legacy"
			if composed {
				name = method + "/check-plan-v2"
			}
			t.Run(name, func(t *testing.T) {
				fixture := newPrivateDNSAttributionFixture(t, method, composed)
				owner, now := fixture.owner, fixture.now
				epoch, scope, _ := owner.context()
				for _, tc := range []struct {
					fault       int32
					code, cause string
				}{
					{6, "dial_failed", "dns_timeout"}, {9, "dial_failed", "dns_not_found"}, {10, "dial_failed", "dns_failed"},
					{8, "tls_failed", ""}, {13, "dial_failed", "dns_not_found"}, {14, "dial_failed", "dns_failed"},
				} {
					fixture.fault.Store(tc.fault)
					now.Add(1)
					request := fmt.Sprintf("lazy-tls-%d", tc.fault)
					if !owner.start(request, epoch, scope, "inside", fixture.path) {
						t.Fatal("lazy TLS check not admitted")
					}
					report := awaitPrivateAdaptiveOwner(t, owner)
					if report.Code != "check_failed" || report.CheckCode != tc.code || report.CheckCause != tc.cause || report.CheckCompletedBootMS != now.Load() ||
						report.IngressFailure != nil || report.Receipt != "" || report.GroupSelected || owner.commit(request, strings.Repeat("d", 64), epoch, scope, 1000) {
						t.Fatal("TLS handshake failure escaped its exact finite classification")
					}
					if composed && (report.CheckPlan == nil || report.CheckPlan.Outcome != checkFalse || len(report.CheckPlan.Leaves) != 1 || report.CheckPlan.Leaves[0].Code != tc.code) {
						t.Fatal("composed check lost its actual failed TLS leaf")
					}
					if raw := owner.snapshot(); strings.Contains(raw, "private-fixture") || strings.Contains(raw, "private-resolver") || strings.Contains(raw, "health-check.example.invalid") {
						t.Fatal("private TLS/DNS error text or target leaked")
					}
				}
				// The outer owner still has time, but its single primitive's
				// BOOTTIME deadline is exceeded during the first TLS write.
				fixture.fault.Store(7)
				if !owner.start("late-lazy-tls", epoch, scope, "inside", fixture.path) {
					t.Fatal("late TLS fixture not admitted")
				}
				if report := awaitPrivateAdaptiveOwner(t, owner); report.Code != "probe_unavailable" || report.CheckCause != "" || report.Receipt != "" || report.GroupSelected {
					t.Fatal("late TLS handshake published DNS attribution or selection")
				}
				if fixture.dispatched.Load() != 7 || fixture.lazyWrites.Load() != 7 || fixture.entry.calls.Load() != 7 || fixture.exit.calls.Load() != 7 {
					t.Fatal("TLS/DNS failure created an additional dispatch or write")
				}
			})
		}
	}
}

func TestPrivateDNSRcodeRequiresTypedFailure(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{boxdns.RcodeNameError, "dns_not_found"},
		{fmt.Errorf("private-fixture: %w", boxdns.RcodeError(2)), "dns_failed"},
		{boxdns.RcodeRefused, "dns_failed"},
		{boxdns.RcodeSuccess, ""},
		{boxdns.RcodeError(-1), ""},
		{boxdns.RcodeError(4096), ""},
		{errors.New("NXDOMAIN"), ""},
		{errors.New("private-resolver: REFUSED"), ""},
	} {
		if got := routeDNSFailureCause(tc.err); got != tc.want {
			t.Fatalf("unexpected attribution %q, want %q", got, tc.want)
		}
	}
}

func TestPrivateDNSWitnessFollowsOnlyDecisiveFailures(t *testing.T) {
	checks := []routeCheck{{Method: "tcp", Target: "192.0.2.1:443"}, {Method: "tcp", Target: "192.0.2.2:443"}}
	p := checkPlanProgram(t, checks, []string{}, []routeCheckExpr{{Any: []routeCheckExpr{checkPlanLeaf("l0"), checkPlanLeaf("l1")}}})
	for _, dns := range []int{0, 1} {
		for _, recovered := range []bool{false, true} {
			calls := 0
			result := evaluateProfileWitness(context.Background(), p.profile, func() int64 { return 1000 }, func() bool { return true }, true, func(_ context.Context, check routeCheck) routeCheckProbeResult {
				calls++
				if check.Target == checks[dns].Target {
					return routeCheckProbeResult{code: "dial_failed", cause: "dns_timeout", complete: true, witness: true}
				}
				if recovered {
					return routeCheckProbeResult{code: "ok", complete: true, witness: true}
				}
				return routeCheckProbeResult{code: "dial_failed", complete: true, witness: true}
			})
			if recovered {
				if result.report.Outcome != checkTrue || result.witness >= 0 || calls != 2-dns {
					t.Fatal("a recovered alternative retained a DNS failure or lost short circuiting")
				}
			} else if calls != 2 || result.report.Outcome != checkFalse || result.witness != dns || result.report.Leaves[dns].cause != "dns_timeout" {
				t.Fatal("the order of two required failures changed DNS attribution")
			}
		}
	}
}

func TestPrivateAdmittedDNSFailureKeepsFiniteCauseWithoutRootRefusalOrProof(t *testing.T) {
	for _, composed := range []bool{false, true} {
		name := "legacy"
		if composed {
			name = "check-plan-v2"
		}
		t.Run(name, func(t *testing.T) {
			fixture := newPrivateDNSAttributionFixture(t, "tcp", composed)
			owner, now, fault, dispatched := fixture.owner, fixture.now, fixture.fault, fixture.dispatched
			path, address, target := fixture.path, fixture.address, fixture.target
			epoch, scope, _ := owner.context()
			if !owner.start("initial", epoch, scope, "inside", path) {
				t.Fatal("initial check not admitted")
			}
			proof := awaitPrivateAdaptiveOwner(t, owner)
			if proof.Code != "verified" || proof.CheckCause != "" || !owner.commit("initial", proof.Receipt, epoch, scope, 1000) {
				t.Fatal("actual healthy path did not establish selection")
			}
			flow, err := fixture.managed.DialContext(context.Background(), "tcp", M.ParseSocksaddr(address))
			if err != nil {
				t.Fatal(err)
			}
			defer flow.Close()
			privateAdaptiveEcho(t, flow, "before-dns-failure")
			for _, tc := range []struct {
				fault int32
				cause string
			}{{1, "dns_not_found"}, {2, "dns_timeout"}, {3, "dns_failed"}, {4, ""}, {6, "dns_timeout"}, {11, "dns_not_found"}, {12, "dns_failed"}} {
				fault.Store(tc.fault)
				now.Add(1)
				request := fmt.Sprintf("dns-%d", tc.fault)
				if !owner.start(request, epoch, scope, "inside", path) {
					t.Fatal("fresh same-scope check not admitted")
				}
				report := awaitPrivateAdaptiveOwner(t, owner)
				if report.Code != "check_failed" || report.CheckCode != "dial_failed" || report.CheckCause != tc.cause || report.CheckCompletedBootMS != now.Load() ||
					report.IngressFailure != nil || report.Receipt != "" || !report.GroupSelected || owner.commit(request, proof.Receipt, epoch, scope, 1000) {
					t.Fatal("typed or untyped DNS check escaped its finite negative observation")
				}
				if raw := owner.snapshot(); strings.Contains(raw, "private-fixture") || strings.Contains(raw, "private-resolver") || strings.Contains(raw, target) {
					t.Fatal("private DNS error or target leaked in report")
				}
			}
			fault.Store(1)
			if !owner.start("cancel-dns", epoch, scope, "inside", path) || awaitPrivateAdaptiveOwner(t, owner).CheckCause != "dns_not_found" ||
				!owner.cancelProbe("cancel-dns", epoch, scope) || readPrivateAdaptiveOwner(t, owner).CheckCause != "" {
				t.Fatal("cancel retained DNS attribution")
			}
			fault.Store(2)
			if !owner.start("expire-dns", epoch, scope, "inside", path) || awaitPrivateAdaptiveOwner(t, owner).CheckCause != "dns_timeout" {
				t.Fatal("fresh DNS failure missing before expiration")
			}
			now.Add(30_001)
			if report := readPrivateAdaptiveOwner(t, owner); report.Code != "probe_unavailable" || report.CheckCause != "" || !report.GroupSelected {
				t.Fatal("expired DNS observation remained visible or retired the selected route")
			}
			fault.Store(5)
			if !owner.start("late-dns", epoch, scope, "inside", path) {
				t.Fatal("late-completion fixture not admitted")
			}
			if report := awaitPrivateAdaptiveOwner(t, owner); report.Code != "probe_unavailable" || report.CheckCause != "" || report.Receipt != "" {
				t.Fatal("deadline-expired adapter outcome published DNS attribution")
			}
			if dispatched.Load() != 11 {
				t.Fatal("DNS observation created an unapproved additional check")
			}
			privateAdaptiveEcho(t, flow, "dns-failure-only-preserves-existing-flow")
		})
	}
}
