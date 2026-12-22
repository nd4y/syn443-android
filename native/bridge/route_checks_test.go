package bridge

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func routeTestDial(ctx context.Context, _ string, d M.Socksaddr) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", d.String())
}
func TestRouteProbeUsesChosenDialerWithoutDirectFallback(t *testing.T) {
	calls := 0
	dial := func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		calls++
		a, b := net.Pipe()
		go func() { defer b.Close(); _, _ = io.WriteString(b, "SSH-2.0-synthetic\r\n") }()
		return a, nil
	}
	code, complete := probeRoute(context.Background(), dial, routeCheck{Method: "ssh_banner", Target: "192.0.2.11:22"})
	if code != "ok" || !complete || calls != 1 {
		t.Fatal("selected dialer was not used")
	}
	code, complete = probeRoute(context.Background(), func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		return nil, errors.New("private endpoint must not escape")
	}, routeCheck{Method: "tcp", Target: "192.0.2.11:22"})
	if code != "dial_failed" || !complete {
		t.Fatal("failed path silently escaped or error text leaked")
	}
}
func TestRouteTLSStrict204AndCertificateFailures(t *testing.T) {
	var status atomic.Int32
	status.Store(204)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(int(status.Load())) }))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	code, complete := probeRouteWithRoots(context.Background(), routeTestDial, routeCheck{Method: "https_204", Target: server.URL}, roots)
	if code != "ok" || !complete {
		t.Fatalf("trusted204 rejected: %s", code)
	}
	status.Store(302)
	code, _ = probeRouteWithRoots(context.Background(), routeTestDial, routeCheck{Method: "https_204", Target: server.URL}, roots)
	if code != "http_response_mismatch" {
		t.Fatal("redirect accepted")
	}
	code, _ = probeRoute(context.Background(), routeTestDial, routeCheck{Method: "tls", Target: server.URL})
	if code != "tls_failed" {
		t.Fatal("untrusted TLS accepted")
	}
}

func TestRouteFailureCauseUsesTypesAndDropsPrivateText(t *testing.T) {
	for _, tc := range []struct {
		code, want string
		err        error
	}{
		{"dial_failed", "dns_not_found", &net.DNSError{IsNotFound: true, Name: "private.invalid"}},
		{"dial_failed", "dns_timeout", &net.DNSError{IsTimeout: true}},
		{"dial_failed", "dns_failed", &net.DNSError{IsTemporary: true}},
		{"dial_failed", "connection_refused", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}},
		{"dial_failed", "timeout", context.DeadlineExceeded},
		{"tls_failed", "timeout", context.DeadlineExceeded},
		{"tls_failed", "certificate_name_mismatch", x509.HostnameError{Certificate: &x509.Certificate{}, Host: "private.invalid"}},
		{"tls_failed", "certificate_untrusted", x509.UnknownAuthorityError{}},
		{"tls_failed", "certificate_not_current", x509.CertificateInvalidError{Cert: &x509.Certificate{}, Reason: x509.Expired}},
		{"dial_failed", "", errors.New("private.invalid: connection refused")},
		{"tls_failed", "", syscall.ECONNREFUSED},
	} {
		var cause string
		setRouteFailureCause(&cause, tc.code, fmt.Errorf("private diagnostic: %w", tc.err))
		if cause != tc.want {
			t.Errorf("%s: got %q, expected %q", tc.code, cause, tc.want)
		}
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("untrusted TLS reached HTTP") }))
	defer server.Close()
	var cause string
	code, complete := probeRouteWithDetail(context.Background(), routeTestDial, routeCheck{Method: "tls", Target: server.URL}, x509.NewCertPool(), bootMillis, &cause)
	if code != "tls_failed" || !complete || cause != "certificate_untrusted" {
		t.Fatal("real untrusted handshake lost its stage or cause")
	}
	now := int64(100)
	dial := func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		now += 4000
		return nil, syscall.ECONNREFUSED
	}
	code, complete = probeRouteWithDetail(context.Background(), dial, routeCheck{Method: "tcp", Target: "192.0.2.1:443"}, nil, func() int64 { return now }, &cause)
	if complete || code != "check_timeout" || cause != "" {
		t.Fatal("an expired probe retained a failure cause")
	}
}

func TestExitIPRejectsEmptyAndRepeatedCacheOrEncodingFields(t *testing.T) {
	for _, tc := range []struct {
		name, header, second string
	}{
		{"empty_age", "Age", ""},
		{"masked_age", "Age", "120"},
		{"empty_encoding", "Content-Encoding", ""},
		{"masked_encoding", "Content-Encoding", "gzip"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const expected = "192.0.2.9"
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Add(tc.header, "")
				if tc.second != "" {
					w.Header().Add(tc.header, tc.second)
				}
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, expected)
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			check := routeCheck{Method: "https_exit_ip", Target: server.URL, ExpectedIP: expected}
			code, complete := probeRouteWithRoots(t.Context(), routeTestDial, check, roots)
			if code != "exit_evidence_invalid" || !complete || requests.Load() != 1 {
				t.Fatalf("ambiguous exit proof: code=%s complete=%t requests=%d", code, complete, requests.Load())
			}
		})
	}
}

func TestRouteExitProofRequiresExactIPFromFreshVerifiedHTTPSResponse(t *testing.T) {
	for _, tc := range []struct {
		name, expected, body, header, want string
		status                             int
	}{
		{"ipv4", "192.0.2.9", "192.0.2.9\n", "", "ok", 200},
		{"ipv6 equivalent", "2001:db8::1", "2001:0DB8:0:0:0:0:0:1\r\n", "", "ok", 200},
		{"wrong exit", "192.0.2.9", "192.0.2.10", "", "exit_ip_mismatch", 200},
		{"successful website", "192.0.2.9", "reachable", "", "exit_evidence_invalid", 200},
		{"redirect", "192.0.2.9", "192.0.2.9", "", "exit_evidence_invalid", 302},
		{"cached response", "192.0.2.9", "192.0.2.9", "Age", "exit_evidence_invalid", 200},
		{"encoded response", "192.0.2.9", "192.0.2.9", "Content-Encoding", "exit_evidence_invalid", 200},
		{"oversized", "192.0.2.9", strings.Repeat("1", 48), "", "exit_evidence_invalid", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Cache-Control") != "no-cache, no-store" || r.Header.Get("Accept-Encoding") != "identity" {
					w.WriteHeader(400)
					return
				}
				requests.Add(1)
				w.Header().Set("Location", "/should-not-follow")
				if tc.header != "" {
					w.Header().Set(tc.header, "1")
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			check := routeCheck{Method: "https_exit_ip", Target: server.URL, ExpectedIP: tc.expected}
			if code, complete := probeRouteWithRoots(context.Background(), routeTestDial, check, roots); code != tc.want || !complete || requests.Load() != 1 {
				t.Fatalf("unexpected proof: code=%s complete=%t requests=%d", code, complete, requests.Load())
			}
			if code, _ := probeRoute(context.Background(), routeTestDial, check); code != "tls_failed" || requests.Load() != 1 {
				t.Fatalf("untrusted origin reached the proof endpoint: %s", code)
			}
		})
	}
}
func TestRoutePlansRejectUnsupportedOversizedAndCredentialTargets(t *testing.T) {
	// Synthetic userinfo is constructed by the URL library: no credential URL is shipped in source.
	credentialTarget := (&url.URL{Scheme: "https", Host: "example.org", User: url.UserPassword("fixture-user", "fixture-pass")}).String()
	for _, c := range []routeCheck{{Method: "icmp", Target: "192.0.2.1"}, {Method: "https_204", Target: "http://example.org"}, {Method: "https_204", Target: credentialTarget}, {Method: "tcp", Target: "example.org:0"}, {Method: "tcp", Target: "example.org:65536"}, {Method: "tcp", Target: "example.org:ssh"}, {Method: "tls", Target: "https://example.org:65536"}, {Method: "tcp", Target: strings.Repeat("x", 2049)}} {
		if validRouteCheck(c) {
			t.Fatal("invalid check admitted")
		}
	}
	p := routePlan{ID: "route-1", Outbound: "test", Checks: []routeCheck{{Method: "tcp", Target: "example.org:443"}}}
	if !validRouteRequest(routeRequest{"job", []routePlan{p}}) || validRouteRequest(routeRequest{"job", []routePlan{p, p}}) {
		t.Fatal("duplicate boundary invalid")
	}
}

type routeTestOutbound struct {
	adapter.Outbound
	dial routeDial
}

func (o routeTestOutbound) DialContext(c context.Context, n string, a M.Socksaddr) (net.Conn, error) {
	return o.dial(c, n, a)
}

type routeTestGroup struct {
	routeTestOutbound
	selected func() string
}

func (o routeTestGroup) Now() string { return o.selected() }

type routeTestClose struct {
	net.Conn
	onClose func()
}

func (c routeTestClose) Close() error {
	c.onClose()
	return c.Conn.Close()
}

func TestRouteCheckRetiresPathThatChangesDuringDial(t *testing.T) {
	for _, test := range []struct {
		name    string
		move    bool
		restore bool
	}{
		{name: "stable"},
		{name: "changed", move: true},
		{name: "returned_before_report", move: true, restore: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var alternate atomic.Bool
			group := routeTestGroup{
				routeTestOutbound: routeTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
					client, peer := net.Pipe()
					t.Cleanup(func() { _ = peer.Close() })
					alternate.Store(test.move)
					if test.restore {
						return routeTestClose{Conn: client, onClose: func() { alternate.Store(false) }}, nil
					}
					return client, nil
				}},
				selected: func() string {
					if alternate.Load() {
						return "reserve"
					}
					return "primary"
				},
			}
			runner := newRouteRunner(context.Background(), func(tag string) (adapter.Outbound, bool) {
				if tag == "group" {
					return group, true
				}
				return routeTestOutbound{}, true
			})
			runner.nodes = map[string]routeNode{
				"group":   {ID: "route-1"},
				"primary": {ID: "route-2"},
				"reserve": {ID: "route-3"},
			}
			result := runner.runPlan(context.Background(), routePlan{
				ID: "route-1", Outbound: "group",
				Checks: []routeCheck{{Method: "tcp", Target: "192.0.2.1:443"}},
			})
			if !test.move {
				if !result.OK || !result.Complete || result.Code != "ok" || strings.Join(result.Path, "/") != "route-1/route-2" {
					t.Fatal("stable path did not retain successful evidence")
				}
				return
			}
			if result.OK || result.Complete || result.Code != "path_changed" || len(result.Path) != 0 {
				t.Fatal("changed path published attributed route evidence")
			}
		})
	}
}

func TestCancelledUninterruptibleRouteCannotAdmitAnotherBatchOrPublishLate(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	o := routeTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		close(entered)
		<-release
		return nil, errors.New("test")
	}}
	runner := newRouteRunner(context.Background(), func(string) (adapter.Outbound, bool) { return o, true })
	raw := `{"request":"first","routes":[{"id":"route-1","outbound":"test","checks":[{"method":"tcp","target":"192.0.2.1:443"}]}]}`
	if !runner.start(raw) {
		t.Fatal("start rejected")
	}
	<-entered
	runner.stop()
	if runner.start(raw) {
		t.Fatal("cancelled blocked batch expanded worker count")
	}
	close(release)
	deadline := time.Now().Add(time.Second)
	for {
		runner.mu.Lock()
		busy := runner.busy
		runner.mu.Unlock()
		if !busy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("worker did not drain")
		}
		time.Sleep(time.Millisecond)
	}
	var report routeReport
	if json.Unmarshal([]byte(runner.snapshot()), &report) != nil || report.Request != "" || len(report.Results) != 0 {
		t.Fatal("late cancelled result published")
	}
}
func TestParentCancellationIsIncompleteNotAProxyFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code, complete := probeRoute(ctx, func(c context.Context, _ string, _ M.Socksaddr) (net.Conn, error) { return nil, c.Err() }, routeCheck{Method: "tcp", Target: "192.0.2.1:443"})
	if code != "cancelled" || complete {
		t.Fatal("cancellation poisoned path health")
	}
}

func TestRouteDialReturningAfterItsDeadlineCannotBecomeSuccess(t *testing.T) {
	var peer net.Conn
	var elapsed int64 = 100
	dial := func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
		<-ctx.Done()
		elapsed += 4000
		a, b := net.Pipe()
		peer = b
		return a, nil
	}
	// The boot-time budget makes late observations incomplete, including when
	// a suspended or uncooperative dial returns a connection after cancellation.
	parent, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	code, complete := probeRouteWithClock(parent, dial, routeCheck{Method: "tcp", Target: "192.0.2.1:443"}, nil, func() int64 { return elapsed })
	if peer != nil {
		peer.Close()
	}
	if code != "check_timeout" || complete {
		t.Fatal("late dial invented a passing observation")
	}
}

type earlyRouteConn struct {
	net.Conn
	peer   net.Conn
	writes int
}

func (c *earlyRouteConn) NeedHandshake() bool { return c.writes == 0 }
func (c *earlyRouteConn) Write(b []byte) (int, error) {
	if len(b) != 0 {
		return c.Conn.Write(b)
	}
	c.writes++
	go func() { defer c.peer.Close(); _, _ = io.WriteString(c.peer, "SSH-2.0-after-proxy-handshake\r\n") }()
	return 0, nil
}
func TestRouteSSHFlushesLazyProxyRequestBeforeReadingServerBanner(t *testing.T) {
	a, b := net.Pipe()
	early := &earlyRouteConn{Conn: a, peer: b}
	code, complete := probeRoute(context.Background(), func(context.Context, string, M.Socksaddr) (net.Conn, error) { return early, nil }, routeCheck{Method: "ssh_banner", Target: "192.0.2.9:22"})
	if code != "ok" || !complete || early.writes != 1 {
		t.Fatal("server-first probe did not complete its lazy proxy handshake")
	}
}

func TestRouteSuspendCannotRefreshAnOldBufferedSuccess(t *testing.T) {
	var now int64 = 100
	dial := func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		a, b := net.Pipe()
		now += 60_000
		go b.Close()
		return a, nil
	}
	code, complete := probeRouteWithClock(context.Background(), dial, routeCheck{Method: "tcp", Target: "192.0.2.1:443"}, nil, func() int64 { return now })
	if code != "check_timeout" || complete {
		t.Fatal("suspend converted old data into a fresh success")
	}
}
func TestRouteLeaseExpiryAfterDialCannotPublishSuccess(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	outbound := routeTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		a, b := net.Pipe()
		allowed.Store(false)
		go b.Close()
		return a, nil
	}}
	r := newRouteRunner(context.Background(), func(string) (adapter.Outbound, bool) { return outbound, true })
	r.limit = func() time.Duration {
		if allowed.Load() {
			return 30 * time.Second
		}
		return 0
	}
	result := r.runPlan(context.Background(), routePlan{ID: "route-1", Outbound: "test", Checks: []routeCheck{{Method: "tcp", Target: "192.0.2.1:443"}}})
	if result.OK || result.Complete || result.Code != "cancelled" {
		t.Fatal("expired authorization published route readiness")
	}
}
func TestRouteExpiredBootBudgetDoesNotDialAndProbePanicCannotKillOtherRoute(t *testing.T) {
	calls := 0
	outbound := routeTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		calls++
		panic("synthetic probe failure")
	}}
	r := newRouteRunner(context.Background(), func(string) (adapter.Outbound, bool) { return outbound, true })
	p := routePlan{ID: "route-1", Outbound: "test", Checks: []routeCheck{{Method: "tcp", Target: "192.0.2.1:443"}}}
	closed := r.runPlan(context.WithValue(context.Background(), routeDeadlineKey{}, bootMillis()-1), p)
	if closed.OK || closed.Complete || calls != 0 {
		t.Fatal("expired batch admitted work")
	}
	failed := r.runPlan(context.Background(), p)
	if failed.OK || failed.Complete || failed.Code != "probe_unavailable" {
		t.Fatal("probe panic was not contained")
	}
	r.lookup = func(string) (adapter.Outbound, bool) {
		return routeTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
			a, b := net.Pipe()
			go b.Close()
			return a, nil
		}}, true
	}
	if next := r.runPlan(context.Background(), p); !next.OK || !next.Complete {
		t.Fatal("one probe exception poisoned independent work")
	}
}

func TestRouteHTTPSMethodsUseFinalResponseAfterEarlyHints(t *testing.T) {
	for _, tc := range []struct {
		name, method, body string
		status             int
	}{
		{"status", "https_status", "", http.StatusAccepted},
		{"no-content", "https_204", "", http.StatusNoContent},
		{"exit-ip", "https_exit_ip", "192.0.2.8", http.StatusOK},
		{"exit-country", "https_exit_country", `{"ip":"192.0.2.8","country":"DE"}`, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Link", "</style.css>; rel=preload")
				for i := 0; i < maxRouteInformationalResponses; i++ {
					w.WriteHeader(http.StatusEarlyHints)
				}
				w.Header().Del("Link")
				if tc.body != "" {
					w.Header().Set("Content-Length", fmt.Sprint(len(tc.body)))
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			check := routeCheck{Method: tc.method, Target: server.URL}
			switch tc.method {
			case "https_status":
				check.HTTPMethod, check.ExpectedStatus = http.MethodHead, tc.status
			case "https_exit_ip":
				check.ExpectedIP = "192.0.2.8"
			case "https_exit_country":
				check.ExpectedExitClass = "NON_RU"
			}
			dials := 0
			dial := func(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
				dials++
				if network != "tcp" || "https://"+target.String() != server.URL {
					return nil, errors.New("wrong route check destination")
				}
				return routeTestDial(ctx, network, target)
			}
			code, complete := probeRouteWithRoots(context.Background(), dial, check, roots)
			if code != "ok" || !complete || calls.Load() != 1 || dials != 1 {
				t.Fatalf("final proof: code=%s complete=%t requests=%d dials=%d", code, complete, calls.Load(), dials)
			}
		})
	}
}

func TestRouteEarlyHintsCannotSupplyFinalEvidenceOrRenewHeaderBudget(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		hints, headerBytes, status int
	}{
		{"wrong final", 1, 0, http.StatusFound},
		{"switching protocols", 1, 0, http.StatusSwitchingProtocols},
		{"too many informational responses", maxRouteInformationalResponses + 1, 0, http.StatusNoContent},
		{"shared header limit", 3, 3000, http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Hint", strings.Repeat("x", tc.headerBytes))
				for i := 0; i < tc.hints; i++ {
					w.WriteHeader(http.StatusEarlyHints)
				}
				w.Header().Del("X-Hint")
				w.WriteHeader(tc.status)
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			for _, check := range []routeCheck{
				{Method: "https_status", Target: server.URL, HTTPMethod: http.MethodGet, ExpectedStatus: 204},
				{Method: "https_204", Target: server.URL},
				{Method: "https_exit_ip", Target: server.URL, ExpectedIP: "192.0.2.8"},
				{Method: "https_exit_country", Target: server.URL, ExpectedExitClass: "NON_RU"},
			} {
				code, complete := probeRouteWithRoots(context.Background(), routeTestDial, check, roots)
				expected := "response_failed"
				if tc.headerBytes == 0 && tc.hints <= maxRouteInformationalResponses {
					expected = "http_response_mismatch"
					if check.ExpectedIP != "" || check.ExpectedExitClass != "" {
						expected = "exit_evidence_invalid"
					}
				}
				if code != expected || !complete {
					t.Fatalf("%s returned %s complete=%t, expected %s", check.Method, code, complete, expected)
				}
			}
		})
	}
}
