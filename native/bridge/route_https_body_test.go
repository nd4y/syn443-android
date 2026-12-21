package bridge

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func httpsBodyFixtureDigest(body string) string {
	digest := sha256.Sum256([]byte(body))
	return hex.EncodeToString(digest[:])
}

func TestHTTPSBodyWireStrictAndProgramEquality(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	base := `{"method":"https_body","target":"https://example.invalid/health?q=1"`
	valid := base + `,"expected_body_sha256":"` + digest + `"}`
	var check routeCheck
	if json.Unmarshal([]byte(valid), &check) != nil || !validRouteCheck(check) || check.ExpectedBodySHA256 != digest {
		t.Fatal("valid exact body predicate lost")
	}
	encoded, err := json.Marshal(check)
	var again routeCheck
	if err != nil || string(encoded) != valid || json.Unmarshal(encoded, &again) != nil || again != check {
		t.Fatal("body predicate did not round-trip")
	}
	for _, target := range []string{"https://example.invalid", "https://example.invalid:8443/check?a=1", "https://[2001:db8::1]/health"} {
		candidate := check
		candidate.Target = target
		if !validRouteCheck(candidate) {
			t.Fatal("existing HTTPS URI grammar narrowed")
		}
	}
	for _, target := range []string{"http://example.invalid/", "https://EXAMPLE.invalid/", "https://example.invalid/#fragment", "https://user@example.invalid/", "https://example.invalid/%gg", "https://example.invalid:0/"} {
		candidate := check
		candidate.Target = target
		if validRouteCheck(candidate) {
			t.Fatal("invalid HTTPS target admitted")
		}
	}
	for _, raw := range []string{
		base + `}`,
		base + `,"expected_body_sha256":null}`,
		base + `,"expected_body_sha256":123}`,
		base + `,"expected_body_sha256":{}}`,
		base + `,"expected_body_sha256":""}`,
		base + `,"expected_body_sha256":"` + digest[:63] + `"}`,
		base + `,"expected_body_sha256":"` + digest + `a"}`,
		base + `,"expected_body_sha256":"` + strings.ToUpper(digest) + `"}`,
		base + `,"expected_body_sha256":"` + digest[:63] + `g"}`,
		base + `,"expected_body_sha256":" ` + digest + `"}`,
		base + `,"Expected_Body_SHA256":"` + digest + `"}`,
		strings.TrimSuffix(valid, "}") + `,"expected_body_sha256":"` + digest + `"}`,
		strings.TrimSuffix(valid, "}") + `,"expected_body_sha\u0032\u0035\u0036":"` + digest + `"}`,
		strings.TrimSuffix(valid, "}") + `,"expected_ip":""}`,
		strings.TrimSuffix(valid, "}") + `,"expected_exit_class":""}`,
		strings.TrimSuffix(valid, "}") + `,"http_method":"GET"}`,
		strings.TrimSuffix(valid, "}") + `,"expected_status":200}`,
		strings.TrimSuffix(valid, "}") + `,"unknown":""}`,
		`{"method":"https_204","target":"https://example.invalid/","expected_body_sha256":""}`,
		`{"method":"tls","target":"https://example.invalid/","expected_body_sha256":"` + digest + `"}`,
		valid + ` {}`,
	} {
		candidate := check
		if json.Unmarshal([]byte(raw), &candidate) == nil || candidate != check {
			t.Fatal("foreign, malformed or duplicate predicate admitted or mutated receiver")
		}
	}
	for _, candidate := range []routeCheck{
		{Method: "https_body", Target: check.Target},
		{Method: "https_body", Target: check.Target, ExpectedBodySHA256: digest, HTTPMethod: "GET"},
		{Method: "https_body", Target: check.Target, ExpectedBodySHA256: digest, ExpectedStatus: 200},
		{Method: "https_body", Target: check.Target, ExpectedBodySHA256: digest, ExpectedIP: "192.0.2.8"},
		{Method: "https_body", Target: check.Target, ExpectedBodySHA256: digest, ExpectedExitClass: "RU"},
		{Method: "https_204", Target: check.Target, ExpectedBodySHA256: digest},
	} {
		if validRouteCheck(candidate) {
			t.Fatal("typed candidate bypassed exact predicate admission")
		}
	}
	changed := check
	changed.ExpectedBodySHA256 = strings.Repeat("cd", 32)
	legacy, err := newRouteCheckProgram([]routeCheck{check}, nil)
	same, sameErr := newRouteCheckProgram([]routeCheck{again}, nil)
	other, otherErr := newRouteCheckProgram([]routeCheck{changed}, nil)
	if err != nil || sameErr != nil || otherErr != nil || !legacy.equal(same) || legacy.equal(other) || legacy.hash == other.hash {
		t.Fatal("legacy approved program ignored the exact digest")
	}
	v2 := checkPlanProgram(t, []routeCheck{check}, []string{"l0"}, []routeCheckExpr{})
	v2Same := checkPlanProgram(t, []routeCheck{again}, []string{"l0"}, []routeCheckExpr{})
	v2Other := checkPlanProgram(t, []routeCheck{changed}, []string{"l0"}, []routeCheckExpr{})
	if !v2.equal(v2Same) || v2.equal(v2Other) || v2.hash == v2Other.hash || v2.allChecks()[0] != check {
		t.Fatal("V2 approved program ignored the exact digest")
	}
	old := routeCheck{Method: "https_status", Target: "https://example.invalid/", HTTPMethod: "GET", ExpectedStatus: 200}
	encoded, err = json.Marshal(old)
	if err != nil || string(encoded) != `{"method":"https_status","target":"https://example.invalid/","http_method":"GET","expected_status":200}` {
		t.Fatal("legacy status wire bytes changed")
	}
}

func TestHTTPSBodyUsesSelectedTrustedTLSAndExactBytes(t *testing.T) {
	body := "known\x00raw\xff\r\n"
	var requests, unexpected atomic.Int32
	service := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Accept-Encoding") != "identity" || r.Header.Get("Cache-Control") != "no-cache, no-store" {
			t.Error("probe request constraints lost")
		}
		requests.Add(1)
		var payload string
		switch r.URL.Path {
		case "/exact":
			payload = body
		case "/changed":
			payload = "X" + body[1:]
		case "/captcha":
			payload = "<html>captcha challenge</html>"
		case "/redirect":
			w.Header().Set("Location", "/unrequested")
			w.WriteHeader(http.StatusFound)
			return
		default:
			unexpected.Add(1)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, payload)
	}))
	defer service.Close()
	roots := x509.NewCertPool()
	roots.AddCert(service.Certificate())
	calls := 0
	dial := func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		calls++
		if network != "tcp" || destination.String() != service.Listener.Addr().String() {
			t.Error("unexpected selected-path destination")
			return nil, errors.New("invalid fixture destination")
		}
		return routeTestDial(ctx, network, destination)
	}
	for _, tc := range []struct{ path, want string }{
		{"/exact", "ok"}, {"/changed", "http_response_mismatch"},
		{"/captcha", "http_response_mismatch"}, {"/redirect", "http_response_mismatch"},
	} {
		check := routeCheck{Method: "https_body", Target: service.URL + tc.path, ExpectedBodySHA256: httpsBodyFixtureDigest(body)}
		if code, complete := probeRouteWithRoots(context.Background(), dial, check, roots); code != tc.want || !complete {
			t.Fatalf("%s: unexpected observation %s complete=%t", tc.path, code, complete)
		}
	}
	if calls != 4 || requests.Load() != 4 || unexpected.Load() != 0 {
		t.Fatal("selected path or redirect request count changed")
	}
	check := routeCheck{Method: "https_body", Target: service.URL + "/exact", ExpectedBodySHA256: httpsBodyFixtureDigest(body)}
	if code, complete := probeRouteWithRoots(context.Background(), dial, check, x509.NewCertPool()); code != "tls_failed" || !complete || requests.Load() != 4 {
		t.Fatal("untrusted TLS supplied body evidence")
	}
	if code, complete := probeRouteWithRoots(context.Background(), func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		return nil, errors.New("selected path unavailable")
	}, check, roots); code != "dial_failed" || !complete || requests.Load() != 4 {
		t.Fatal("failed selected path escaped to the default dialer")
	}
	statusOnly := routeCheck{Method: "https_status", Target: service.URL + "/captcha", HTTPMethod: "GET", ExpectedStatus: 200}
	if code, complete := probeRouteWithRoots(context.Background(), dial, statusOnly, roots); code != "ok" || !complete || requests.Load() != 5 {
		t.Fatal("existing status-only method changed semantics")
	}
}

func TestHTTPSBodyRejectsInvalidFramingAndBounds(t *testing.T) {
	body := "known-body"
	length := "Content-Length: " + strconv.Itoa(len(body)) + "\r\n"
	response := func(headers, body string) string {
		return "HTTP/1.1 200 OK\r\n" + headers + "Connection: close\r\n\r\n" + body
	}
	maxBody := strings.Repeat("\x00\xff", httpsBodyLimit/2)
	headerPad := routeStatusHeaderLimit - len(response("X-Pad: \r\n"+length, ""))
	interim := "HTTP/1.1 103 Early Hints\r\n\r\n"
	largeInterim := "HTTP/1.1 103 Early Hints\r\nX-Pad: " + strings.Repeat("a", 4096) + "\r\n\r\n"
	for _, tc := range []struct{ name, raw, expected, want string }{
		{"one byte", response("Content-Length: 1\r\n", "x"), "x", "ok"},
		{"exact body limit", response("Content-Length: 4096\r\n", maxBody), maxBody, "ok"},
		{"identity", response(length+"Content-Encoding: identity\r\n", body), body, "ok"},
		{"exact header limit", response("X-Pad: "+strings.Repeat("a", headerPad)+"\r\n"+length, body), body, "ok"},
		{"max interim count", strings.Repeat(interim, maxRouteInformationalResponses) + response(length, body), body, "ok"},
		{"header over limit", response("X-Pad: "+strings.Repeat("a", headerPad+1)+"\r\n"+length, body), body, "response_failed"},
		{"shared header budget", strings.Repeat(largeInterim, 2) + response(length, body), body, "response_failed"},
		{"too many interim blocks", strings.Repeat(interim, maxRouteInformationalResponses+1) + response(length, body), body, "response_failed"},
		{"interim cannot replace final status", interim + "HTTP/1.1 302 Found\r\n" + length + "\r\n" + body, body, "http_response_mismatch"},
		{"interim invalid length", "HTTP/1.1 103 Early Hints\r\nContent-Length: 5\r\n\r\n" + response(length, body), body, "http_response_mismatch"},
		{"interim invalid encoding", "HTTP/1.1 103 Early Hints\r\nContent-Encoding: gzip\r\n\r\n" + response(length, body), body, "http_response_mismatch"},
		{"missing length", response("", body), body, "http_response_mismatch"},
		{"same duplicate length", response(length+"content-length: "+strconv.Itoa(len(body))+"\r\n", body), body, "http_response_mismatch"},
		{"conflicting duplicate length", response(length+"Content-Length: 1\r\n", body), body, "response_failed"},
		{"comma length", response("Content-Length: 10, 10\r\n", body), body, "response_failed"},
		{"empty body", response("Content-Length: 0\r\n", ""), "", "http_response_mismatch"},
		{"over body limit", response("Content-Length: 4097\r\n", maxBody+"x"), maxBody + "x", "http_response_mismatch"},
		{"chunked", response("Transfer-Encoding: chunked\r\n", "a\r\n"+body+"\r\n0\r\n\r\n"), body, "http_response_mismatch"},
		{"chunked with length", response(length+"Transfer-Encoding: chunked\r\n", "a\r\n"+body+"\r\n0\r\n\r\n"), body, "http_response_mismatch"},
		{"gzip", response(length+"Content-Encoding: gzip\r\n", body), body, "http_response_mismatch"},
		{"empty encoding", response(length+"Content-Encoding:\r\n", body), body, "http_response_mismatch"},
		{"duplicate identity", response(length+"Content-Encoding: identity\r\nContent-Encoding: identity\r\n", body), body, "http_response_mismatch"},
		{"stacked encoding", response(length+"Content-Encoding: identity, gzip\r\n", body), body, "http_response_mismatch"},
		{"extra byte after declared body", response(length, body+"x"), body, "http_response_mismatch"},
		{"extra byte after maximum body", response("Content-Length: 4096\r\n", maxBody+"x"), maxBody, "http_response_mismatch"},
		{"exact header budget with trailing byte", response("X-Pad: "+strings.Repeat("a", headerPad)+"\r\n"+length, body+"x"), body, "http_response_mismatch"},
		{"truncated body", response(length, body[:len(body)-1]), body, "response_failed"},
		{"truncated headers", "HTTP/1.1 200 OK\r\n" + length, body, "response_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, roots := exitCountryRawFixture(t, tc.raw)
			check := routeCheck{Method: "https_body", Target: service.URL, ExpectedBodySHA256: httpsBodyFixtureDigest(tc.expected)}
			code, complete := probeRouteWithRoots(context.Background(), routeTestDial, check, roots)
			if code != tc.want || !complete {
				t.Fatalf("unexpected framing observation %s complete=%t", code, complete)
			}
		})
	}
}

func TestHTTPSBodyRejectsCancelledOrLateEvidence(t *testing.T) {
	body := "known-body"
	length := "Content-Length: " + strconv.Itoa(len(body)) + "\r\n"
	service, roots := exitCountryRawFixture(t, "HTTP/1.1 200 OK\r\n"+length+"\r\n"+body)
	check := routeCheck{Method: "https_body", Target: service.URL, ExpectedBodySHA256: httpsBodyFixtureDigest(body)}
	for _, late := range []int64{3101, 99} {
		calls := 0
		code, complete := probeRouteWithClock(context.Background(), routeTestDial, check, roots, func() int64 {
			calls++
			if calls == 1 {
				return 100
			}
			return late
		})
		if code != "check_timeout" || complete {
			t.Fatal("late or clock-rollback body evidence published")
		}
	}
	parent, cancel := context.WithCancel(context.Background())
	cancel()
	if code, done := probeRouteWithRoots(parent, routeTestDial, check, roots); code != "cancelled" || done {
		t.Fatal("parent cancellation counted as an observation")
	}
	// Receive headers and only a body prefix before cancelling. Neither an
	// incomplete body nor the prior successful TLS handshake proves health.
	started := make(chan struct{})
	blocked := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = io.WriteString(w, body[:1])
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
	}))
	defer blocked.Close()
	blockedRoots := x509.NewCertPool()
	blockedRoots.AddCert(blocked.Certificate())
	parent, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		select {
		case <-started:
			cancel()
		case <-parent.Done():
		}
	}()
	check.Target = blocked.URL
	if code, done := probeRouteWithRoots(parent, routeTestDial, check, blockedRoots); code != "cancelled" || done {
		t.Fatal("cancelled partial body counted as an observation")
	}
	select {
	case <-started:
	default:
		t.Fatal("fixture failed to reach the body read")
	}
}
