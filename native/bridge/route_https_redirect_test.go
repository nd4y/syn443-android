package bridge

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
)

func TestHTTPSProbeRejectsCrossOriginRedirectWithoutSecondDial(t *testing.T) {
	const body = "expected probe response"
	const ip = "192.0.2.9"
	for _, tc := range []struct {
		name         string
		check        routeCheck
		payload      string
		redirectCode string
	}{
		{"https_204", routeCheck{Method: "https_204"}, "", "http_response_mismatch"},
		{"https_body", routeCheck{Method: "https_body", ExpectedBodySHA256: httpsBodyFixtureDigest(body)}, body, "http_response_mismatch"},
		{"https_exit_ip", routeCheck{Method: "https_exit_ip", ExpectedIP: ip}, ip, "exit_evidence_invalid"},
		{"https_exit_country", routeCheck{Method: "https_exit_country", ExpectedExitClass: "RU"}, `{"ip":"192.0.2.9","country":"RU"}`, "exit_evidence_invalid"},
		{"https_status_GET", routeCheck{Method: "https_status", HTTPMethod: http.MethodGet, ExpectedStatus: http.StatusOK}, "", "http_response_mismatch"},
		{"https_status_HEAD", routeCheck{Method: "https_status", HTTPMethod: http.MethodHead, ExpectedStatus: http.StatusOK}, "", "http_response_mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roots := x509.NewCertPool()
			method := tc.check.HTTPMethod
			if method == "" {
				method = http.MethodGet
			}
			type traffic struct {
				connections, requests atomic.Int32
			}
			start := func(count *traffic, respond func(http.ResponseWriter)) string {
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					count.requests.Add(1)
					if r.Method != method || r.URL.RequestURI() != "/" {
						t.Error("unexpected probe method or path")
					}
					respond(w)
				}))
				// A direct connection bypassing the selected dialer may never send HTTP.
				server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
					if state == http.StateNew {
						count.connections.Add(1)
					}
				}
				server.StartTLS()
				t.Cleanup(server.Close)
				roots.AddCert(server.Certificate())
				return server.URL
			}
			var first, second traffic
			destination := start(&second, func(w http.ResponseWriter) {
				if tc.check.Method == "https_204" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(tc.payload)))
				w.WriteHeader(http.StatusOK)
				if tc.payload != "" {
					_, _ = io.WriteString(w, tc.payload)
				}
			})
			origin := start(&first, func(w http.ResponseWriter) {
				w.Header().Set("Location", destination)
				w.WriteHeader(http.StatusFound)
			})

			probe := func(target string, dialErr error, want string, wantFirst, wantSecond int32) {
				t.Helper()
				var calls atomic.Int32
				dial := func(ctx context.Context, network string, addr M.Socksaddr) (net.Conn, error) {
					calls.Add(1)
					if network != "tcp" || "https://"+addr.String() != target {
						t.Error("probe changed selected destination")
						return nil, errors.New("unexpected destination")
					}
					if dialErr != nil {
						return nil, dialErr
					}
					return routeTestDial(ctx, network, addr)
				}
				check := tc.check
				check.Target = target
				code, complete := probeRouteWithRoots(context.Background(), dial, check, roots)
				if code != want || !complete || calls.Load() != 1 {
					t.Fatalf("want %s: got %s complete=%t dials=%d", want, code, complete, calls.Load())
				}
				if first.connections.Load() != wantFirst || first.requests.Load() != wantFirst ||
					second.connections.Load() != wantSecond || second.requests.Load() != wantSecond {
					t.Fatalf("after %s: connections/requests at origin %d/%d, destination %d/%d",
						want, first.connections.Load(), first.requests.Load(), second.connections.Load(), second.requests.Load())
				}
			}
			probe(origin, errors.New("selected route unavailable"), "dial_failed", 0, 0)
			probe(origin, nil, tc.redirectCode, 1, 0)
			// The exact Location must pass through the same dialer when explicitly selected.
			probe(destination, nil, "ok", 1, 1)
		})
	}
}
