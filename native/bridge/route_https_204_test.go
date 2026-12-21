package bridge

import (
	"bufio"
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTPS204RequiresEmptyUnencodedResponseAndBoundedHeaders(t *testing.T) {
	limit := &io.LimitedReader{R: strings.NewReader("x"), N: 0}
	if code := confirmHTTPSProofEOF(bufio.NewReader(limit), limit); code != "response_failed" {
		t.Fatal("exhausted wire budget supplied EOF evidence")
	}
	const prefix = "HTTP/1.1 204 No Content\r\n"
	const end = "Connection: close\r\n\r\n"
	const interim = "HTTP/1.1 103 Early Hints\r\n\r\n"
	pad := route204HeaderLimit - len(prefix+"X-Pad: \r\n"+end)
	exact := prefix + "X-Pad: " + strings.Repeat("x", pad) + "\r\n" + end
	largeInterim := "HTTP/1.1 103 Early Hints\r\nX-Pad: " + strings.Repeat("x", 4096) + "\r\n\r\n"
	for _, tc := range []struct{ name, raw, want string }{
		{"absent length", prefix + end, "ok"},
		{"explicit zero", prefix + "Content-Length: 0\r\n" + end, "ok"},
		{"identity encoding", prefix + "Content-Encoding: Identity\r\n" + end, "ok"},
		{"HTTP 1.0", "HTTP/1.0 204\r\n\r\n", "ok"},
		{"exact header limit", exact, "ok"},
		{"exact header limit with extra byte", exact + "x", "http_response_mismatch"},
		{"shared header limit", strings.Repeat(largeInterim, 2) + prefix + end, "response_failed"},
		{"header over limit", prefix + "X-Pad: " + strings.Repeat("x", pad+1) + "\r\n" + end, "response_failed"},
		{"maximum interim count", strings.Repeat(interim, maxRouteInformationalResponses) + prefix + end, "ok"},
		{"excess interim count", strings.Repeat(interim, maxRouteInformationalResponses+1) + prefix + end, "response_failed"},
		{"wrong final status", interim + "HTTP/1.1 302 Found\r\nLocation: /other\r\n" + end, "http_response_mismatch"},
		{"unexpected HTTP 200", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n" + end, "http_response_mismatch"},
		{"positive length", prefix + "Content-Length: 1\r\n" + end + "x", "http_response_mismatch"},
		{"duplicate zero length", prefix + "Content-Length: 0\r\ncontent-length: 0\r\n" + end, "http_response_mismatch"},
		{"noncanonical zero length", prefix + "Content-Length: 00\r\n" + end, "http_response_mismatch"},
		{"chunked 204", prefix + "Transfer-Encoding: chunked\r\n" + end + "0\r\n\r\n", "http_response_mismatch"},
		{"HTTP 1.0 ignored transfer encoding", "HTTP/1.0 204\r\nTransfer-Encoding: chunked\r\n\r\n", "http_response_mismatch"},
		{"gzip", prefix + "Content-Encoding: gzip\r\n" + end, "http_response_mismatch"},
		{"empty encoding", prefix + "Content-Encoding:\r\n" + end, "http_response_mismatch"},
		{"duplicate identity", prefix + "Content-Encoding: identity\r\nContent-Encoding: identity\r\n" + end, "http_response_mismatch"},
		{"trailer without chunked", prefix + "Trailer: X-Proof\r\n" + end, "http_response_mismatch"},
		{"interim invalid length", "HTTP/1.1 103 Early Hints\r\nContent-Length: 5\r\n\r\n" + prefix + end, "http_response_mismatch"},
		{"extra unframed HTML", prefix + end + "<html>challenge</html>", "http_response_mismatch"},
		{"extra byte despite explicit zero", prefix + "Content-Length: 0\r\n" + end + "x", "http_response_mismatch"},
		{"truncated headers", prefix + "Connection: close\r\n", "response_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, roots := exitCountryRawFixture(t, tc.raw)
			check := routeCheck{Method: "https_204", Target: service.URL}
			if code, complete := probeRouteWithRoots(context.Background(), routeTestDial, check, roots); code != tc.want || !complete {
				t.Fatalf("unexpected empty-response observation %s complete=%t", code, complete)
			}
		})
	}
}

func TestHTTPSResponseCannotOutrunContextDeadline(t *testing.T) {
	// Exercise the boundary while both real timers are still pending.
	start := time.Now()
	parent, cancelParent := context.WithDeadline(context.Background(), start.Add(2*time.Hour))
	defer cancelParent()
	ctx, cancel := context.WithDeadline(parent, start.Add(time.Hour))
	defer cancel()
	for _, code := range []string{"ok", "response_failed", "http_response_mismatch"} {
		if got, complete := finishHTTPSProof(parent, ctx, code, start.Add(time.Hour-time.Nanosecond)); !complete || got != code {
			t.Fatal("in-budget observation changed", got, complete)
		}
		if got, complete := finishHTTPSProof(parent, ctx, code, start.Add(time.Hour)); complete || got != "check_timeout" {
			t.Fatal("probe timer race accepted a late observation", got, complete)
		}
		if got, complete := finishHTTPSProof(parent, ctx, code, start.Add(2*time.Hour)); complete || got != "cancelled" {
			t.Fatal("parent deadline did not take priority", got, complete)
		}
	}
}

func TestHTTPS204TailReadKeepsOriginalDeadline(t *testing.T) {
	for _, cancelOnHeaders := range []bool{false, true} {
		name := "original deadline"
		if cancelOnHeaders {
			name = "parent cancellation"
		}
		t.Run(name, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			service := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNoContent)
				w.(http.Flusher).Flush()
				close(started)
				// Do not send EOF or another byte until cancellation. Release
				// also lets fixture cleanup finish on any failing assertion.
				select {
				case <-r.Context().Done():
				case <-release:
				}
			}))
			defer service.Close()
			defer close(release)
			roots := x509.NewCertPool()
			roots.AddCert(service.Certificate())
			parent, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if cancelOnHeaders {
				go func() {
					select {
					case <-started:
						cancel()
					case <-parent.Done():
					}
				}()
			}
			check := routeCheck{Method: "https_204", Target: service.URL}
			code, complete := probeRouteWithRoots(parent, routeTestDial, check, roots)
			if code != "cancelled" || complete {
				t.Fatalf("late 204 must be cancelled: code=%s complete=%t", code, complete)
			}
			select {
			case <-started:
			default:
				t.Fatal("fixture never reached the response tail")
			}
		})
	}
}
