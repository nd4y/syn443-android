package bridge

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func TestExitEvidenceRequiresWireEOF(t *testing.T) {
	const header = "HTTP/1.1 200 OK\r\nConnection: close\r\n"
	const ip = "192.0.2.1"
	const country = `{"ip":"192.0.2.1","country":"RU"}`
	const chunkHeader = header + "Transfer-Encoding: chunked\r\n\r\n"
	fixed := func(body string) string {
		return fmt.Sprintf("%sContent-Length: %d\r\n\r\n%s", header, len(body), body)
	}
	chunk := fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(country), country)
	ipPad := 8193 - len(fixed(ip)) - len("X-Pad: \r\n")
	ipBudget := strings.Replace(fixed(ip), header, header+"X-Pad: "+strings.Repeat("a", ipPad)+"\r\n", 1)
	// Hit the aggregate framing limit without violating the parser's
	// independent limit on each line of chunk extensions.
	parts := []string{country[:10], country[10:20], country[20:]}
	remaining := exitCountryFramedBodyLimit - len("0\r\n\r\n")
	for _, part := range parts {
		remaining -= len(fmt.Sprintf("%x;\r\n%s\r\n", len(part), part))
	}
	var chunks strings.Builder
	for i, part := range parts {
		pad := remaining / (len(parts) - i)
		fmt.Fprintf(&chunks, "%x;%s\r\n%s\r\n", len(part), strings.Repeat("a", pad), part)
		remaining -= pad
	}
	chunkBudget := chunks.String() + "0\r\n\r\n"
	if len(chunkBudget) != exitCountryFramedBodyLimit {
		t.Fatal("wrong wire boundary")
	}
	for _, tc := range []struct{ name, method, wire, want string }{
		{"ip_exact", "https_exit_ip", fixed(ip), "ok"},
		{"ip_extra", "https_exit_ip", fixed(ip) + "CAPTCHA", "exit_evidence_invalid"},
		{"ip_mismatch_extra", "https_exit_ip", fixed("192.0.2.8") + "x", "exit_evidence_invalid"},
		{"country_exact", "https_exit_country", fixed(country), "ok"},
		{"country_extra", "https_exit_country", fixed(country) + "x", "exit_evidence_invalid"},
		{"country_mismatch_extra", "https_exit_country", fixed(strings.Replace(country, "RU", "FR", 1)) + "x", "exit_evidence_invalid"},
		{"chunked_exact", "https_exit_country", chunkHeader + chunk, "ok"},
		{"chunked_extra", "https_exit_country", chunkHeader + chunk + "x", "exit_evidence_invalid"},
		{"ip_budget", "https_exit_ip", ipBudget, "ok"},
		{"chunked_budget", "https_exit_country", chunkHeader + chunkBudget, "ok"},
		{"chunked_over_budget", "https_exit_country", chunkHeader + strings.Replace(chunkBudget, ";", ";a", 1), "exit_evidence_invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, roots := exitCountryRawFixture(t, tc.wire)
			check := routeCheck{Method: tc.method, Target: server.URL}
			if tc.method == "https_exit_ip" {
				check.ExpectedIP = ip
			} else {
				check.ExpectedExitClass = "RU"
			}
			if code, complete := probeRouteWithRoots(t.Context(), routeTestDial, check, roots); code != tc.want || !complete {
				t.Fatalf("TLS proof code=%s complete=%t", code, complete)
			}
			if tc.want != "ok" {
				return
			}
			req, err := http.NewRequest(http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, tail := range []struct {
				r    io.Reader
				want string
			}{
				{strings.NewReader("x"), "exit_evidence_invalid"},
				{iotest.ErrReader(io.ErrUnexpectedEOF), "response_failed"},
			} {
				// The suffix arrives on a distinct read, even at the byte limit.
				wire := io.MultiReader(strings.NewReader(tc.wire), tail.r)
				var code string
				if tc.method == "https_exit_ip" {
					code = readExitIPProof(wire, req, ip)
				} else {
					code = readExitCountryProof(wire, req, "RU")
				}
				if code != tail.want {
					t.Fatalf("separate suffix got %s want %s", code, tail.want)
				}
			}
		})
	}
}

func TestExitEvidenceKeepsOriginalDeadline(t *testing.T) {
	for _, method := range []string{"https_exit_ip", "https_exit_country"} {
		t.Run(method, func(t *testing.T) {
			body := "192.0.2.1"
			if method == "https_exit_country" {
				body = `{"ip":"192.0.2.1","country":"RU"}`
			}
			started, release := make(chan struct{}), make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, rw, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("hijack")
					return
				}
				defer conn.Close()
				_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s", len(body), body)
				if rw.Flush() != nil {
					t.Error("flush")
					return
				}
				close(started)
				<-release
			}))
			defer server.Close()
			defer close(release)
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			parent, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			check := routeCheck{Method: method, Target: server.URL}
			if method == "https_exit_ip" {
				check.ExpectedIP = body
			} else {
				check.ExpectedExitClass = "RU"
			}
			code, complete := probeRouteWithRoots(parent, routeTestDial, check, roots)
			select {
			case <-started:
			default:
				t.Fatal("no complete test response")
			}
			if code != "cancelled" || complete {
				t.Fatalf("unterminated response: %s %t", code, complete)
			}
		})
	}
}
