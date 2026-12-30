package bridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const trialServiceTestPath = "/.well-known/syn443/bootstrap/"
const trialServiceTestTarget = "https://wire.example.invalid:8443" + trialServiceTestPath + "svc_1-A"

func TestTrialServiceURLBoundToControlOrigin(t *testing.T) {
	for _, raw := range []string{
		trialServiceTestTarget,
		"https://host" + trialServiceTestPath + "a",
		"https://[2001:db8::1]:65535" + trialServiceTestPath + strings.Repeat("A", 64),
		"https://192.0.2.1:1" + trialServiceTestPath + "1",
	} {
		u, err := trialServiceURL(raw)
		if err != nil || u == nil || u.String() != raw {
			t.Fatal("canonical service descriptor URL rejected or rewritten")
		}
	}
	reject := func(raw string) {
		t.Helper()
		if u, err := trialServiceURL(raw); u != nil || err != errPrivatePath {
			t.Fatal("invalid descriptor URL accepted or error exposed")
		}
	}
	for _, origin := range []string{
		"", "http://host", "HTTPS://host", "https://Host", "https://host.", "https://host:",
		"https://user@host", "https://host:443", "https://host:0443", "https://host:0", "https://host:65536",
		"https://bad_host", "https://[fe80::1%25zone]", "https://host/", "https://host/other",
	} {
		reject(origin + trialServiceTestPath + "a")
	}
	for _, id := range []string{"", ".", "..", "a.b", "a/b", "a/", "%61", "x?", "x?y", "x#", "x#y", "x\r\nHost: y", strings.Repeat("A", 65)} {
		reject("https://host" + trialServiceTestPath + id)
	}
	reject("https://host/.well-known/syn443/other/a")
	reject("https://host/" + strings.Repeat("x", 2048))
}

type trialServiceTestConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trialServiceTestConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

type trialServiceTestPeer struct {
	cert       tls.Certificate
	roots      *x509.CertPool
	target     string
	maxVersion uint16
	received   func()
}

func newTrialServiceTestPeer(t *testing.T) trialServiceTestPeer {
	t.Helper()
	pem, _, cert := wireTLS(t)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(pem)) {
		t.Fatal("synthetic TLS fixture")
	}
	return trialServiceTestPeer{cert: cert, roots: roots, target: trialServiceTestTarget}
}

// The two ends have no listener, resolver or physical route. Read the actual
// request instead of a normalized http.Request that might hide extra fields.
func (p trialServiceTestPeer) check(t *testing.T, ctx context.Context, response, want string, requested bool) {
	t.Helper()
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	deadline := time.Now().Add(5 * time.Second)
	if client.SetDeadline(deadline) != nil || peer.SetDeadline(deadline) != nil {
		t.Fatal("synthetic stream deadline")
	}
	done := make(chan string, 1)
	go func() {
		var request strings.Builder
		defer func() {
			_ = peer.Close()
			done <- request.String()
		}()
		server := tls.Server(peer, &tls.Config{
			Certificates: []tls.Certificate{p.cert}, MaxVersion: p.maxVersion,
			NextProtos: []string{"h2", "http/1.1"}, SessionTicketsDisabled: true,
		})
		if server.Handshake() != nil {
			return
		}
		state := server.ConnectionState()
		if state.ServerName != "wire.example.invalid" || state.NegotiatedProtocol != "http/1.1" || state.Version < tls.VersionTLS12 {
			request.WriteString("unexpected TLS identity or protocol")
			return
		}
		reader := bufio.NewReader(io.LimitReader(server, 2048))
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			request.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		if reader.Buffered() != 0 {
			request.WriteString("unexpected request body")
		}
		if p.received != nil {
			p.received()
		}
		_, _ = io.WriteString(server, response)
		_ = server.Close()
	}()
	owned := &trialServiceTestConn{Conn: client}
	got, err := trialServiceHTTPS(ctx, owned, p.target, p.roots)
	_ = client.Close() // The caller, including on failure, must unblock the peer.
	request := <-done
	expected := ""
	if requested {
		expected = "GET /.well-known/syn443/bootstrap/svc_1-A HTTP/1.1\r\nHost: wire.example.invalid:8443\r\n" +
			"Accept: application/jose\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
	}
	if request != expected || owned.closed.Load() {
		t.Fatal("unexpected service request or caller-owned connection closed")
	}
	if want == "" {
		if got != nil || err != errPrivatePath {
			t.Fatal("invalid exchange yielded data or a detailed error")
		}
	} else if err != nil || string(got) != want {
		t.Fatal("descriptor bytes changed or valid reply rejected")
	}
}

const trialServiceTestOK = "HTTP/1.1 200 OK\r\nContent-Type: application/jose\r\n"
const trialServiceTestChunked = trialServiceTestOK + "Transfer-Encoding: chunked\r\n\r\n"
const trialServiceTestLength = trialServiceTestOK + "Content-Length: 5\r\n\r\na.b.c"

func TestTrialServiceHTTPSExactRequestAndBoundedReply(t *testing.T) {
	peer := newTrialServiceTestPeer(t)
	peer.maxVersion = tls.VersionTLS12
	peer.check(t, t.Context(), trialServiceTestLength, "a.b.c", true)
	peer.maxVersion = 0
	one := trialServiceTestOK + "Content-Encoding: identity\r\nConnection: close\r\nContent-Length: 1\r\n\r\nx"
	peer.check(t, t.Context(), one, "x", true)
	first, last := strings.Repeat("a", 4096), strings.Repeat("B", 2048)
	peer.check(t, t.Context(), trialServiceTestOK+"Content-Length: 6144\r\n\r\n"+first+last, first+last, true)
	peer.check(t, t.Context(), trialServiceTestChunked+"1000\r\n"+first+"\r\n800\r\n"+last+"\r\n0\r\n\r\n", first+last, true)
}

func TestTrialServiceHTTPSRejectsAmbiguousResponses(t *testing.T) {
	peer := newTrialServiceTestPeer(t)
	oversize := strings.Repeat("x", 6145)
	with := func(header string) string {
		return trialServiceTestOK + header + "\r\nContent-Length: 5\r\n\r\na.b.c"
	}
	for name, response := range map[string]string{
		"redirect":            "HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n",
		"interim":             "HTTP/1.1 103 Early Hints\r\n\r\n" + trialServiceTestLength,
		"location":            with("Location: /next"),
		"cookie":              with("Set-Cookie: synthetic=1"),
		"challenge":           with("WWW-Authenticate: Basic"),
		"wrong type":          strings.Replace(trialServiceTestLength, "application/jose", "text/plain", 1),
		"duplicate type":      with("Content-Type: application/jose"),
		"gzip":                with("Content-Encoding: gzip"),
		"huge header":         with("X-Pad: " + strings.Repeat("x", routeStatusHeaderLimit)),
		"folded header":       with("X-Example: one\r\n two"),
		"no framing":          trialServiceTestOK + "\r\na.b.c",
		"duplicate length":    with("content-length: 5"),
		"mixed framing":       with("Transfer-Encoding: chunked"),
		"noncanonical length": trialServiceTestOK + "Content-Length: 05\r\n\r\na.b.c",
		"empty":               trialServiceTestOK + "Content-Length: 0\r\n\r\n",
		"too large":           trialServiceTestOK + "Content-Length: 6145\r\n\r\n" + oversize,
		"partial":             trialServiceTestLength[:len(trialServiceTestLength)-1],
		"extra":               trialServiceTestLength + "x",
		"second response":     trialServiceTestLength + trialServiceTestLength,
		"chunk overflow":      trialServiceTestChunked + "1800\r\n" + oversize[:6144] + "\r\n1\r\nx\r\n0\r\n\r\n",
		"empty chunks":        trialServiceTestChunked + "0\r\n\r\n",
		"chunk extension":     trialServiceTestChunked + "5;x=y\r\na.b.c\r\n0\r\n\r\n",
		"bad chunk end":       trialServiceTestChunked + "5\r\na.b.cxx0\r\n\r\n",
		"missing chunk end":   trialServiceTestChunked + "5\r\na.b.c\r\n",
		"extra after chunks":  trialServiceTestChunked + "5\r\na.b.c\r\n0\r\n\r\nx",
		"trailer":             trialServiceTestChunked + "5\r\na.b.c\r\n0\r\nExtra: data\r\n\r\n",
		"declared trailer":    with("Trailer: Extra"),
		"too many chunks":     trialServiceTestChunked + strings.Repeat("1\r\nx\r\n", 1024) + "0\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			peer.check(t, t.Context(), response, "", true)
		})
	}
}

func TestTrialServiceHTTPSRejectsUntrustedOrCancelledExchange(t *testing.T) {
	peer := newTrialServiceTestPeer(t)
	untrusted := peer
	untrusted.roots = x509.NewCertPool()
	untrusted.check(t, t.Context(), trialServiceTestLength, "", false)
	wrongHost := peer
	wrongHost.target = "https://other.example.invalid" + trialServiceTestPath + "svc_1-A"
	wrongHost.check(t, t.Context(), trialServiceTestLength, "", false)
	invalid := peer
	invalid.target += "?other"
	invalid.check(t, t.Context(), trialServiceTestLength, "", false)

	stopped, stop := context.WithCancel(t.Context())
	stop()
	peer.check(t, stopped, trialServiceTestLength, "", false)
	late, cancel := context.WithCancel(t.Context())
	defer cancel()
	peer.received = cancel
	peer.check(t, late, trialServiceTestLength, "", true)
}
