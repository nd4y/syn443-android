package bridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const trialServiceManifestLimit = 6144 // BootstrapTrust.MAX_MANIFEST

var (
	trialServicePath   = regexp.MustCompile(`^/\.well-known/syn443/bootstrap/[A-Za-z0-9_-]{1,64}$`)
	trialServiceStatus = regexp.MustCompile(`^HTTP/1\.[01] 200( [ -~]*)?$`)
	trialServiceHeader = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}:[\t -~]*$`)
)

// Match Identity.controlOrigin and the service ID grammar. The caller must
// independently bind this exact target to the installed signed descriptor.
func trialServiceURL(target string) (*url.URL, error) {
	if len(target) == 0 || len(target) > 2048 {
		return nil, errPrivatePath
	}
	u, err := url.Parse(target)
	if err != nil || target != "https://"+u.Host+u.Path || !trialServicePath.MatchString(u.Path) ||
		u.Host != strings.ToLower(u.Host) || strings.HasSuffix(u.Host, ":") ||
		!routeTargetHost(u.Hostname(), strings.HasPrefix(u.Host, "[")) {
		return nil, errPrivatePath
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || n == 443 {
			return nil, errPrivatePath
		}
	}
	return u, nil
}

// The runtime owns cancellation, socket deadlines and Close. In particular
// HandshakeContext can close its underlying connection when cancelled. Use
// the owner's bounded I/O, and reject any result after the attempt expired.
func trialServiceHTTPS(ctx context.Context, conn net.Conn, target string, roots *x509.CertPool) ([]byte, error) {
	u, err := trialServiceURL(target)
	if err != nil || ctx == nil || conn == nil {
		return nil, errPrivatePath
	}
	deadline, bounded := ctx.Deadline()
	current := func() bool { return ctx.Err() == nil && (!bounded || time.Now().Before(deadline)) }
	secure := tls.Client(conn, &tls.Config{
		ServerName: u.Hostname(), MinVersion: tls.VersionTLS12, RootCAs: roots, NextProtos: []string{"http/1.1"},
	})
	if !current() || secure.Handshake() != nil || !current() {
		return nil, errPrivatePath
	}
	// A single origin-form request on the supplied path. No default
	// transport, ambient cookies, User-Agent, redirect or alternate dial.
	request := "GET " + u.Path + " HTTP/1.1\r\nHost: " + u.Host +
		"\r\nAccept: application/jose\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
	if n, err := io.WriteString(secure, request); err != nil || n != len(request) || !current() {
		return nil, errPrivatePath
	}
	body := readTrialServiceReply(secure)
	if len(body) == 0 || !current() {
		return nil, errPrivatePath
	}
	// Only the Kotlin trust owner can validate the compact JWS and service binding.
	return body, nil
}

// Inspect original lines too: net/http normalizes duplicate lengths and
// removes Content-Length in the presence of a chunked Transfer-Encoding.
func trialServiceFraming(raw string, response *http.Response) bool {
	lines := strings.Split(raw, "\r\n")
	if !trialServiceStatus.MatchString(lines[0]) || response.StatusCode != http.StatusOK {
		return false
	}
	var media, encoding, length, chunked bool
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		if !trialServiceHeader.MatchString(line) {
			return false
		}
		key, value, _ := strings.Cut(line, ":")
		value = strings.Trim(value, " \t")
		switch strings.ToLower(key) {
		case "location", "cookie", "set-cookie", "set-cookie2", "www-authenticate", "proxy-authenticate", "trailer", "upgrade":
			return false
		case "connection":
			if !strings.EqualFold(value, "close") {
				return false
			}
		case "content-type":
			if media || !strings.EqualFold(value, "application/jose") {
				return false
			}
			media = true
		case "content-encoding":
			if encoding || !strings.EqualFold(value, "identity") {
				return false
			}
			encoding = true
		case "content-length":
			if length || response.ContentLength < 1 || response.ContentLength > trialServiceManifestLimit ||
				strconv.FormatInt(response.ContentLength, 10) != value {
				return false
			}
			length = true
		case "transfer-encoding":
			if chunked || response.Proto != "HTTP/1.1" || !strings.EqualFold(value, "chunked") {
				return false
			}
			chunked = true
		}
	}
	return media && length != chunked
}

func readTrialServiceReply(conn io.Reader) []byte {
	limit := &io.LimitedReader{R: conn, N: routeStatusHeaderLimit}
	reader := bufio.NewReaderSize(limit, 1024)
	header, response, err := readRawRouteHeader(reader, &http.Request{Method: http.MethodGet})
	if err != nil || !trialServiceFraming(header, response) {
		return nil
	}
	// Keep prefetched bytes. Budget at most six hex digits and two CRLFs
	// per chunk, including the empty final chunk, plus a real EOF check.
	const chunkLimit = 1024
	limit.N = trialServiceManifestLimit + 10*chunkLimit + 1 - int64(reader.Buffered())
	var body []byte
	if response.ContentLength > 0 {
		body = make([]byte, int(response.ContentLength))
		if _, err := io.ReadFull(reader, body); err != nil {
			return nil
		}
	} else {
		body = make([]byte, 0, trialServiceManifestLimit)
		for count := 0; ; count++ {
			if count >= chunkLimit {
				return nil
			}
			line, err := reader.ReadSlice('\n')
			if err != nil || len(line) < 3 || len(line) > 8 || line[len(line)-2] != '\r' {
				return nil
			}
			n, err := strconv.ParseUint(string(line[:len(line)-2]), 16, 24)
			if err != nil || n > uint64(cap(body)-len(body)) {
				return nil
			}
			start := len(body)
			body = body[:start+int(n)]
			if _, err := io.ReadFull(reader, body[start:]); err != nil {
				return nil
			}
			var end [2]byte
			if _, err := io.ReadFull(reader, end[:]); err != nil || end != [2]byte{'\r', '\n'} {
				return nil
			}
			if n == 0 {
				break
			}
		}
	}
	if confirmHTTPSProofEOF(reader, limit) != "ok" {
		return nil
	}
	return body
}
