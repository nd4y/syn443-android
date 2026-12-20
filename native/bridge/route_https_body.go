package bridge

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
)

const httpsBodyLimit = 4096

func validHTTPSBodyDigest(raw string) bool {
	return len(raw) == sha256.Size*2 && strings.IndexFunc(raw, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f')
	}) < 0
}

// http.ReadResponse may discard duplicate Content-Length fields with equal
// values. Inspect the original header lines before trusting its framing.
func validHTTPSBodyFraming(header string, response *http.Response) bool {
	if response.ContentLength < 1 || response.ContentLength > httpsBodyLimit || len(response.TransferEncoding) != 0 {
		return false
	}
	lengths, encodings := 0, 0
	for _, line := range strings.Split(header, "\r\n")[1:] {
		if line == "" {
			break
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok || key == "" || strings.TrimSpace(key) != key {
			return false
		}
		value = strings.Trim(value, " \t")
		switch {
		case strings.EqualFold(key, "Content-Length"):
			lengths++
			if value == "" || strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
				return false
			}
		case strings.EqualFold(key, "Content-Encoding"):
			encodings++
			if encodings != 1 || !strings.EqualFold(value, "identity") {
				return false
			}
		case strings.EqualFold(key, "Transfer-Encoding"), strings.EqualFold(key, "Trailer"):
			return false
		}
	}
	return lengths == 1
}

func readHTTPSBodyResponse(conn io.Reader, req *http.Request, expected string) string {
	// All interim and final header blocks share the status probe's 8 KiB
	// budget. Retain prefetched bytes in the same buffer for the body.
	limited := &io.LimitedReader{R: conn, N: routeStatusHeaderLimit}
	reader := bufio.NewReaderSize(limited, 1024)
	for n := 0; n <= maxRouteInformationalResponses; n++ {
		var block strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil || !strings.HasSuffix(line, "\r\n") {
				return "response_failed"
			}
			block.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		header := block.String()
		// Parse only this isolated block. The parsed response's body reader
		// has no connection to the actual body or the next response block.
		response, err := http.ReadResponse(bufio.NewReader(strings.NewReader(header)), req)
		if err != nil {
			return "response_failed"
		}
		if interimRouteStatus(response.StatusCode) {
			continue
		}
		if response.StatusCode != http.StatusOK || !validHTTPSBodyFraming(header, response) {
			return "http_response_mismatch"
		}
		// Grant only the remaining declared bytes, excluding any prefetched
		// body. The connection's original deadline continues to apply.
		limited.N = max(0, response.ContentLength-int64(reader.Buffered()))
		body := make([]byte, int(response.ContentLength))
		if _, err = io.ReadFull(reader, body); err != nil {
			return "response_failed"
		}
		actual := sha256.Sum256(body)
		if hex.EncodeToString(actual[:]) != expected {
			return "http_response_mismatch"
		}
		return "ok"
	}
	return "response_failed"
}

func probeHTTPSBodyResponse(parent, ctx context.Context, conn io.Reader, req *http.Request, expected string) (string, bool) {
	code := readHTTPSBodyResponse(conn, req, expected)
	if parent.Err() != nil {
		return "cancelled", false
	}
	if ctx.Err() != nil {
		return "check_timeout", false
	}
	return code, true
}
