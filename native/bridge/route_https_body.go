package bridge

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"time"
)

const httpsBodyLimit = 4096

func validHTTPSBodyDigest(raw string) bool {
	return len(raw) == sha256.Size*2 && strings.IndexFunc(raw, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f')
	}) < 0
}

// http.ReadResponse may discard duplicate Content-Length fields with equal
// values. Inspect the original header lines before trusting its framing.
func validHTTPSProofFraming(header string, response *http.Response, empty bool) bool {
	if len(response.TransferEncoding) != 0 || empty && response.ContentLength != 0 ||
		!empty && (response.ContentLength < 1 || response.ContentLength > httpsBodyLimit) {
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
			if lengths != 1 || empty && value != "0" ||
				value == "" || strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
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
	return empty || lengths == 1
}

func readRawRouteHeader(reader *bufio.Reader, req *http.Request) (string, *http.Response, error) {
	var block strings.Builder
	for {
		line, err := reader.ReadString('\n')
		if err != nil || !strings.HasSuffix(line, "\r\n") {
			return "", nil, io.ErrUnexpectedEOF
		}
		block.WriteString(line)
		if line == "\r\n" {
			break
		}
	}
	header := block.String()
	// Parse only this isolated block. The parsed body's reader has no
	// connection to the actual body or the next response block.
	response, err := http.ReadResponse(bufio.NewReader(strings.NewReader(header)), req)
	return header, response, err
}

// An EOF from an exhausted LimitedReader is not evidence. Callers reserve
// one extra wire byte beyond the declared body, accounting for prefetch.
func confirmHTTPSProofEOF(reader *bufio.Reader, limited *io.LimitedReader) string {
	if reader.Buffered() == 0 && limited.N == 0 {
		return "response_failed"
	}
	_, err := reader.ReadByte()
	if err == nil {
		return "http_response_mismatch"
	}
	if err != io.EOF || limited.N == 0 {
		return "response_failed"
	}
	return "ok"
}

func readHTTPSBodyResponse(conn io.Reader, req *http.Request, expected string) string {
	// All interim and final header blocks share the status probe's 8 KiB
	// budget. Retain prefetched bytes in the same buffer for the body.
	limited := &io.LimitedReader{R: conn, N: routeStatusHeaderLimit}
	reader := bufio.NewReaderSize(limited, 1024)
	for n := 0; n <= maxRouteInformationalResponses; n++ {
		header, response, err := readRawRouteHeader(reader, req)
		if err != nil {
			return "response_failed"
		}
		if interimRouteStatus(response.StatusCode) {
			if !validHTTPSProofFraming(header, response, true) {
				return "http_response_mismatch"
			}
			continue
		}
		if response.StatusCode != http.StatusOK || !validHTTPSProofFraming(header, response, false) {
			return "http_response_mismatch"
		}
		// Grant the remaining declared bytes plus one byte to detect any
		// trailing content. Both reads share the original connection deadline.
		limited.N = max(0, response.ContentLength+1-int64(reader.Buffered()))
		body := make([]byte, int(response.ContentLength))
		if _, err = io.ReadFull(reader, body); err != nil {
			return "response_failed"
		}
		actual := sha256.Sum256(body)
		if hex.EncodeToString(actual[:]) != expected {
			return "http_response_mismatch"
		}
		return confirmHTTPSProofEOF(reader, limited)
	}
	return "response_failed"
}

func probeHTTPSBodyResponse(parent, ctx context.Context, conn io.Reader, req *http.Request, expected string) (string, bool) {
	code := readHTTPSBodyResponse(conn, req, expected)
	return finishHTTPSProof(parent, ctx, code, time.Now())
}

// A socket deadline can fire before the context timer publishes Err.
// A late read cannot prove success or count as a completed path failure.
func finishHTTPSProof(parent, ctx context.Context, code string, observed time.Time) (string, bool) {
	parentDeadline, parentBounded := parent.Deadline()
	probeDeadline, probeBounded := ctx.Deadline()
	probeDone := ctx.Err() != nil || probeBounded && !observed.Before(probeDeadline)
	if parent.Err() != nil || parentBounded && !observed.Before(parentDeadline) {
		return "cancelled", false
	}
	if probeDone {
		return "check_timeout", false
	}
	return code, true
}
