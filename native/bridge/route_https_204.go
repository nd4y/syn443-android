package bridge

import (
	"bufio"
	"context"
	"io"
	"net/http"
)

const route204HeaderLimit = 8193

func readHTTPS204Response(conn io.Reader, req *http.Request) string {
	limited := &io.LimitedReader{R: conn, N: route204HeaderLimit}
	reader := bufio.NewReaderSize(limited, 1024)
	for n := 0; n <= maxRouteInformationalResponses; n++ {
		header, response, err := readRawRouteHeader(reader, req)
		if err != nil {
			return "response_failed"
		}
		if !validHTTPSProofFraming(header, response, true) {
			return "http_response_mismatch"
		}
		if interimRouteStatus(response.StatusCode) {
			continue
		}
		if response.StatusCode != http.StatusNoContent {
			return "http_response_mismatch"
		}
		// No HTTP body is allowed, but http.ReadResponse's NoBody discards
		// that distinction. Observe one raw byte or actual connection EOF.
		limited.N = max(0, 1-int64(reader.Buffered()))
		return confirmHTTPSProofEOF(reader, limited)
	}
	return "response_failed"
}

func probeHTTPS204Response(parent, ctx context.Context, conn io.Reader, req *http.Request) (string, bool) {
	code := readHTTPS204Response(conn, req)
	if parent.Err() != nil {
		return "cancelled", false
	}
	if ctx.Err() != nil {
		return "check_timeout", false
	}
	return code, true
}
