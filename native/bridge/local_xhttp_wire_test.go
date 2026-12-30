package bridge

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Keep the wire types from LocalProxyOptionsTest.validatesXhttpStringRangesAndBounds.
// The private catalogue uses a different, normalized XMUX representation.
func localXHTTPOptions(mode string) map[string]any {
	xmux := map[string]any{
		"max_connections": "2", "c_max_reuse_times": "1", "h_max_request_times": "1-200",
		"h_max_reusable_secs": "2147483647", "h_keep_alive_period": -1,
	}
	options := map[string]any{"type": "xhttp", "path": "/example", "mode": mode, "xmux": xmux}
	if mode == "packet-up" {
		xmux["max_connections"], xmux["max_concurrency"] = "0", "2-4"
		options["host"] = "cdn.example.invalid"
		options["sc_max_buffered_posts"] = 6
		options["sc_max_each_post_bytes"] = "512-2048"
		options["sc_stream_up_server_secs"] = "4-12"
		options["session_placement"], options["session_key"] = "header", "X-Session"
		options["seq_placement"], options["seq_key"] = "query", "position"
		options["x_padding_method"], options["x_padding_obfs_mode"] = "tokenish", true
		options["x_padding_header"], options["x_padding_key"] = "X-Test", "pad"
		options["x_padding_placement"], options["uplink_http_method"] = "queryInHeader", "GET"
	}
	return options
}

func localXHTTPUplink(headers *http2.MetaHeadersFrame, mode string) bool {
	if headers.Truncated {
		return false
	}
	path, err := url.ParseRequestURI(headers.PseudoValue("path"))
	if err != nil || strings.TrimSuffix(path.Path, "/") != "/example" {
		return false
	}
	if mode == "stream-one" {
		return headers.PseudoValue("method") == "POST"
	}
	// A GET without a sequence number could be the download stream.
	if headers.PseudoValue("method") != "GET" || headers.PseudoValue("authority") != "cdn.example.invalid" ||
		path.Query().Get("position") != "0" {
		return false
	}
	var session, padding bool
	for _, field := range headers.Fields {
		switch field.Name {
		case "x-session":
			session = field.Value != ""
		case "x-test":
			value, err := url.Parse(field.Value)
			padding = err == nil && value.Query().Get("pad") != ""
		}
	}
	return session && padding
}

// Relay the original HTTP/2 frames unchanged between two authenticated TLS
// connections on loopback. Keep only a yes/no witness, never headers or payloads.
func observeLocalXHTTP(t *testing.T, node map[string]any, mode string) <-chan struct{} {
	t.Helper()
	upstream := net.JoinHostPort("127.0.0.1", strconv.Itoa(node["server_port"].(int)))
	credentials := node["tls"].(map[string]any)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(credentials["certificate"].([]string)[0])) {
		t.Fatal("invalid fixture certificate")
	}
	leaf, _, certificate := wireTLS(t)
	credentials["certificate"] = []string{leaf}
	observed := make(chan struct{}, 1)
	observer := listenWire(t, func(raw net.Conn) {
		client := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2"}})
		if client.Handshake() != nil || client.ConnectionState().NegotiatedProtocol != "h2" {
			return
		}
		server, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp4", upstream, &tls.Config{
			RootCAs: roots, ServerName: "wire.example.invalid", NextProtos: []string{"h2"},
		})
		if err != nil {
			return
		}
		if server.ConnectionState().NegotiatedProtocol != "h2" {
			_ = server.Close()
			return
		}
		_ = server.SetDeadline(time.Now().Add(4 * time.Second))
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(client, server)
			_ = raw.Close()
			close(done)
		}()
		defer func() {
			_ = raw.Close()
			_ = server.Close()
			<-done
		}()
		stream := io.TeeReader(client, server)
		var preface [len(http2.ClientPreface)]byte
		if _, err := io.ReadFull(stream, preface[:]); err != nil || string(preface[:]) != http2.ClientPreface {
			return
		}
		frames := http2.NewFramer(io.Discard, stream)
		frames.MaxHeaderListSize = 64 << 10
		frames.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
		var uplink uint32
		for {
			frame, err := frames.ReadFrame()
			if err != nil {
				return
			}
			switch f := frame.(type) {
			case *http2.MetaHeadersFrame:
				if !f.StreamEnded() && localXHTTPUplink(f, mode) {
					uplink = f.StreamID
				}
			case *http2.DataFrame:
				// Do not accept headers followed by a transport failure as
				// evidence that even a denied client sent its request.
				if uplink == 0 || f.StreamID != uplink || len(f.Data()) == 0 {
					continue
				}
				select {
				case observed <- struct{}{}:
				default:
				}
			}
		}
	})
	node["server_port"] = observer.listener.Addr().(*net.TCPAddr).Port
	return observed
}

func TestLocalXHTTPImportedOptions(t *testing.T) {
	for _, mode := range []string{"packet-up", "stream-one"} {
		for _, scenario := range []string{"valid", "wrong-uuid"} {
			t.Run(mode+"/"+scenario, func(t *testing.T) {
				target := listenWire(t, func(conn net.Conn) { _, _ = io.Copy(conn, conn) })
				// Check once more after both engines and the observer have retired.
				t.Cleanup(func() {
					want := int32(0)
					if scenario == "valid" {
						want = 1
					}
					if target.calls.Load() != want {
						t.Error("unexpected final XHTTP target connection count")
					}
				})
				server := localXHTTPOptions(mode)
				delete(server, "xmux") // Multiplexing policy belongs to the client.
				node, _ := vlessTransportWire(t, []string{"h2"}, localXHTTPOptions(mode), server)
				node["packet_encoding"] = ""
				observed := observeLocalXHTTP(t, node, mode)
				if scenario == "wrong-uuid" {
					node["uuid"] = wireUUID(t)
				}
				client := wireBox(t, node)
				proxy, ok := client.Outbound().Outbound("exit")
				if !ok {
					t.Fatal("local VLESS exit missing")
				}
				err := payloadWire(t, proxy, target.listener.Addr().String())
				select {
				case <-observed:
				case <-time.After(time.Second):
					t.Fatal("required XHTTP uplink was not observed on h2")
				}
				if scenario == "valid" {
					if err != nil || target.calls.Load() != 1 {
						t.Fatal("local XHTTP did not deliver the expected echo exactly once")
					}
				} else if err == nil || target.calls.Load() != 0 {
					t.Fatal("wrong VLESS identity reached the target or bypassed XHTTP")
				}
			})
		}
	}
}
