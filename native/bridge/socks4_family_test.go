package bridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

func TestRegisteredSOCKS4RejectsIPv6BeforeDial(t *testing.T) {
	for _, version := range []string{"4", "4a"} {
		t.Run(version, func(t *testing.T) {
			server := listenWire(t, func(net.Conn) { t.Error("unsupported destination reached SOCKS server") })
			target := listenTCPWire(t, "tcp6", "[::1]:0", func(net.Conn) { t.Error("unsupported destination escaped directly") })
			node := server.node("socks", "exit")
			node["version"] = version
			proxy, ok := wireBox(t, node).Outbound().Outbound("exit")
			if !ok {
				t.Fatal("registered SOCKS outbound missing")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			conn, err := proxy.DialContext(ctx, "tcp", M.ParseSocksaddr(target.listener.Addr().String()))
			if conn != nil {
				_ = conn.Close()
				t.Fatal("unexpected IPv6 connection")
			}
			if !errors.Is(err, C.ErrSOCKS4AddressFamily) || ctx.Err() != nil ||
				server.calls.Load() != 0 || target.calls.Load() != 0 {
				t.Fatal("IPv6 was not rejected locally as an unsupported address family", err)
			}
		})
	}
}

// Validate the destination on the wire before relaying to the fixed loopback
// echo server. The synthetic name is never resolved by the fixture.
func socksFamilyHandshake(c net.Conn, r *bufio.Reader, target *net.TCPAddr, name string) bool {
	port := uint16(target.Port)
	if target.IP.To4() == nil {
		var greeting [2]byte
		if _, err := io.ReadFull(r, greeting[:]); err != nil || greeting[0] != 5 {
			return false
		}
		methods := make([]byte, greeting[1])
		if _, err := io.ReadFull(r, methods); err != nil || !bytes.Contains(methods, []byte{0}) {
			return false
		}
		if _, err := c.Write([]byte{5, 0}); err != nil {
			return false
		}
		want := append([]byte{5, 1, 0, 4}, target.IP.To16()...)
		want = binary.BigEndian.AppendUint16(want, port)
		request := make([]byte, len(want))
		if _, err := io.ReadFull(r, request); err != nil || !bytes.Equal(request, want) {
			return false
		}
		_, err := c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
		return err == nil
	}
	var header [8]byte
	if _, err := io.ReadFull(r, header[:]); err != nil || header[0] != 4 || header[1] != 1 ||
		binary.BigEndian.Uint16(header[2:4]) != port {
		return false
	}
	if _, err := r.ReadSlice(0); err != nil { // USERID
		return false
	}
	if name == "" {
		if !bytes.Equal(header[4:], target.IP.To4()) {
			return false
		}
	} else {
		// SOCKS4a uses 0.0.0.x (x != 0), then a NUL-terminated remote name.
		if binary.BigEndian.Uint32(header[4:]) == 0 || binary.BigEndian.Uint32(header[4:]) > 255 {
			return false
		}
		if host, err := r.ReadSlice(0); err != nil || string(host) != name+"\x00" {
			return false
		}
	}
	_, err := c.Write([]byte{0, 90, 0, 0, 127, 0, 0, 1})
	return err == nil
}

func TestRegisteredSOCKSFamilyWirePayload(t *testing.T) {
	for _, tc := range []struct{ label, version, name string }{
		{"4-ipv4", "4", ""},
		{"4a-ipv4", "4a", ""},
		{"4a-remote-name", "4a", "echo.example.invalid"},
		{"5-ipv6", "5", ""},
	} {
		t.Run(tc.label, func(t *testing.T) {
			network, address := "tcp4", "127.0.0.1:0"
			if tc.version == "5" {
				network, address = "tcp6", "[::1]:0"
			}
			echo := listenTCPWire(t, network, address, func(c net.Conn) { _, _ = io.Copy(c, c) })
			target := echo.listener.Addr().(*net.TCPAddr)
			server := listenWire(t, func(c net.Conn) {
				r := bufio.NewReader(c)
				if !socksFamilyHandshake(c, r, target, tc.name) {
					t.Error("unexpected SOCKS handshake or destination")
					return
				}
				relayWire(c, r, target.String())
			})
			node := server.node("socks", "exit")
			node["version"] = tc.version
			proxy, ok := wireBox(t, node).Outbound().Outbound("exit")
			if !ok {
				t.Fatal("registered SOCKS outbound missing")
			}
			destination := target.String()
			if tc.name != "" {
				destination = net.JoinHostPort(tc.name, strconv.Itoa(target.Port))
			}
			if err := payloadWire(t, proxy, destination); err != nil || server.calls.Load() != 1 || echo.calls.Load() != 1 {
				t.Fatal("supported destination did not traverse the registered SOCKS hop exactly once", err)
			}
		})
	}
}
