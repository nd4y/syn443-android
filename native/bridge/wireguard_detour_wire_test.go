//go:build with_gvisor

// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"
	netbird "io.syn443/engine-netbird"
)

// A DNS probe must traverse the VLESS member before URLTest can admit its
// UDP path. Observe the actual userspace WireGuard initiation at BOTH the
// relay and the destination, without claiming that the peer authenticated.
func TestWireGuardEndpointUsesVerifiedURLTestDatagramPath(t *testing.T) {
	allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = target.Close() })
	addr := target.LocalAddr().(*net.UDPAddr)
	observed := make(chan []byte, 1)
	initiation := func(packet []byte) bool {
		return len(packet) == 148 && bytes.Equal(packet[:4], []byte{1, 0, 0, 0})
	}
	relay, forwarded := socksUDPWireObserved(t, addr, func(packet []byte) {
		if initiation(packet) {
			select {
			case observed <- bytes.Clone(packet):
			default:
			}
		}
	})
	// The actual carrier is VLESS. The server-side test relay lets us
	// observe its decrypted UDP payload independently of the endpoint.
	inbound, carrier := vlessWireNodes(t, []string{"h2", "http/1.1"}, nil, nil)
	// Hold the HTTP response until after the snapshot. The UDP choice must
	// become usable independently, without implying any selected TCP member.
	releaseTCP := make(chan struct{})
	tcp := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-releaseTCP }))
	t.Cleanup(tcp.Close)
	defer close(releaseTCP)
	wireNetworkBox(t, []map[string]any{inbound}, []map[string]any{
		relay.node("socks", "relay"), {"type": "direct", "tag": "probe"},
	}, map[string]any{"route": map[string]any{"final": "relay", "rules": []any{
		map[string]any{"network": "tcp", "outbound": "probe"},
	}}})
	carrier["tag"] = "carrier"
	local, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"log": map[string]any{"disabled": true},
		"dns": map[string]any{"servers": []any{map[string]any{"type": "local", "tag": "physical"}}, "final": "physical"},
		"endpoints": []any{map[string]any{
			"type": "wireguard", "tag": "tunnel", "address": []string{"192.0.2.1/32"}, "mtu": 1280,
			"private_key": base64.StdEncoding.EncodeToString(local.Bytes()), "detour": "pool",
			"peers": []any{map[string]any{
				"address": "127.0.0.1", "port": addr.Port, "allowed_ips": []string{"192.0.2.2/32"},
				"public_key":                    base64.StdEncoding.EncodeToString(peer.PublicKey().Bytes()),
				"persistent_keepalive_interval": 1,
			}},
		}},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "ordinary"},
			carrier,
			map[string]any{"type": "urltest", "tag": "pool", "outbounds": []string{"carrier"},
				"url": tcp.URL + "/probe", "udp_url": "udp://" + addr.String() + "?name=" + udpProbeQuestion},
		},
		"route": map[string]any{"final": "ordinary", "rules": []any{
			map[string]any{"port": 53, "action": "hijack-dns"},
			map[string]any{"ip_cidr": "192.0.2.2/32", "outbound": "tunnel"},
		}},
	})
	if err != nil {
		t.Fatal("cannot create endpoint fixture")
	}
	r, err := NewRoutedRuntime(string(body), "", 0, dnsProtector{exchange: func([]byte) ([]byte, error) { return nil, errors.New("unexpected DNS") }}, nil, "first", 1, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if err = r.Start(); err != nil {
		t.Fatal("endpoint did not start")
	}
	if r.box.Outbound().Default().Tag() != "ordinary" {
		t.Fatal("endpoint changed default")
	}
	endpoint, ok := r.box.Outbound().Outbound("tunnel")
	if !ok || endpoint.Type() != "wireguard" {
		t.Fatal("endpoint missing from outbound lookup")
	}
	// Peer requests must stop before either the DNS action or the default
	// direct path. A locally initiated flow to the same tunnel still routes.
	for _, protocol := range []string{"tcp", "udp", "icmp"} {
		for _, address := range []string{"192.0.2.1:53", "127.0.0.1:443", "198.51.100.10:443", "[2001:db8::1]:53"} {
			metadata := adapter.InboundContext{
				Inbound: "tunnel", InboundType: "wireguard", Network: protocol,
				Source: M.ParseSocksaddr("192.0.2.2:30000"), Destination: M.ParseSocksaddr(address),
			}
			if _, err := r.box.Router().PreMatch(metadata, nil, 0, false); !rule.IsRejected(err) {
				t.Fatal("new WireGuard inbound escaped the first rule")
			}
		}
	}
	outgoing := adapter.InboundContext{
		Inbound: "tun", InboundType: "tun", Network: "tcp",
		Source: M.ParseSocksaddr("192.0.2.1:30000"), Destination: M.ParseSocksaddr("192.0.2.2:443"),
	}
	if _, err := r.box.Router().PreMatch(outgoing, nil, 0, false); err != nil {
		t.Fatal("local outbound rejected by peer guard")
	}
	if err = target.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err = serveUDPProbeAnswer(target, func(m *dns.Msg) {
		m.Answer = []dns.RR{udpProbeA(udpProbeQuestion)}
	}); err != nil {
		t.Fatal("UDP member was not probed before tunnel startup")
	}
	packet := make([]byte, 2048)
	n, remote, err := target.ReadFromUDP(packet)
	if err != nil || !initiation(packet[:n]) {
		t.Fatal("missing userspace WireGuard initiation")
	}
	_, _ = target.WriteToUDP([]byte{0}, remote)
	select {
	case seen := <-observed:
		if !bytes.Equal(seen, packet[:n]) || forwarded.Load() < 2 {
			t.Fatal("wire packet bypassed the selected proxy")
		}
	case <-time.After(time.Second):
		t.Fatal("relay did not carry the endpoint datagram")
	}
	var rows []localGroupView
	if json.Unmarshal([]byte(r.LocalGroups()), &rows) != nil || len(rows) != 1 ||
		rows[0] != (localGroupView{Index: 2, Size: 1, Selected: -1, UDP: 0}) {
		t.Fatal("URLTest must report the WireGuard UDP member without a TCP selection")
	}
}
