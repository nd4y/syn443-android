// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	netbird "io.syn443/engine-netbird"
)

// The receiver accepts one UDP challenge per listener. Separate pairs keep
// the cold /32 and the first post-DNS connections independently observable.
type hostedRoutedPair struct {
	tcpPort, udpPort int
	tcpID, udpID     byte
}

var (
	hostedRouted = hostedRoutedPair{18104, 18105, 4, 5}
	hostedNamed  = hostedRoutedPair{18106, 18107, 6, 7}
)

// Keep the production platform's physical DNS and socket hooks observable.
// The two SDK peers use the fixture's isolated loopback underlay.
type hostedLocalPlatform struct {
	localDNSPlatform
	dns *hostedPeerDNS
}

func (p *hostedLocalPlatform) ExchangeDNS(raw []byte) ([]byte, error) {
	return p.dns.physical(raw)
}

func hostedLocalRouter(t *testing.T, owner *directLocalOwner, peer netip.Addr, dns *hostedPeerDNS) (*Runtime, *hostedLocalPlatform) {
	t.Helper()
	requireHostedNetBirdIsolation(t)
	if !peer.Is4() || !peer.IsGlobalUnicast() {
		t.Fatal("invalid local router peer")
	}
	// LocalRoutePlan's Wi-Fi projection, with an in-memory TUN input below.
	// The unused cellular branch has no automatic probes. Only the exact
	// domain selects NB/LAN. A cold address must hit the /32 reject instead
	// of the deliberately different LAN default.
	type obj = map[string]any
	raw, err := json.Marshal(obj{
		"log": obj{"disabled": true},
		"outbounds": []obj{
			{"type": "direct", "tag": "lan"},
			{"type": "vless", "tag": "mobile", "server": "127.0.0.1", "server_port": 18199,
				"uuid": "00000000-0000-4000-8000-000000000001", "tls": obj{"enabled": true, "server_name": "proxy.example.invalid"}},
			{"type": "netbird", "tag": "mesh", "connection_mode": "direct",
				"management_url": hostedServerURL, "hostname": "hosted-peer-a",
				"state_directory": owner.directory, "local_namespace": owner.namespace,
				"local_recovery_evidence": owner.evidence},
			{"type": "selector", "tag": "NB/LAN", "outbounds": []string{"mesh", "lan"}, "default": "mesh"},
		},
		"dns": obj{
			"servers": []obj{{"tag": "physical", "address": "local"}, {"type": "netbird", "tag": "mesh-dns", "outbound": "mesh"}},
			"rules":   []obj{{"domain": []string{dns.name, hostedUnassignedName}, "server": "mesh-dns"}},
			"final":   "physical", "reverse_mapping": true, "independent_cache": true,
		},
		"route": obj{
			// The hosted Linux SDK rejects Android VPN takeover at construction.
			// Keep the platform monitor and all Wi-Fi and cellular rules enabled.
			"auto_detect_interface": true, "concurrent_dial": false, "override_android_vpn": C.IsAndroid, "final": "lan",
			"rules": []obj{
				{"action": "hijack-dns", "port": []int{53}},
				{"protocol": []string{"netbird"}, "network_type": []string{"wifi"}, "outbound": "lan"},
				{"protocol": []string{"netbird"}, "network_type": []string{"cellular"}, "outbound": "mobile"},
				{"domain": []string{dns.name}, "outbound": "NB/LAN"},
				{"action": "reject", "source_ip_cidr": []string{"192.0.2.1/32"}, "ip_cidr": []string{netip.PrefixFrom(peer, 32).String()}},
			},
		},
	})
	if err != nil {
		t.Fatal("cannot encode local router")
	}
	p := &hostedLocalPlatform{dns: dns}
	p.state.Store("wifi") // No SSID rules, so the real platform supplies just the type.
	allowed, physical := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() {
		netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, physical
		if p.sockets.Load() != 0 {
			t.Error("local router attempted a physical socket")
		}
	})
	r, err := NewRoutedRuntime(string(raw), "", 0, p, p, "test0", 1, 0, true)
	if err != nil {
		// Only report fixed stages. Never include a configuration or SDK error.
		switch err.Error() {
		case "invalid engine configuration":
			t.Fatal("cannot decode local router")
		case "engine construction failed":
			t.Fatal("cannot initialize local router SDK")
		default:
			t.Fatal("cannot construct local router")
		}
	}
	t.Cleanup(func() {
		if r.routes.ctx.Err() == nil {
			_ = r.Close()
		}
	})
	if r.Start() != nil {
		t.Fatal("cannot start local router")
	}
	return r, p
}

// The activity snapshot is a separate assertion about the selected rule.
// Delivery is established by the peer's nonce echoes and receive counts.
func hostedLocalRouted(t *testing.T, r *Runtime, p *hostedLocalPlatform, delivered bool) {
	t.Helper()
	var status struct {
		Rules int
		Flows []localActivityFlow
	}
	var groups []localGroupView
	if p.sockets.Load() != 0 || json.Unmarshal([]byte(activityPayload(r)), &status) != nil || status.Rules != 5 ||
		json.Unmarshal([]byte(r.LocalGroups()), &groups) != nil || len(groups) != 1 || groups[0].Index != 3 || groups[0].Size != 2 ||
		!groups[0].Manual || groups[0].Selected != 0 || groups[0].UDP != 0 {
		t.Fatal("local router lost the selected overlay path")
	}
	if !delivered {
		if len(status.Flows) != 0 {
			t.Fatal("cold IP selected an outbound")
		}
		return
	}
	if len(status.Flows) != 1 || status.Flows[0].Rule != 3 || status.Flows[0].Outbound != 3 ||
		status.Flows[0].TCP != 1 || status.Flows[0].UDP != 1 {
		t.Fatal("local router did not select the peer domain exactly once per transport")
	}
}

// net.Pipe has no packet addressing. Supply just the numeric TUN
// destination on reads and require that same source on the way back.
type hostedLocalPackets struct{ localReplyWirePackets }

func (p *hostedLocalPackets) WritePacket(b *buf.Buffer, source M.Socksaddr) error {
	if source.Addr.Unmap() != p.target.Addr || source.Port != p.target.Port || source.Fqdn != "" {
		b.Release()
		return net.ErrClosed
	}
	return p.PacketConn.WritePacket(b, source)
}

func hostedLocalRouterProbe(t *testing.T, parent context.Context, r *Runtime, ip netip.Addr, udp, deliver bool) {
	t.Helper()
	if reason := hostedRouterChallenge(parent, r.box.Router(), ip, hostedRouted, udp, deliver); reason != "" {
		t.Fatal(reason)
	}
}

// Use the same numeric TUN challenge on the local and managed routers. The
// caller reports failures in its own stage and never includes wire data.
func hostedRouterChallenge(parent context.Context, router adapter.Router, ip netip.Addr, pair hostedRoutedPair, udp, deliver bool) string {
	if deliver {
		return hostedRouterExchange(parent, router, ip, pair, udp, nil)
	}
	return hostedRouterExchange(parent, router, ip, pair, udp, rule.IsRejected)
}

// A withdrawn managed DNS assignment is dropped before rule matching.
// Keep that exact error separate from the existing explicit reject rule.
func hostedRouterExchange(parent context.Context, router adapter.Router, ip netip.Addr, pair hostedRoutedPair, udp bool, reject func(error) bool) string {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	client, inbound := net.Pipe()
	defer client.Close()
	defer inbound.Close()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if client.SetDeadline(deadline) != nil || ctx.Err() != nil {
		return "local router challenge unavailable"
	}
	port := uint16(pair.tcpPort)
	if udp {
		port = uint16(pair.udpPort)
	}
	m := adapter.InboundContext{
		InboundType: C.TypeTun, Inbound: "tun-in",
		Source:      M.ParseSocksaddr("192.0.2.1:32100"),
		Destination: M.ParseSocksaddr(netip.AddrPortFrom(ip, port).String()),
	}
	done := make(chan error, 1)
	onClose := func(err error) { done <- err }
	if udp {
		packets := &hostedLocalPackets{localReplyWirePackets{bufio.NewUnbindPacketConn(inbound), m.Destination}}
		go router.RoutePacketConnectionEx(ctx, packets, m, onClose)
	} else {
		go router.RouteConnectionEx(ctx, inbound, m, onClose)
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "local router challenge unavailable"
	}
	n, err := client.Write(nonce[:])
	if reject != nil {
		// The graph has no sniff step. Even a failed dial or a timeout is
		// insufficient: no bytes may be consumed and the cause must match.
		select {
		case closed := <-done:
			if n != 0 || err == nil || !reject(closed) || ctx.Err() != nil {
				return "cold IP was not rejected by local router"
			}
		case <-ctx.Done():
			return "local router did not reject the cold IP in time"
		}
		return ""
	}
	if n != len(nonce) || err != nil {
		return "local router challenge failed"
	}
	var reply [3 + 24 + 1]byte
	if udp {
		n, err = client.Read(reply[:])
		if err != nil || n != 3+len(nonce) || reply[0] != pair.udpID || binary.BigEndian.Uint16(reply[1:3]) == 0 ||
			!bytes.Equal(reply[3:n], nonce[:]) {
			return "routed keyless UDP delivery failed"
		}
	} else {
		n, err = io.ReadFull(client, reply[:1+len(nonce)])
		if err != nil || reply[0] != pair.tcpID || !bytes.Equal(reply[1:n], nonce[:]) {
			return "routed keyless TCP delivery failed"
		}
	}
	_ = client.Close()
	select {
	case <-done:
	case <-ctx.Done():
		return "local router did not retire the challenge"
	}
	if ctx.Err() != nil {
		return "local router challenge expired"
	}
	return ""
}
