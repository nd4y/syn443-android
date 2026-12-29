//go:build with_gvisor

// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	netbird "io.syn443/engine-netbird"
)

// Only the remote WireGuard netstack owns this socket. The URLTest probe
// uses a different name, address family, query type and listener.
func answerWireGuardDNS(socket net.PacketConn, client netip.Addr, question dns.Question, answer net.IP) error {
	buf := make([]byte, 4096)
	n, source, err := socket.ReadFrom(buf)
	if err != nil {
		return err
	}
	from, err := netip.ParseAddrPort(source.String())
	if err != nil || from.Addr() != client || from.Port() == 0 {
		return errors.New("wrong decrypted DNS source")
	}
	var query dns.Msg
	if query.Unpack(buf[:n]) != nil || query.Response || query.Opcode != dns.OpcodeQuery ||
		len(query.Question) != 1 || query.Question[0] != question {
		return errors.New("unexpected decrypted DNS question")
	}
	reply := new(dns.Msg).SetReply(&query)
	reply.Authoritative = true
	if answer == nil {
		reply.Rcode = dns.RcodeNameError
	} else {
		reply.Answer = []dns.RR{&dns.AAAA{
			Hdr:  dns.RR_Header{Name: question.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
			AAAA: answer,
		}}
	}
	packet, err := reply.Pack()
	if err != nil {
		return err
	}
	if written, err := socket.WriteTo(packet, source); err != nil || written != len(packet) {
		return errors.New("incomplete tunneled DNS reply")
	}
	return nil
}

func TestWireGuardLocalIPv6DNSViaURLTest(t *testing.T) {
	allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
	client, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal("client key generation failed")
	}
	server, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal("peer key generation failed")
	}
	clientIP := netip.MustParseAddr("2001:db8::1")
	serverIP := netip.MustParseAddr("2001:db8::53")
	target := netip.AddrPortFrom(serverIP, 53)
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("192.0.2.2"), serverIP}, nil, 1280)
	if err != nil {
		t.Fatal("cannot create dual-stack DNS peer")
	}
	bind := &localPeerSocket{Bind: conn.NewDefaultBind()}
	remote := device.NewDevice(tun, bind, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(remote.Close)
	public := client.PublicKey()
	if err = remote.IpcSet("private_key=" + hex.EncodeToString(server[:]) + "\npublic_key=" + hex.EncodeToString(public[:]) +
		"\nallowed_ip=192.0.2.1/32\nallowed_ip=" + clientIP.String() + "/128\n"); err != nil {
		t.Fatal("cannot configure dual-stack DNS peer")
	}
	if err = remote.Up(); err != nil {
		t.Fatal("cannot start DNS peer")
	}
	bind.mu.Lock()
	outer := bind.socket
	bind.mu.Unlock()
	if outer == nil {
		t.Fatal("missing peer carrier socket")
	}
	peer, err := stack.ListenUDPAddrPort(target)
	if err != nil {
		t.Fatal("cannot listen on private IPv6 resolver")
	}
	t.Cleanup(func() { _ = peer.Close() })

	const outside = "outside.example.invalid."
	var physical atomic.Int32
	protector := dnsProtector{exchange: func(raw []byte) ([]byte, error) {
		physical.Add(1)
		var q dns.Msg
		if q.Unpack(raw) != nil || len(q.Question) != 1 || q.Question[0].Name != outside {
			return nil, errors.New("private DNS reached the physical resolver")
		}
		response, err := localDNSAnswer(&q, 10)
		if err != nil {
			return nil, err
		}
		return response.Pack()
	}}
	type obj = map[string]any
	r, tunnel := localPeerRuntime(t, client, server.PublicKey(), outer.LocalAddr().(*net.UDPAddr).Port,
		&localPeerDecisions{}, protector, func(config obj) {
			endpoint := config["endpoints"].([]obj)[0]
			endpoint["address"] = []string{"192.0.2.1/32", clientIP.String() + "/128"}
			endpoint["peers"].([]obj)[0]["allowed_ips"] = []string{"192.0.2.2/32", serverIP.String() + "/128"}
			config["dns"] = obj{
				"independent_cache": true, "reverse_mapping": true, "final": "physical",
				"servers": []obj{
					{"address": "local", "tag": "physical"},
					{"type": "udp", "tag": "home", "server": serverIP.String(), "server_port": 53, "detour": "tunnel"},
				},
				"rules": []obj{
					{"domain_suffix": []string{"home.example.invalid"}, "server": "home"},
					{"outbound": []string{"any"}, "server": "physical"},
				},
			}
		})

	uncached := adapter.DNSQueryOptions{DisableCache: true}
	control, err := exchangeLocalDNS(r, outside, "", dns.TypeA, uncached)
	if err != nil || control == nil || len(control.Answer) != 1 || physical.Load() != 1 {
		t.Fatal("physical DNS control failed")
	}
	if a, ok := control.Answer[0].(*dns.A); !ok || !a.A.Equal(net.IPv4(192, 0, 2, 10)) {
		t.Fatal("wrong physical DNS control answer")
	}

	// URLTest reports its winning member before WireGuard publishes readiness.
	// Open and close an idle socket; never retry the DNS operation itself.
	ready, cancel := context.WithTimeout(r.routes.ctx, 20*time.Second)
	defer cancel()
	for {
		c, err := tunnel.DialContext(ready, "udp", M.ParseSocksaddr(target.String()))
		if err == nil {
			_ = c.Close()
			break
		}
		if err.Error() != "WireGuard is not ready yet" || ready.Err() != nil {
			t.Fatal("IPv6 endpoint unavailable")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Submit the same question three times. A cached positive or negative
	// response cannot replace any of the three separately witnessed packets.
	const name = "node.home.example.invalid."
	question := dns.Question{Name: name, Qtype: dns.TypeAAAA, Qclass: dns.ClassINET}
	for step, want := range []net.IP{net.ParseIP("2001:db8::9"), nil, net.ParseIP("2001:db8::10")} {
		var groups []localGroupView
		if json.Unmarshal([]byte(r.LocalGroups()), &groups) != nil || len(groups) != 1 ||
			groups[0].Manual || groups[0].Size != 1 || groups[0].UDP != 0 {
			t.Fatal("missing verified UDP selection")
		}
		before := bind.received.Load()
		deadline := time.Now().Add(6 * time.Second)
		if err := peer.SetDeadline(deadline); err != nil {
			t.Fatal("private resolver deadline failed")
		}
		query := new(dns.Msg).SetQuestion(name, dns.TypeAAAA)
		queryID := query.Id
		served := make(chan error, 1)
		go func() { served <- answerWireGuardDNS(peer, clientIP, question, want) }()
		ctx, finish := context.WithDeadline(r.routes.ctx, deadline)
		// Check the suffix rule ahead of outbound:any in an outbound lookup too.
		if step != 0 {
			ctx = adapter.WithContext(ctx, &adapter.InboundContext{Outbound: "ordinary"})
		}
		response, err := r.dnsRouter.Exchange(ctx, query, uncached)
		finish()
		if serveErr := <-served; serveErr != nil {
			t.Fatalf("private IPv6 DNS step %d: %v", step, serveErr)
		}
		if bind.invalid.Load() || bind.received.Load() <= before || physical.Load() != 1 {
			t.Fatalf("wrong carrier or DNS fallback at step %d", step)
		}
		if err != nil || response == nil || !response.Response || response.Id != queryID || len(response.Question) != 1 ||
			response.Question[0] != question {
			t.Fatalf("missing private DNS reply at step %d", step)
		}
		if want == nil {
			if response.Rcode != dns.RcodeNameError || len(response.Answer) != 0 {
				t.Fatal("private NXDOMAIN was lost")
			}
			continue
		}
		if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 1 {
			t.Fatalf("expected private AAAA at step %d", step)
		}
		record, ok := response.Answer[0].(*dns.AAAA)
		if !ok || record.Hdr.Name != name || !record.AAAA.Equal(want) {
			t.Fatalf("wrong private AAAA at step %d", step)
		}
	}
}
