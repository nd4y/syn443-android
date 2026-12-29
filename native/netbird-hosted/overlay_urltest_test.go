// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"bufio"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/protocol/group"
)

const (
	cycleURLGroup = "mobile"
	cycleURLHost  = "syn443-fixture-urltest"
)

type cycleURLTest struct {
	rejected   atomic.Bool
	resolved   atomic.Bool
	answered   atomic.Bool
	probeBytes atomic.Int64
	target     *wireFixture
}

// This name exists only in the working VLESS server's resolver. Neither the
// physical resolver nor the control fixture can answer the URLTest question.
func (p *cycleURLTest) serverDNS(raw []byte) ([]byte, error) {
	var query mdns.Msg
	if query.Unpack(raw) != nil || len(query.Question) != 1 ||
		query.Question[0].Name != mdns.Fqdn(cycleURLHost) || query.Question[0].Qclass != mdns.ClassINET {
		return directFixtureDNS(raw)
	}
	answer := new(mdns.Msg).SetReply(&query)
	q := query.Question[0]
	if q.Qtype == mdns.TypeA {
		answer.Answer = []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 60},
			A:   net.IPv4(127, 0, 0, 1).To4(),
		}}
		p.resolved.Store(true)
	}
	return answer.Pack()
}

func (p *cycleURLTest) nodes(t *testing.T, entry map[string]any, ingress *hostedIngress, baseline int64) (map[string]any, map[string]any) {
	t.Helper()
	// Hold the failed address for the entire cycle. A closed ephemeral port
	// could be reused by an unrelated listener before the group scans it.
	refusal := listenWire(t, func(conn net.Conn) {
		var first [1]byte
		if _, err := io.ReadFull(conn, first[:]); err == nil {
			p.rejected.Store(true)
		}
		// listenWire closes the socket without completing the TLS handshake.
	})
	unavailable := maps.Clone(entry)
	unavailable["tag"] = "unavailable"
	unavailable["server_port"] = refusal.listener.Addr().(*net.TCPAddr).Port

	// verifyCycleControl drained its only stream. A fresh URLTest has no
	// history and cannot release an SDK dial until the HTTP reply. Assign the
	// whole probe connection its own counter, including any late close bytes.
	ingress.mu.Lock()
	if ingress.closed || len(ingress.active) != 0 || ingress.nextProbe != nil || ingress.forwarded.Load() != baseline {
		ingress.mu.Unlock()
		t.Fatal("URLTest requires an idle control entrance")
	}
	ingress.nextProbe = &p.probeBytes
	ingress.mu.Unlock()

	p.target = listenWire(t, func(conn net.Conn) {
		request, err := http.ReadRequest(bufio.NewReader(io.LimitReader(conn, 4096)))
		if err != nil {
			return
		}
		defer request.Body.Close()
		host := net.JoinHostPort(cycleURLHost, strconv.Itoa(conn.LocalAddr().(*net.TCPAddr).Port))
		if request.Method != http.MethodHead || request.Host != host || request.RequestURI != "/ready" || !p.resolved.Load() {
			return
		}
		ingress.mu.Lock()
		isolated := ingress.nextProbe == nil && len(ingress.active) == 1 && ingress.forwarded.Load() == baseline
		ingress.mu.Unlock()
		if !isolated {
			return
		}
		const response = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
		if n, err := io.WriteString(conn, response); err == nil && n == len(response) {
			p.answered.Store(true)
		}
	})
	host := net.JoinHostPort(cycleURLHost, strconv.Itoa(p.target.listener.Addr().(*net.TCPAddr).Port))
	pool := map[string]any{
		"type": "urltest", "tag": cycleURLGroup, "outbounds": []string{"unavailable", "exit"},
		"url": "http://" + host + "/ready", "interval": "5m", // longer than this entire isolated fixture
	}
	return unavailable, pool
}

func (p *cycleURLTest) observed() bool {
	return p.rejected.Load() && p.resolved.Load() && p.answered.Load() && p.probeBytes.Load() > 0 && p.target.calls.Load() == 1
}

func (p *cycleURLTest) ready(pool *group.URLTest, address netip.Addr, after time.Time) bool {
	return p.observed() && slices.Equal(pool.All(), []string{"unavailable", "exit"}) && pool.NowTCP() == "exit" &&
		hostedPeerOnPath(address, "vless", "exit", true, "", cycleURLGroup, after)
}
