// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"bufio"
	"context"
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
	rejected atomic.Bool
	a, b     *cycleURLExit
}

type cycleURLExit struct {
	tag        string
	probeIP    net.IP
	entry      map[string]any
	server     io.Closer
	ingress    *hostedIngress
	baseline   int64
	resolved   atomic.Bool
	answered   atomic.Bool
	probeBytes atomic.Int64
	target     *wireFixture
}

// Only the two VLESS servers can resolve the probe name. Their answers
// identify distinct HTTP listeners on the same port inside this container.
func (p *cycleURLExit) serverDNS(raw []byte) ([]byte, error) {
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
			A:   p.probeIP,
		}}
		p.resolved.Store(true)
	}
	return answer.Pack()
}

func (p *cycleURLTest) nodes(t *testing.T) (map[string]any, map[string]any) {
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
	unavailable := maps.Clone(p.a.entry)
	unavailable["tag"] = "unavailable"
	unavailable["server_port"] = refusal.listener.Addr().(*net.TCPAddr).Port

	p.a.listenProbe(t, "0")
	port := strconv.Itoa(p.a.target.listener.Addr().(*net.TCPAddr).Port)
	p.b.listenProbe(t, port)
	host := net.JoinHostPort(cycleURLHost, port)
	pool := map[string]any{
		"type": "urltest", "tag": cycleURLGroup, "outbounds": []string{"unavailable", p.a.tag, p.b.tag},
		// Keep the first winner while both loopback probes are healthy.
		// Only a real failed SDK dial should force the change of path.
		"tolerance": 5000,
		"url":       "http://" + host + "/ready",
		"interval":  "5m", // longer than this entire isolated fixture
	}
	return unavailable, pool
}

func (p *cycleURLExit) listenProbe(t *testing.T, port string) {
	t.Helper()
	ingress, baseline := p.ingress, p.baseline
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

	p.target = listenTCPWire(t, "tcp4", net.JoinHostPort(p.probeIP.String(), port), func(conn net.Conn) {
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
}

func (p *cycleURLExit) observed() bool {
	return p.resolved.Load() && p.answered.Load() && p.probeBytes.Load() > 0 && p.target.calls.Load() == 1
}

func (p *cycleURLTest) observed() bool {
	return p.rejected.Load() && p.a.observed() && p.b.observed()
}

func (p *cycleURLTest) ready(pool *group.URLTest, address netip.Addr, exit *cycleURLExit, after time.Time) bool {
	// NowTCP can still describe the last published scan while a failed
	// dial has already retired that path for new TCP connections.
	next, _ := pool.PassiveSelection()
	return p.observed() && slices.Equal(pool.All(), []string{"unavailable", p.a.tag, p.b.tag}) && next == exit.tag &&
		hostedPeerOnPath(address, "vless", exit.tag, true, "", cycleURLGroup, after)
}

func (p *cycleURLExit) disconnect(t *testing.T, ctx context.Context) int64 {
	t.Helper()
	p.ingress.close()
	waitDirect(t, ctx, "VLESS entrance did not drain", func() bool {
		p.ingress.mu.Lock()
		defer p.ingress.mu.Unlock()
		return p.ingress.closed && len(p.ingress.active) == 0
	})
	return p.ingress.forwarded.Load()
}
