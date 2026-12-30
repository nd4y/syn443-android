// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"

	netbird "io.syn443/engine-netbird"
)

// The names and addresses are synthetic. All listeners, including both
// encrypted hops and the URLTest target, are on loopback.
func localBinarySet(t *testing.T, rule option.DefaultHeadlessRule) []byte {
	t.Helper()
	var b bytes.Buffer
	rules := option.PlainRuleSet{Rules: []option.HeadlessRule{{Type: C.RuleTypeDefault, DefaultOptions: rule}}}
	if err := srs.Write(&b, rules, C.RuleSetVersionCurrent); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Count real TLS sockets separately from the top-level decisions recorded
// by LocalActivity. A selected group alone does not prove a payload path.
func countedLocalVLESS(t *testing.T, tag string) (map[string]any, *wireFixture) {
	t.Helper()
	node, _ := vlessWire(t, "tls")
	target := fmt.Sprintf("127.0.0.1:%d", node["server_port"])
	tap := listenWire(t, func(conn net.Conn) { relayWire(conn, conn, target) })
	node["tag"] = tag
	node["server_port"] = tap.listener.Addr().(*net.TCPAddr).Port
	return node, tap
}

func localBinaryTraffic(t *testing.T, r *Runtime, domain string, target *wireFixture, entry, exit *wireFixture, twoHops bool) {
	t.Helper()
	start, far, deliveries := entry.calls.Load(), exit.calls.Load(), target.calls.Load()
	client, router := net.Pipe()
	defer client.Close()
	defer router.Close()
	ctx, cancel := context.WithTimeout(r.routes.ctx, 6*time.Second)
	defer cancel()
	until, _ := ctx.Deadline()
	if err := client.SetDeadline(until); err != nil {
		t.Fatal(err)
	}
	m := adapter.InboundContext{
		Inbound: "fixture", InboundType: C.TypeTun, Domain: domain,
		Source:      M.ParseSocksaddr("192.0.2.1:32100"),
		Destination: M.ParseSocksaddr(target.listener.Addr().String()),
	}
	// RouteConnectionEx can return before the asynchronous pipes close.
	done := make(chan struct{}, 1)
	go r.box.Router().RouteConnectionEx(ctx, router, m, func(_ error) { done <- struct{}{} })
	if _, err := client.Write([]byte("hop")); err != nil {
		t.Fatal(err)
	}
	var result [3]byte
	if _, err := io.ReadFull(client, result[:]); err != nil || string(result[:]) != "ack" {
		t.Fatalf("fixture payload failed: %v", err)
	}
	var wantExit int32
	if twoHops {
		wantExit = 1
	}
	if target.calls.Load() != deliveries+1 || entry.calls.Load() != start+1 || exit.calls.Load()-far != wantExit {
		t.Fatalf("unexpected payload path: deliveries=%d entry=%d exit=%d", target.calls.Load()-deliveries, entry.calls.Load()-start, exit.calls.Load()-far)
	}
	_ = client.Close()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("router did not retire the connection")
	}
}

func TestLocalBinaryRulesFollowChainedDefaultAndIsolateReplacements(t *testing.T) {
	allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
	type obj = map[string]any
	const oldName = "first.example.invalid"
	const newName = "second.example.invalid"
	sets := map[string][]byte{
		"/names.srs":     localBinarySet(t, option.DefaultHeadlessRule{Domain: []string{oldName}}),
		"/changed.srs":   localBinarySet(t, option.DefaultHeadlessRule{Domain: []string{newName}}),
		"/addresses.srs": localBinarySet(t, option.DefaultHeadlessRule{IPCIDR: []string{"127.0.0.1/32"}}),
	}
	echo := func(c net.Conn) {
		var input [3]byte
		if _, err := io.ReadFull(c, input[:]); err == nil && string(input[:]) == "hop" {
			_, _ = io.WriteString(c, "ack")
		}
	}
	matched := listenWire(t, echo)
	other := listenTCPWire(t, "tcp4", "127.0.0.2:0", echo)
	path := filepath.Join(t.TempDir(), "routes.db")
	run := func(namespace, names, domain string, available, expectStart bool) {
		t.Helper()
		// The cache key is namespace + tag. Kotlin separately verifies how the
		// namespace is derived from the source URLs. Give each start independent
		// loopback endpoints so a late cancelled GET cannot enter the next run.
		var attempts, domains, addresses atomic.Int32
		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			attempts.Add(1)
			data, known := sets[req.URL.Path]
			if !known || req.Method != http.MethodGet || req.Header.Get("Accept") != "application/octet-stream" || req.TLS == nil {
				t.Error("unexpected rule set request")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if !available {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if req.URL.Path == "/addresses.srs" {
				addresses.Add(1)
			} else {
				domains.Add(1)
			}
			// Force distinct sockets even when the requests are serialized.
			w.Header().Set("Connection", "close")
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(data)
		}))
		defer upstream.Close()
		ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}))
		var probes atomic.Int32
		probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			probes.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}))
		defer probe.Close()
		first, entry := countedLocalVLESS(t, "entry")
		last, exit := countedLocalVLESS(t, "fallback")
		last["detour"] = "regional"
		remote := func(tag, name string) obj {
			return obj{"type": "remote", "format": "binary", "url": upstream.URL + name, "tag": tag, "download_detour": "fallback", "update_interval": "24h"}
		}
		// No explicit final. The first VLESS exit is itself reached through the
		// same two selectors and URLTest used by the single-hop regional rules.
		cfg, err := json.Marshal(obj{
			"log":          obj{"disabled": true},
			"experimental": obj{"cache_file": obj{"enabled": true, "path": path, "cache_id": namespace}},
			"certificate":  obj{"store": "none", "certificate": []string{ca}},
			"dns":          obj{"servers": []obj{{"type": "local", "tag": "physical"}}, "final": "physical"},
			"outbounds": []obj{
				last, {"type": "urltest", "tag": "automatic", "outbounds": []string{"entry"}, "url": probe.URL, "interval": "3m"},
				first, {"type": "direct", "tag": "bypass"},
				{"type": "selector", "tag": "inner", "outbounds": []string{"automatic"}},
				{"type": "selector", "tag": "regional", "outbounds": []string{"bypass", "inner"}, "default": "inner"},
			},
			"route": obj{
				"rule_set": []obj{remote("names", names), remote("addresses", "/addresses.srs")},
				"rules":    []obj{{"rule_set": []string{"names"}, "outbound": "regional"}, {"rule_set": []string{"addresses"}, "outbound": "regional"}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		noDNS := dnsProtector{exchange: func([]byte) ([]byte, error) {
			t.Error("unexpected physical DNS")
			return nil, errors.New("physical DNS forbidden")
		}}
		r, err := NewRoutedRuntime(string(cfg), "", 0, noDNS, nil, "first", 1, 0, true)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		err = r.Start()
		if !expectStart {
			if err == nil || attempts.Load() == 0 || r.LocalActivity() != "" {
				t.Fatal("unavailable replacement borrowed a prior rule set or became active")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if available {
			if domains.Load() != 1 || addresses.Load() != 1 || entry.calls.Load() < 2 || exit.calls.Load() != 2 {
				t.Fatal("both fresh sets must arrive via the encrypted chain")
			}
		} else if attempts.Load() != 0 {
			t.Fatal("current cached rules were fetched again")
		}
		if activityPayload(r) != `{"rules":2,"flows":[]}` {
			t.Fatal("background requests counted as application traffic")
		}
		until := time.Now().Add(5 * time.Second)
		for {
			var groups []localGroupView
			if json.Unmarshal([]byte(r.LocalGroups()), &groups) != nil || len(groups) != 3 ||
				groups[0].Index != 1 || groups[0].Manual || groups[1].Index != 4 || groups[1].Selected != 0 ||
				groups[2].Index != 5 || groups[2].Selected != 1 {
				t.Fatal("unexpected local group membership")
			}
			if groups[0].Selected == 0 && probes.Load() > 0 {
				break
			}
			if time.Now().After(until) {
				t.Fatal("no TCP selection for the entry")
			}
			time.Sleep(10 * time.Millisecond)
		}
		// The domain on the matching IP wins by order. The other name on
		// the same IP uses rule 1. An unmatched address takes both hops.
		miss := newName
		if domain == newName {
			miss = oldName
		}
		localBinaryTraffic(t, r, domain, matched, entry, exit, false)
		if activityPayload(r) != `{"rules":2,"flows":[{"rule":0,"outbound":5,"tcp":1,"udp":0,"tcpReply":[2],"tcpAnswered":1}]}` {
			t.Fatal("active binary domain set did not take precedence over the address set")
		}
		localBinaryTraffic(t, r, miss, matched, entry, exit, false)
		localBinaryTraffic(t, r, "", other, entry, exit, true)
		if activityPayload(r) != `{"rules":2,"flows":[{"rule":-1,"outbound":0,"tcp":1,"udp":0,"tcpReply":[2,0],"tcpAnswered":1},{"rule":0,"outbound":5,"tcp":1,"udp":0,"tcpReply":[2],"tcpAnswered":1},{"rule":1,"outbound":5,"tcp":1,"udp":0,"tcpReply":[2],"tcpAnswered":1}]}` {
			t.Fatal("domain, address and fallback decisions did not match their TUN counters")
		}
	}
	run("original", "/names.srs", oldName, true, true)
	run("original", "/names.srs", oldName, false, true)
	run("replacement", "/changed.srs", newName, false, false)
	run("replacement", "/changed.srs", newName, true, true)
	run("original", "/names.srs", oldName, false, true)
}
