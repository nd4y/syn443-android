// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func TestReportTCPPathLocalNamesAndFallback(t *testing.T) {
	snapshot := reportRoster(ReportPageSize)
	for i := range snapshot.Peers {
		snapshot.Peers[i].FQDN = strings.Repeat("<", 96)
	}
	peer := &reportTestPeer{snapshot: snapshot}
	o := reportOwner(t, peer)
	o.options.ConnectionMode = "vless"
	o.options.LocalNamespace = "netbird/" + strings.Repeat("a", 64)
	root := strings.Repeat("&", 256)
	selected := strings.Repeat("Б", 128)
	live := strings.Repeat(">", 256)
	o.options.Detour = root
	group := reportTestSelector{
		graphGroup: graphGroup{graphOutbound: graphOutbound{kind: "selector"}, members: []string{selected, live}},
		current:    selected,
	}
	leaf := graphOutbound{kind: "vless", networks: []string{"tcp"}}
	o.manager = graphManager{nodes: map[string]adapter.Outbound{root: group, selected: leaf, live: leaf}}
	o.underlay = newUnderlay(context.Background(), nil)
	defer o.underlay.Close()
	r := projectConnection(o, snapshot, reportSelection{})
	if r.MetadataUnknown || r.LabelLimit != 256 || r.SelectedProxy != selected || r.ProxyGroup != root || r.TCPPath == nil || *r.TCPPath != (reportTCPPath{State: "idle"}) {
		t.Fatal("long local labels hid routing or reported a pending TCP dial")
	}
	// A URL test can move future dials to another leaf with old sockets open.
	r.TCPPath = &reportTCPPath{State: "single", Count: 2, Proxy: live}
	r.Tag = strings.Repeat("<", 256)
	r.FQDN = strings.Repeat("<", 96)
	var saved connectionReport
	raw := marshal(r)
	if len(raw) > reportSectionBytes || !decodeReport(raw, &saved) || !saved.validFor(o) || saved.validFor(nil) || saved.validFor(&Outbound{}) ||
		saved.TCPPath == nil || *saved.TCPPath != *r.TCPPath || saved.SelectedProxy != selected || saved.ProxyGroup != root || len(saved.Peers) != ReportPageSize {
		t.Fatal("active sockets or local label scope changed across a bounded report")
	}
	fallback := unknownConnection(boundedHeader(saved.connectionHeader), reportSelection{})
	if fallback.TCPPath != nil || !fallback.MetadataUnknown || fallback.ProxyGroup != root || fallback.SelectedProxy != selected {
		t.Fatal("a retained fallback header exposed an old socket observation or lost the chosen group")
	}
	saved.SelectedProxy += "x"
	if saved.validFor(o) || !boundedHeader(saved.connectionHeader).ConnectionUnknown {
		t.Fatal("oversized local label accepted")
	}
	o.options.LocalNamespace = ""
	limited := projectConnection(o, snapshot, reportSelection{})
	if !limited.MetadataUnknown || limited.ProxyGroup != "" || limited.SelectedProxy != "" || limited.TCPPath != nil || strings.Contains(marshal(limited), "label_limit") {
		t.Fatal("default report widened its existing label bound")
	}
}

func TestReportTCPPathRequiresClosedShapeAndConfirmedMode(t *testing.T) {
	p := &reportTestPeer{snapshot: reportRoster(1)}
	o := reportOwner(t, p)
	o.options.ConnectionMode = "vless"
	o.options.Detour = "edge"
	r := projectConnection(o, p.snapshot, reportSelection{})
	legacy := marshal(r)
	if !r.validFor(o) || strings.Contains(legacy, "tcp_path") || strings.Contains(legacy, "label_limit") {
		t.Fatal("legacy snapshot changed without an observed underlay")
	}
	for _, path := range []reportTCPPath{
		{State: "idle"}, {State: "single", Count: 1, Proxy: "edge"}, {State: "multiple", Count: 2}, {State: "unknown"}, {State: "unknown", Count: 65535},
	} {
		r.TCPPath = &path
		var got connectionReport
		if !decodeReport(marshal(r), &got) || !got.validFor(o) || got.TCPPath == nil || *got.TCPPath != path {
			t.Fatal("valid TCP path rejected")
		}
	}
	for _, path := range []reportTCPPath{
		{State: "idle", Count: 1}, {State: "single", Count: 0, Proxy: "edge"}, {State: "single", Count: 1},
		{State: "single", Count: 1, Proxy: " "}, {State: "single", Count: 1, Proxy: "a\u0085b"},
		{State: "single", Count: 1, Proxy: strings.Repeat("a", 97)},
		{State: "unknown", Count: -1}, {State: "unknown", Count: 65536}, {State: "multiple", Count: 1},
		{State: "multiple", Count: 2, Proxy: "edge"}, {State: "unverified", Count: 5},
	} {
		r.TCPPath = &path
		if r.validFor(o) {
			t.Fatal("contradictory TCP path accepted")
		}
	}
	for _, extra := range []string{
		`"tcp_path":null`, `"tcp_path":{}`, `"tcp_path":{"state":"single","proxy":"edge"}`,
		`"tcp_path":{"state":"idle","count":0,"proxy":"","other":1}`,
		`"tcp_path":{"state":"idle","count":0,"count":0,"proxy":""}`,
		`"tcp_path":{"state":"unknown","count":"1","proxy":""}`,
		`"label_limit":0`, `"label_limit":257`, `"label_limit":"256"`, `"label_limit":256.0`,
	} {
		var got connectionReport
		if decodeReport(legacy[:len(legacy)-1]+","+extra+"}", &got) && got.validFor(o) {
			t.Fatal("malformed path field accepted")
		}
	}
	r.TCPPath = &reportTCPPath{State: "single", Count: 1, Proxy: "edge"}
	for _, invalidate := range []func(*connectionReport){
		func(v *connectionReport) { v.Mode = "direct" },
		func(v *connectionReport) { v.MetadataUnknown = true },
		func(v *connectionReport) { v.ConnectionUnknown = true },
		func(v *connectionReport) { v.Active = false },
	} {
		v := r
		invalidate(&v)
		if v.validFor(o) {
			t.Fatal("TCP evidence escaped its active VLESS snapshot")
		}
	}
}

func TestReportTCPPathRetiredOwner(t *testing.T) {
	p := &reportTestPeer{snapshot: reportRoster(1)}
	o := reportOwner(t, p)
	o.options.ConnectionMode = "vless"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &Deferred{ctx: ctx, current: o, options: o.options}
	projected := projectConnection(o, p.snapshot, reportSelection{})
	projected.TCPPath = &reportTCPPath{State: "single", Count: 1, Proxy: "old-leaf"}
	d.report.Store(marshal(projected))
	d.header.Store(projected.connectionHeader)
	d.state.Store(moduleState{Active: true, Phase: "Started", Mode: "vless"})
	deferredPeer.Lock()
	previous := deferredPeer.current
	deferredPeer.current = d
	deferredPeer.Unlock()
	defer func() {
		deferredPeer.Lock()
		deferredPeer.current = previous
		deferredPeer.Unlock()
	}()
	if !strings.Contains(DeferredStatus(), "old-leaf") {
		t.Fatal("live TCP observation was missing")
	}
	stale := func() {
		t.Helper()
		raw := DeferredStatus()
		if strings.Contains(raw, "old-leaf") || strings.Contains(raw, "tcp_path") || !strings.Contains(raw, "connection_unknown\":true") {
			t.Fatal("retired owner retained an active TCP route")
		}
	}
	d.reportUpdates = 1
	stale()
	d.reportUpdates = 0
	if d.livePathOwner(o, d.reportEpoch+1) {
		t.Fatal("future epoch accepted")
	}
	o.closed = true
	stale()
	o.closed = false
	d.current = nil
	stale()
	d.current = o
	d.state.Store(moduleState{Active: true, Phase: "Stopping", Mode: "vless", Reason: "cleanup_unconfirmed"})
	cancel()
	stale()
	if !strings.Contains(DeferredStatus(), "cleanup_unconfirmed") {
		t.Fatal("retirement hid the cleanup status")
	}
}
