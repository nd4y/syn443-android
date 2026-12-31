// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
	netbird "io.syn443/engine-netbird"
)

func dnsOwnerPeer(tag string) option.Outbound {
	return option.Outbound{Tag: tag, Type: "netbird", Options: &netbird.OutboundOptions{
		ManagedNamespace: "managed-netbird/" + strings.Repeat("A", 43),
	}}
}

func dnsOwnerSelector(tag, selected string, members ...string) option.Outbound {
	return option.Outbound{Tag: tag, Type: "selector", Options: &option.SelectorOutboundOptions{
		Outbounds: members, Default: selected,
	}}
}

func dnsOwnerURLTest(tag string, members ...string) option.Outbound {
	return option.Outbound{Tag: tag, Type: "urltest", Options: &option.URLTestOutboundOptions{Outbounds: members}}
}

func TestManagedDNSOwnerRequiresExclusiveManagedPath(t *testing.T) {
	proxy := &option.VLESSOutboundOptions{}
	proxy.Detour = "Mesh"
	ctx := withManagedDNSOwners(context.Background(), []option.Outbound{
		dnsOwnerSelector("outer", "pool", "pool", "alias"),
		dnsOwnerURLTest("pool", "Mesh", "alias"),
		dnsOwnerSelector("alias", "", "Mesh"),
		dnsOwnerSelector("mixed", "Mesh", "Mesh", "direct"),
		dnsOwnerURLTest("mixedPool", "alias", "proxy"),
		dnsOwnerSelector("nestedMixed", "outer", "outer", "mixed"),
		{Tag: "direct", Type: "direct", Options: &option.DirectOutboundOptions{}},
		{Tag: "proxy", Type: "vless", Options: proxy},
		dnsOwnerPeer("Mesh"),
	})
	for _, tc := range []struct{ detour, server, want string }{
		{"Mesh", "192.0.2.53", "Mesh"},
		{"alias", "192.0.2.53", "Mesh"},
		{"pool", "2001:db8::53", "Mesh"},
		{"outer", "192.0.2.53", "Mesh"},
		{"direct", "192.0.2.53", ""},
		{"proxy", "192.0.2.53", ""},
		{"mixed", "192.0.2.53", ""},
		{"mixedPool", "192.0.2.53", ""},
		{"nestedMixed", "192.0.2.53", ""},
		{"", "192.0.2.53", ""},
		{"Mesh-extra", "192.0.2.53", ""},
		{"mesh", "192.0.2.53", ""},
		{"Mesh ", "192.0.2.53", ""},
	} {
		if got := managedDNSOwner(ctx, tc.detour, tc.server); got != tc.want {
			t.Errorf("detour %q: got %q, want %q", tc.detour, got, tc.want)
		}
	}
	for _, server := range []string{"", "resolver.example.invalid", "192.0.2.53:53", "192.0.2.53/32",
		" 192.0.2.53", "192.0.2.053", "[2001:db8::53]", "fe80::53%wlan0"} {
		if managedDNSOwner(ctx, "outer", server) != "" {
			t.Errorf("unexpected owner for invalid server %q", server)
		}
	}
}

func TestManagedDNSOwnerRejectsAmbiguousGraphs(t *testing.T) {
	peer := dnsOwnerPeer("peer")
	other := dnsOwnerPeer("other")
	other.Options.(*netbird.OutboundOptions).ManagedNamespace = "managed-netbird/" + strings.Repeat("B", 42) + "A"
	local := dnsOwnerPeer("peer")
	local.Options.(*netbird.OutboundOptions).LocalNamespace = "netbird/local"
	withOptions := func(opts any) option.Outbound {
		return option.Outbound{Tag: "peer", Type: "netbird", Options: opts}
	}
	for _, tc := range []struct {
		name, detour string
		nodes        []option.Outbound
	}{
		{"local", "peer", []option.Outbound{withOptions(&netbird.OutboundOptions{LocalNamespace: "netbird/local"})}},
		{"imported", "peer", []option.Outbound{withOptions(&netbird.OutboundOptions{})}},
		{"both namespaces", "peer", []option.Outbound{local}},
		{"bad namespace", "peer", []option.Outbound{withOptions(&netbird.OutboundOptions{ManagedNamespace: "managed-netbird/"})}},
		{"untyped peer", "peer", []option.Outbound{withOptions(map[string]any{"managed_namespace": peer.Options.(*netbird.OutboundOptions).ManagedNamespace})}},
		{"nil peer", "peer", []option.Outbound{withOptions((*netbird.OutboundOptions)(nil))}},
		{"duplicate tag", "peer", []option.Outbound{peer, {Tag: "peer", Type: "direct"}}},
		{"untagged", "peer", []option.Outbound{peer, {Type: "direct"}}},
		{"multiple peers", "peer", []option.Outbound{peer, other}},
		{"multiple owners", "group", []option.Outbound{peer, other, dnsOwnerSelector("group", "peer", "peer", "other")}},
		{"empty group", "group", []option.Outbound{peer, dnsOwnerSelector("group", "")}},
		{"empty member", "group", []option.Outbound{peer, dnsOwnerURLTest("group", "peer", "")}},
		{"unknown member", "group", []option.Outbound{peer, dnsOwnerSelector("group", "peer", "peer", "unknown")}},
		{"repeated member", "group", []option.Outbound{peer, dnsOwnerURLTest("group", "peer", "peer")}},
		{"foreign default", "group", []option.Outbound{peer, dnsOwnerSelector("group", "missing", "peer")}},
		{"wrong options", "group", []option.Outbound{peer, {Tag: "group", Type: "selector", Options: dnsOwnerURLTest("wrong", "peer").Options}}},
		{"nil group", "group", []option.Outbound{peer, {Tag: "group", Type: "urltest", Options: (*option.URLTestOutboundOptions)(nil)}}},
		{"cycle", "group", []option.Outbound{peer, dnsOwnerSelector("group", "peer", "peer", "pool"), dnsOwnerURLTest("pool", "group")}},
	} {
		ctx := withManagedDNSOwners(context.Background(), tc.nodes)
		if managedDNSOwner(ctx, tc.detour, "192.0.2.53") != "" {
			t.Errorf("unexpected owner for %s", tc.name)
		}
	}
}

func TestManagedDNSOwnerAgreesOnUnicodeTagBoundaries(t *testing.T) {
	peer := dnsOwnerPeer("peer")
	alias := dnsOwnerSelector("alias", "", "peer")
	for _, tag := range []string{
		"", "\u0085", "\u001c", "\u001d", "\u001e", "\u001f", "\u001f \u0085\u00a0\u2003",
		strings.Repeat("x", 255) + "\u00e9", string([]byte{0xff}),
	} {
		nodes := []option.Outbound{peer, alias, {Type: "direct", Tag: tag}}
		if owners := managedDNSOwnerTags(nodes); owners != nil {
			t.Fatal("an invalid unrelated tag was accepted")
		}
	}
	for _, tag := range []string{strings.Repeat("\u00e9", 128), "\u001fpeer\u0085", " peer "} {
		nodes := []option.Outbound{peer, alias, dnsOwnerSelector(tag, "alias", "alias")}
		owners := managedDNSOwnerTags(nodes)
		if len(owners) != 3 || owners[tag] != "peer" || owners["alias"] != "peer" {
			t.Fatal("a valid tag was changed or lost")
		}
	}
}

func TestManagedDNSOwnerBoundsNestedGroups(t *testing.T) {
	peer := strings.Repeat("é", 128)
	nodes := []option.Outbound{dnsOwnerPeer(peer)}
	members := []string{peer}
	for i := 1; i <= 17; i++ {
		tag := "level" + strconv.Itoa(i)
		nodes = append(nodes, dnsOwnerSelector(tag, peer, members...))
		members = append(members, tag)
	}
	for len(nodes) < 64 {
		nodes = append(nodes, dnsOwnerURLTest("alias"+strconv.Itoa(len(nodes)), peer))
	}
	ctx := withManagedDNSOwners(context.Background(), nodes)
	if managedDNSOwner(ctx, "level16", "192.0.2.53") != peer || managedDNSOwner(ctx, "level17", "192.0.2.53") != "" {
		t.Fatal("the longest group path must be bounded at 16 edges")
	}
	tooMany := withManagedDNSOwners(ctx, append(nodes, dnsOwnerURLTest("extra", peer)))
	if managedDNSOwner(tooMany, peer, "192.0.2.53") != "" {
		t.Fatal("accepted more than 64 outbounds")
	}
	tooLong := withManagedDNSOwners(ctx, []option.Outbound{dnsOwnerPeer(peer + "a")})
	if managedDNSOwner(tooLong, peer+"a", "192.0.2.53") != "" {
		t.Fatal("accepted more than 256 UTF-8 bytes")
	}
}

func TestManagedDNSOwnerShadowsEarlierContexts(t *testing.T) {
	root, cancel := context.WithCancel(context.Background())
	defer cancel()
	nodes := []option.Outbound{dnsOwnerPeer("old"), dnsOwnerSelector("alias", "", "old")}
	first := withManagedDNSOwners(root, nodes)
	nodes[0].Tag = "new"
	nodes[1].Options.(*option.SelectorOutboundOptions).Outbounds[0] = "new"
	second := withManagedDNSOwners(first, nodes)
	const server = "192.0.2.53"
	if managedDNSOwner(first, "alias", server) != "old" || managedDNSOwner(second, "alias", server) != "new" ||
		managedDNSOwner(second, "old", server) != "" {
		t.Fatal("runtime ownership was shared or changed after option mutation")
	}
	for _, graph := range [][]option.Outbound{nil, {dnsOwnerPeer("one"), dnsOwnerPeer("two")}, {{Tag: "alias", Type: "direct"}}} {
		if managedDNSOwner(withManagedDNSOwners(first, graph), "alias", server) != "" {
			t.Fatal("missing or invalid graph inherited an earlier runtime")
		}
	}
	child, cancelChild := context.WithCancel(second)
	cancelChild()
	if managedDNSOwner(child, "alias", server) != "" || managedDNSOwner(second, "alias", server) != "new" {
		t.Fatal("child cancellation changed the runtime binding")
	}
	detached := context.WithoutCancel(second)
	cancel()
	if managedDNSOwner(second, "alias", server) != "" || managedDNSOwner(detached, "alias", server) != "" ||
		managedDNSOwner(context.Background(), "alias", server) != "" {
		t.Fatal("lookup outlived its runtime")
	}
}
