package netbird

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

type graphManager struct {
	adapter.OutboundManager
	nodes map[string]adapter.Outbound
}

func (m graphManager) Outbound(tag string) (adapter.Outbound, bool) {
	v, ok := m.nodes[tag]
	return v, ok
}

type graphOutbound struct {
	adapter.Outbound
	kind     string
	networks []string
	dial     func(context.Context, string, M.Socksaddr) (net.Conn, error)
}

func (o graphOutbound) Type() string      { return o.kind }
func (o graphOutbound) Network() []string { return o.networks }
func (o graphOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return o.dial(ctx, network, destination)
}

type graphGroup struct {
	graphOutbound
	members []string
}

func (o graphGroup) All() []string { return o.members }
func TestVLESSGroupRejectsEveryUnsafeBranch(t *testing.T) {
	leaf := graphOutbound{kind: "vless", networks: []string{"tcp"}}
	group := func(kind string, tags ...string) adapter.Outbound {
		return graphGroup{graphOutbound: graphOutbound{kind: kind}, members: tags}
	}
	cases := []struct {
		name  string
		nodes map[string]adapter.Outbound
		valid bool
	}{
		{"vless", map[string]adapter.Outbound{"root": leaf}, true},
		{"urltest", map[string]adapter.Outbound{"root": group("urltest", "a", "b"), "a": leaf, "b": leaf}, true},
		{"nested", map[string]adapter.Outbound{"root": group("selector", "nested", "b"), "nested": group("urltest", "a"), "a": leaf, "b": leaf}, true},
		{"shared", map[string]adapter.Outbound{"root": group("selector", "nested", "nested"), "nested": group("urltest", "a"), "a": leaf}, true},
		{"missing-root", map[string]adapter.Outbound{}, false},
		{"direct", map[string]adapter.Outbound{"root": graphOutbound{kind: "direct"}}, false},
		{"mixed-unused-direct", map[string]adapter.Outbound{"root": group("urltest", "a", "bad"), "a": leaf, "bad": graphOutbound{kind: "direct"}}, false},
		{"empty", map[string]adapter.Outbound{"root": group("urltest")}, false},
		{"missing-member", map[string]adapter.Outbound{"root": group("selector", "missing")}, false},
		{"cycle", map[string]adapter.Outbound{"root": group("selector", "next"), "next": group("urltest", "root")}, false},
		{"netbird", map[string]adapter.Outbound{"root": group("selector", "bad"), "bad": graphOutbound{kind: "netbird"}}, false},
		{"fake-group", map[string]adapter.Outbound{"root": graphOutbound{kind: "selector"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validatedVLESSDetour(graphManager{nodes: tc.nodes}, "root")
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
		})
	}
}
func TestGroupDialPreservesHostnameAndRevalidatesAllMembers(t *testing.T) {
	var got string
	calls := 0
	leaf := graphOutbound{kind: "vless", networks: []string{"tcp"}}
	group := graphGroup{graphOutbound: graphOutbound{kind: "urltest", dial: func(_ context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		calls++
		got = network + "/" + destination.String()
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}}, members: []string{"leaf"}}
	nodes := map[string]adapter.Outbound{"root": group, "leaf": leaf}
	d := vlessGroupDialer{manager: graphManager{nodes: nodes}, tag: "root"}
	c, err := d.DialContext(context.Background(), "tcp", "relay.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if got != "tcp/relay.invalid:443" || calls != 1 {
		t.Fatal(got, calls)
	}
	nodes["leaf"] = graphOutbound{kind: "direct"}
	if c, err = d.DialContext(context.Background(), "tcp", "relay.invalid:443"); err == nil || c != nil {
		t.Fatal("unsafe group accepted")
	}
	if calls != 1 {
		t.Fatal("unsafe group reached dialer")
	}
}

func TestVLESSDetourRequiresTCPOnEveryLeaf(t *testing.T) {
	for _, tc := range []struct {
		name     string
		networks []string
		valid    bool
	}{
		{"tcp", []string{"tcp"}, true},
		{"dual", []string{"udp", "tcp"}, true},
		{"udp", []string{"udp"}, false},
		{"missing", nil, false},
		{"empty", []string{}, false},
		{"unrecognized", []string{"tcp4", "tcp6"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager := graphManager{nodes: map[string]adapter.Outbound{
				"leaf":  graphOutbound{kind: "vless", networks: tc.networks},
				"other": graphOutbound{kind: "vless", networks: []string{"tcp"}},
				"inner": graphGroup{graphOutbound: graphOutbound{kind: "urltest"}, members: []string{"other", "leaf"}},
				"outer": graphGroup{graphOutbound: graphOutbound{kind: "selector"}, members: []string{"other", "inner"}},
			}}
			for _, tag := range []string{"leaf", "inner", "outer"} {
				outbound, err := validatedVLESSDetour(manager, tag)
				if (err == nil) != tc.valid || (outbound != nil) != tc.valid {
					t.Fatalf("unexpected TCP capability decision at %s", tag)
				}
			}
		})
	}
}

func TestVLESSDetourRechecksTCPBeforeEachDial(t *testing.T) {
	calls := 0
	group := graphGroup{graphOutbound: graphOutbound{kind: "selector", dial: func(_ context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
		calls++
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}}, members: []string{"primary", "reserve"}}
	reserve := &graphOutbound{kind: "vless", networks: []string{"tcp", "udp"}}
	d := vlessGroupDialer{tag: "root", manager: graphManager{nodes: map[string]adapter.Outbound{
		"root": group, "primary": graphOutbound{kind: "vless", networks: []string{"tcp"}}, "reserve": reserve,
	}}}
	dial := func(wantOK bool, wantCalls int) {
		t.Helper()
		c, err := d.DialContext(context.Background(), "tcp", "management.invalid:443")
		if c != nil {
			c.Close()
		}
		if (err == nil) != wantOK || (c != nil) != wantOK || calls != wantCalls {
			t.Fatalf("unexpected admission after capability change, calls=%d", calls)
		}
	}
	dial(true, 1)
	// The group, its membership, and the outbound identities stay unchanged.
	reserve.networks = []string{"udp"}
	dial(false, 1)
	reserve.networks = nil
	dial(false, 1)
	reserve.networks = []string{"tcp"}
	dial(true, 2)
}
