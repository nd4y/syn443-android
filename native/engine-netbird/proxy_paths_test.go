// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type proxyTestLeaf struct {
	graphOutbound
	tag string
}

func (l *proxyTestLeaf) Tag() string { return l.tag }

func proxyLeaf(tag string, dial func(context.Context, string, M.Socksaddr) (net.Conn, error)) *proxyTestLeaf {
	return &proxyTestLeaf{graphOutbound{kind: "vless", networks: []string{"tcp"}, dial: dial}, tag}
}

func checkProxyPaths(t *testing.T, u *trackedUnderlay, state string, count int, tag string) {
	t.Helper()
	got, n, leaf := u.proxyPaths()
	if got != state || n != count || leaf != tag {
		t.Fatalf("unexpected proxy paths: state=%s count=%d tagMatches=%t", got, n, leaf == tag)
	}
}

func TestProxyPathsGroupDial(t *testing.T) {
	// Use real group delegation without PostStart, timers or active probes.
	history := urltest.NewHistoryStorage()
	ctx := service.ContextWithPtr(service.ContextWithDefaultRegistry(context.Background()), history)
	nodes := make(map[string]adapter.Outbound)
	manager := graphManager{nodes: nodes}
	service.MustRegister[adapter.OutboundManager](ctx, manager)
	selector := func(tag, member string) adapter.Outbound {
		t.Helper()
		s, err := group.NewSelector(ctx, nil, logger.NOP(), tag, option.SelectorOutboundOptions{Outbounds: []string{member}})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.(*group.Selector).Start(); err != nil {
			t.Fatal(err)
		}
		return s
	}
	calls := 0
	pipe := func(_ context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		if network != "tcp" || destination.String() != "relay.invalid:443" {
			return nil, net.ErrClosed
		}
		calls++
		left, right := net.Pipe()
		t.Cleanup(func() { right.Close() })
		return left, nil
	}
	nodes["carrier"] = proxyLeaf("carrier", pipe)
	transport := selector("carrier-choice", "carrier")
	nodes["a"] = proxyLeaf("a", transport.DialContext)
	nodes["b"] = proxyLeaf("b", pipe)
	pool, err := group.NewURLTest(ctx, nil, logger.NOP(), "pool", option.URLTestOutboundOptions{
		Outbounds: []string{"a", "b"}, URL: "https://probe.invalid/",
	})
	if err != nil {
		t.Fatal(err)
	}
	test := pool.(*group.URLTest)
	if err := test.Start(); err != nil {
		t.Fatal(err)
	}
	defer test.Close()
	test.PreserveEstablishedTCP()
	nodes["pool"] = pool
	nodes["root"] = selector("root", "pool")
	history.StoreURLTestHistory("a", &adapter.URLTestHistory{Time: time.Now(), Delay: 200})
	u := newUnderlay(ctx, vlessGroupDialer{manager: manager, tag: "root"})
	defer u.Close()
	dial := func() net.Conn {
		t.Helper()
		c, err := u.DialContext(ctx, "tcp4", "relay.invalid:443")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := dial()
	second := dial()
	checkProxyPaths(t, u, "single", 2, "a")
	history.StoreURLTestHistory("b", &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
	third := dial()
	if calls != 3 || test.NowTCP() != "b" {
		t.Fatal("expected one dial per connection and the new TCP selection")
	}
	checkProxyPaths(t, u, "multiple", 3, "")
	first.Close()
	second.Close()
	checkProxyPaths(t, u, "single", 1, "b")
	third.Close()
	checkProxyPaths(t, u, "idle", 0, "")
}

func TestProxyPathsLocalSelectionAfterFailedDial(t *testing.T) {
	// No PostStart or PreserveEstablishedTCP. A local URLTest can change
	// the next dial before its published winner changes at the next scan.
	history := urltest.NewHistoryStorage()
	ctx := service.ContextWithPtr(service.ContextWithDefaultRegistry(t.Context()), history)
	nodes := make(map[string]adapter.Outbound)
	manager := graphManager{nodes: nodes}
	service.MustRegister[adapter.OutboundManager](ctx, manager)
	var calls []string
	failed := make(map[string]bool)
	for _, tag := range []string{"a", "b"} {
		nodes[tag] = proxyLeaf(tag, func(_ context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
			calls = append(calls, tag)
			if network != "tcp" || dst.String() != "relay.invalid:443" {
				return nil, errors.New("unexpected synthetic destination")
			}
			if failed[tag] {
				return nil, net.ErrClosed
			}
			left, right := net.Pipe()
			t.Cleanup(func() { _ = right.Close() })
			return left, nil
		})
	}
	pool, err := group.NewURLTest(ctx, nil, logger.NOP(), "pool", option.URLTestOutboundOptions{
		Outbounds: []string{"a", "b"}, URL: "https://probe.invalid/",
	})
	if err != nil {
		t.Fatal("cannot create local URLTest")
	}
	test := pool.(*group.URLTest)
	if test.Start() != nil {
		t.Fatal("cannot start local URLTest")
	}
	defer test.Close()
	nodes["pool"] = pool
	history.StoreURLTestHistory("a", &adapter.URLTestHistory{Time: time.Now(), Delay: 10})
	history.StoreURLTestHistory("b", &adapter.URLTestHistory{Time: time.Now(), Delay: 500})
	u := newUnderlay(ctx, vlessGroupDialer{manager: manager, tag: "pool"})
	defer u.Close()
	local := &Outbound{manager: manager, underlay: u}
	local.options.ConnectionMode, local.options.Detour = "vless", "pool"
	local.options.LocalNamespace = "netbird/" + strings.Repeat("a", 64)
	managed := &Outbound{manager: manager}
	managed.options.ConnectionMode, managed.options.Detour, managed.options.ManagedNamespace = "vless", "pool", "synthetic"
	snapshot := reportRoster(1)
	check := func(next string, open reportTCPPath, attempts string) {
		t.Helper()
		r := projectConnection(local, snapshot, reportSelection{})
		if !r.validFor(local) || r.MetadataUnknown || r.SelectedProxy != next || r.TCPPath == nil || *r.TCPPath != open {
			t.Fatal("local report confused the next verified exit with open connections")
		}
		published := projectConnection(managed, snapshot, reportSelection{})
		tag, leaf := managementLeaf(manager, "pool")
		if published.SelectedProxy != "a" || tag != "a" || leaf != nodes["a"] || test.NowTCP() != "a" {
			t.Fatal("local status changed the published or management path")
		}
		if strings.Join(calls, "") != attempts {
			t.Fatal("report initiated a dial or a connection used the wrong member")
		}
	}
	dial := func(wantError bool) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		c, err := u.DialContext(call, "tcp", "relay.invalid:443")
		if wantError {
			if !errors.Is(err, net.ErrClosed) || c != nil || call.Err() != nil {
				t.Fatal("expected a member failure with a live caller")
			}
		} else if err != nil || c == nil {
			t.Fatal("expected a tracked relay connection")
		}
	}
	first := reportTCPPath{State: "single", Count: 1, Proxy: "a"}
	both := reportTCPPath{State: "multiple", Count: 2}
	dial(false)
	check("a", first, "a")
	failed["a"] = true
	dial(true)
	check("b", first, "aa")
	dial(false)
	check("b", both, "aab")
	failed["b"] = true
	dial(true)
	check("", both, "aabb")
}

func TestProxyPathsUnknown(t *testing.T) {
	for _, invalid := range [][][2]string{
		nil,
		{{"root", "pool"}},
		{{"pool", "a"}, {"root", "pool"}, {"pool", "a"}},
		{{"root", "a"}},
		{{"root", "pool"}, {"root", "pool"}, {"pool", "a"}},
		{{"root", "pool"}, {"pool", "absent"}},
	} {
		p := newProxyChoice("root")
		p.record("root", []string{"pool"})
		p.record("pool", []string{"a"})
		p.record("a", nil)
		for _, step := range invalid {
			p.observe(step[0], step[1])
		}
		if p.finish() != "" {
			t.Fatal("incomplete or unexpected path was attributed")
		}
		p.observe("root", "pool")
		p.observe("pool", "a")
		if p.finish() != "" {
			t.Fatal("late callback restored a finished path")
		}
	}
	// The root succeeds without an observer callback. Never infer its only
	// member from the declared membership or change the dial outcome.
	root := graphGroup{graphOutbound: graphOutbound{kind: "selector", dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		a, b := net.Pipe()
		defer b.Close()
		return a, nil
	}}, members: []string{"a"}}
	manager := graphManager{nodes: map[string]adapter.Outbound{"root": root, "a": proxyLeaf("a", nil)}}
	u := newUnderlay(context.Background(), vlessGroupDialer{manager: manager, tag: "root"})
	defer u.Close()
	if _, err := u.DialContext(context.Background(), "tcp", "relay.invalid:443"); err != nil {
		t.Fatal(err)
	}
	checkProxyPaths(t, u, "unknown", 1, "")
}

func TestProxyPathsLifecycle(t *testing.T) {
	checkProxyPaths(t, nil, "unknown", 0, "")
	long := strings.Repeat("é", 128)
	for _, tag := range []string{long, long + "x", "bad\nname", "\xff"} {
		fail := true
		leaf := proxyLeaf(tag, func(context.Context, string, M.Socksaddr) (net.Conn, error) {
			if fail {
				return nil, net.ErrClosed
			}
			a, b := net.Pipe()
			defer b.Close()
			return a, nil
		})
		manager := graphManager{nodes: map[string]adapter.Outbound{tag: leaf}}
		u := newUnderlay(context.Background(), vlessGroupDialer{manager: manager, tag: tag})
		t.Cleanup(u.Close)
		if _, err := u.DialContext(context.Background(), "tcp", "relay.invalid:443"); !errors.Is(err, net.ErrClosed) {
			t.Fatal("failed dial changed result")
		}
		checkProxyPaths(t, u, "idle", 0, "")
		fail = false
		if _, err := u.DialContext(context.Background(), "tcp", "relay.invalid:443"); err != nil {
			t.Fatal(err)
		}
		if tag == long {
			checkProxyPaths(t, u, "single", 1, tag)
		} else {
			checkProxyPaths(t, u, "unknown", 1, "")
		}
		u.Reset()
		checkProxyPaths(t, u, "idle", 0, "")
		u.Close()
		checkProxyPaths(t, u, "unknown", 0, "")
	}
	// Synthetic entries exercise the wire bound without opening any sockets.
	u := newUnderlay(context.Background(), nil)
	defer u.Close()
	defer clear(u.connections)
	u.connections[&trackedConn{proxyTag: "retired", retired: true}] = struct{}{}
	checkProxyPaths(t, u, "idle", 0, "")
	for range 65534 {
		u.connections[&trackedConn{proxyTag: "a"}] = struct{}{}
	}
	unknown := &trackedConn{}
	u.connections[unknown] = struct{}{}
	checkProxyPaths(t, u, "unknown", 65535, "")
	delete(u.connections, unknown)
	u.connections[&trackedConn{proxyTag: "a"}] = struct{}{}
	checkProxyPaths(t, u, "single", 65535, "a")
	u.connections[&trackedConn{proxyTag: "a"}] = struct{}{}
	checkProxyPaths(t, u, "unknown", 0, "")
}

func TestProxyPathsConcurrentReset(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	leaf := proxyLeaf("a", func(_ context.Context, _ string, dst M.Socksaddr) (net.Conn, error) {
		if dst.Fqdn == "management.invalid" {
			close(entered)
			<-release
		}
		a, b := net.Pipe()
		defer b.Close()
		return a, nil
	})
	manager := graphManager{nodes: map[string]adapter.Outbound{"a": leaf}}
	u := newUnderlay(context.Background(), vlessGroupDialer{manager: manager, tag: "a"})
	defer u.Close()
	live, err := u.DialContext(context.Background(), "tcp", "relay.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := u.DialContext(context.Background(), "tcp", "management.invalid:443")
		done <- err
	}()
	select {
	case <-entered:
	case <-done:
		t.Fatal("late dial did not reach the simulated transport")
	}
	checkProxyPaths(t, u, "single", 1, "a")
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		u.proxyPaths()
		live.Close()
		u.proxyPaths()
	}()
	u.Reset()
	close(release)
	wg.Wait()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatal("old epoch accepted a late connection")
	}
	checkProxyPaths(t, u, "idle", 0, "")

	p := newProxyChoice("pool")
	p.record("pool", []string{"a"})
	p.record("a", nil)
	p.observe("pool", "a")
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 100 {
			p.observe("carrier", "b")
			u.proxyPaths()
		}
	}()
	tag := p.finish()
	u.Close()
	wg.Wait()
	if tag != "a" || p.finish() != "" {
		t.Fatal("late carrier changed the original choice")
	}
	checkProxyPaths(t, u, "unknown", 0, "")
}
