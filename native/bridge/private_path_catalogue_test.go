package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/crypto/ssh"
)

func TestPrivateCatalogueOwnsNormalizedProfilesAndRuntimeFactory(t *testing.T) {
	target := listenWire(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
	address := target.listener.Addr().String()
	exit := httpWire(t, address, "", "")
	entry := socksWire(t, exit.listener.Addr().String())
	instance, parent := wireNetworkBox(t, nil, []map[string]any{{"type": "direct", "tag": "existing"}}, nil)
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	input := map[string]json.RawMessage{}
	input["entry"], _ = json.Marshal(entry.node("socks", "entry"))
	input["exit"], _ = json.Marshal(exit.node("http", "exit"))
	c, e := newPrivatePathCatalogue(ctx, instance.Router(), input)
	if e != nil {
		t.Fatal(e)
	}
	hash := c.hash
	// Neither mutation of an imported backing buffer nor replacement of the
	// caller's map may change later candidates or the dependency binding.
	for _, raw := range input {
		for i := range raw {
			raw[i] = '!'
		}
	}
	input["exit"] = nil
	if c.hash != hash || len(hash) != 64 || strings.Contains(fmt.Sprintf("%v %#v", c, c), address) {
		t.Fatal("catalogue binding or redaction failed")
	}
	scope := strings.Repeat("a", 64)
	p, e := newPrivatePathPool(c.ctx, scope, 3, privatePoolLease(t))
	if e != nil {
		t.Fatal(e)
	}
	cleanupPrivatePool(t, p)
	path, e := p.prepare(scope, []string{"entry", "exit"}, c.create)
	if e != nil {
		t.Fatal(e)
	}
	if raw := fmt.Sprintf("%v %#v", path.entry.path, path.entry.path); strings.Contains(raw, address) || strings.Contains(raw, "proxy") {
		t.Fatal("path diagnostics exposed construction data")
	}
	flow, e := path.dialTCP(scope, context.Background(), "tcp", M.ParseSocksaddr(address))
	if e != nil {
		t.Fatal(e)
	}
	_ = flow.SetDeadline(time.Now().Add(5 * time.Second))
	if _, e = io.WriteString(flow, "catalogue-owned"); e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, len("catalogue-owned"))
	if _, e = io.ReadFull(flow, buf); e != nil || string(buf) != "catalogue-owned" {
		t.Fatal("catalogue-bound owned SOCKS/HTTP payload failed", e)
	}
	_ = flow.Close()
	_ = path.Close()
	awaitPrivatePool(t, func() bool { return p.snapshot().Dynamic == 0 })
	if entry.calls.Load() == 0 || exit.calls.Load() == 0 {
		t.Fatal("catalogue bypassed a declared hop")
	}
	if e = payloadWire(t, instance.Outbound().Default(), address); e != nil {
		t.Fatal("private factory changed configured parent", e)
	}
	if node, e := c.create(c.ctx, "entry", "candidate", ""); node != nil || e != errPrivatePath {
		t.Fatal("factory borrowed configured parent registry")
	}
	other, otherParent := wireNetworkBox(t, nil, []map[string]any{{"type": "direct", "tag": "another"}}, nil)
	otherRaw, _ := json.Marshal(map[string]any{"type": "http", "tag": "only", "server": "proxy.example.invalid", "server_port": 443})
	otherCatalogue, e := newPrivatePathCatalogue(otherParent, other.Router(), map[string]json.RawMessage{"only": otherRaw})
	if e != nil {
		t.Fatal(e)
	}
	if path, retained, e := buildPrivatePath(otherCatalogue.ctx, []string{"entry"}, c.create); path != nil || retained != nil || e != errPrivatePath {
		t.Fatal("old factory borrowed a replacement runtime")
	}
	if path, retained, e := buildPrivatePath(c.ctx, []string{"missing"}, c.create); path != nil || retained != nil || e != errPrivatePath {
		t.Fatal("unbound profile obtained a default")
	}
	cancel()
	if path, retained, e := buildPrivatePath(c.ctx, []string{"entry"}, c.create); path != nil || retained != nil || e != errPrivatePath {
		t.Fatal("cancelled catalogue constructed a path")
	}
}

func TestPrivateCatalogueXHTTPXMUXCarriesPayloadThroughDeclaredChain(t *testing.T) {
	target := listenWire(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
	exit, _ := vlessWire(t, "xhttp-h2")
	exit["transport"].(map[string]any)["xmux"] = map[string]any{
		"max_concurrency":     map[string]int{"from": 1, "to": 2},
		"c_max_reuse_times":   4,
		"h_max_request_times": map[string]int{"from": 20, "to": 30},
		"h_max_reusable_secs": 60,
		"h_keep_alive_period": -1,
	}
	entry := socksWire(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(exit["server_port"].(int))))
	instance, parent := wireNetworkBox(t, nil, []map[string]any{{"type": "direct", "tag": "existing"}}, nil)
	profiles := make(map[string]json.RawMessage, 2)
	for id, node := range map[string]map[string]any{"entry": entry.node("socks", "entry"), "exit": exit} {
		raw, err := json.Marshal(node)
		if err != nil {
			t.Fatal(err)
		}
		profiles[id] = raw
	}
	catalogue, err := newPrivatePathCatalogue(parent, instance.Router(), profiles)
	if err != nil {
		t.Fatal(err)
	}
	path, retained, err := buildPrivatePath(catalogue.ctx, []string{"entry", "exit"}, catalogue.create)
	if retained != nil {
		t.Cleanup(func() { _ = retained.Close() })
	}
	if err != nil || retained != nil {
		t.Fatal("normalized XHTTP XMUX path could not be constructed", err)
	}
	t.Cleanup(func() {
		if err := path.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := payloadWire(t, path.owned[1], target.listener.Addr().String()); err != nil {
		t.Fatal("normalized XHTTP XMUX did not carry payload", err)
	}
	if entry.calls.Load() == 0 || target.calls.Load() != 1 {
		t.Fatal("XHTTP XMUX bypassed a declared hop or duplicated the payload")
	}
}

// Wrap only the final cleanup. The normal path still owns cancellation,
// ordering, and all failures. Never print transport or credential text.
type observedHopClose struct {
	adapter.Outbound
	t     *testing.T
	index int
}

func (c observedHopClose) Close() error {
	defer func() {
		if value := recover(); value != nil {
			c.t.Errorf("panic closing private hop %d", c.index)
			panic(value)
		}
	}()
	err := c.Outbound.(io.Closer).Close()
	if err != nil {
		c.t.Errorf("error closing private hop %d (already closed: %t)", c.index, errors.Is(err, net.ErrClosed))
	}
	return err
}

func TestPrivateCatalogueHTTPToSOCKSToSSHToXHTTP(t *testing.T) {
	for _, scenario := range []string{"valid", "wrong-host", "wrong-uuid"} {
		t.Run(scenario, func(t *testing.T) {
			// Run the final counts after the private path and all loopback
			// listeners have closed, including their accepted connections.
			var verify func()
			t.Cleanup(func() {
				if verify != nil {
					verify()
				}
			})
			target := listenWire(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
			exit, _ := vlessWire(t, "xhttp-h2")
			endpoint := net.JoinHostPort(exit["server"].(string), strconv.Itoa(exit["server_port"].(int)))
			ingress := listenWire(t, func(c net.Conn) { relayWire(c, c, endpoint) })
			exit["server_port"] = ingress.listener.Addr().(*net.TCPAddr).Port

			// Each server accepts only its immediate successor. A bad SSH
			// host pin must stop the client before it sends a password.
			auth := newWireCredentials(t)
			server, pin := sshForwardWire(t, ingress.listener.Addr().String(), &ssh.ServerConfig{
				PasswordCallback: func(peer ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
					if !auth.observe(t, peer.User(), string(password)) {
						return nil, errors.New("denied")
					}
					return nil, nil
				},
			})
			switch scenario {
			case "wrong-host":
				other, _ := sshKeyWire(t, "")
				pin = string(ssh.MarshalAuthorizedKey(other))
			case "wrong-uuid":
				exit["uuid"] = wireUUID(t)
			}
			sshNode := server.node("ssh", "third")
			sshNode["user"], sshNode["password"], sshNode["host_key"] = auth.sentUser, auth.sentPassword, []string{pin}
			socks := socksWire(t, server.listener.Addr().String())
			entry := httpWire(t, socks.listener.Addr().String(), "", "")

			// No profile carries a detour. The catalogue must derive all
			// three dependencies from the ordered path alone.
			instance, parent := wireNetworkBox(t, nil, []map[string]any{{"type": "direct", "tag": "existing"}}, nil)
			profiles := make(map[string]json.RawMessage, 4)
			for _, node := range []map[string]any{entry.node("http", "first"), socks.node("socks", "second"), sshNode, exit} {
				raw, err := json.Marshal(node)
				if err != nil {
					t.Fatal(err)
				}
				profiles[node["tag"].(string)] = raw
			}
			catalogue, err := newPrivatePathCatalogue(parent, instance.Router(), profiles)
			if err != nil {
				t.Fatal(err)
			}
			hops := []string{"first", "second", "third", "exit"}
			path, retained, err := buildPrivatePath(catalogue.ctx, hops, catalogue.create)
			if retained != nil {
				t.Cleanup(func() { _ = retained.Close() })
			}
			if err != nil || retained != nil || path == nil {
				t.Fatal("four-hop path construction failed", err)
			}
			t.Cleanup(func() {
				for i, node := range path.owned {
					if _, ok := node.(io.Closer); ok {
						path.owned[i] = observedHopClose{Outbound: node, t: t, index: i}
					}
				}
				if err := path.Close(); err != nil {
					t.Error(err)
				}
			})
			if len(path.owned) != len(hops) {
				t.Fatal("incomplete private path")
			}
			verify = func() {
				if entry.calls.Load() != 1 || socks.calls.Load() != 1 || server.calls.Load() != 1 {
					t.Error("HTTP, SOCKS or SSH was bypassed or duplicated")
				}
				var forwarded, delivered int32
				if scenario != "wrong-host" {
					forwarded = 1
				}
				if scenario == "valid" {
					delivered = 1
				}
				if auth.attempts.Load() != forwarded || auth.accepted.Load() != forwarded || ingress.calls.Load() != forwarded {
					t.Error("unexpected SSH authentication or XHTTP connection")
				}
				if target.calls.Load() != delivered {
					t.Error("unexpected TCP delivery beyond VLESS")
				}
			}
			err = payloadWire(t, path.owned[len(hops)-1], target.listener.Addr().String())
			if (err == nil) != (scenario == "valid") {
				t.Fatal("unexpected four-hop TCP payload result", err)
			}
		})
	}
}

func TestPrivateCatalogueRejectsNoncanonicalUnsafeAndSubstitutedOptions(t *testing.T) {
	instance, parent := wireNetworkBox(t, nil, []map[string]any{{"type": "direct", "tag": "existing"}}, nil)
	valid := func() map[string]any {
		return map[string]any{"type": "http", "tag": "one", "server": "proxy.example.invalid", "server_port": 443}
	}
	for _, kind := range []string{"wrong-tag", "unknown-type", "file-key", "foreign-detour", "insecure-tls", "file-tls", "file-utls", "file-reality", "tls-type", "tls-disabled", "tls-insecure-type", "utls-type", "utls-disabled", "reality-disabled", "ssh-no-host-key", "bad-port", "zero-port", "huge-port", "empty-server", "unknown-field"} {
		t.Run(kind, func(t *testing.T) {
			node := valid()
			switch kind {
			case "wrong-tag":
				node["tag"] = "other"
			case "unknown-type":
				node["type"] = "netbird"
			case "file-key":
				node["type"] = "ssh"
				node["private_key_path"] = "/nonexistent/synthetic"
			case "foreign-detour":
				node["detour"] = "existing"
			case "insecure-tls":
				node["tls"] = map[string]any{"enabled": true, "insecure": true}
			case "file-tls":
				node["tls"] = map[string]any{"enabled": true, "certificate_path": "/nonexistent/synthetic"}
			case "file-utls":
				node["tls"] = map[string]any{"enabled": true, "utls": map[string]any{"enabled": true, "fingerprint": "chrome", "file_path": "/nonexistent/synthetic"}}
			case "file-reality":
				node["tls"] = map[string]any{"enabled": true, "reality": map[string]any{"enabled": true, "private_key_path": "/nonexistent/synthetic"}}
			case "tls-type":
				node["tls"] = "bad"
			case "tls-disabled":
				node["tls"] = map[string]any{"enabled": false}
			case "tls-insecure-type":
				node["tls"] = map[string]any{"enabled": true, "insecure": "false"}
			case "utls-type":
				node["tls"] = map[string]any{"enabled": true, "utls": "bad"}
			case "utls-disabled":
				node["tls"] = map[string]any{"enabled": true, "utls": map[string]any{"enabled": false}}
			case "reality-disabled":
				node["tls"] = map[string]any{"enabled": true, "reality": map[string]any{"enabled": false}}
			case "ssh-no-host-key":
				node["type"] = "ssh"
			case "bad-port":
				node["server_port"] = "443"
			case "zero-port":
				node["server_port"] = 0
			case "huge-port":
				node["server_port"] = 65536
			case "empty-server":
				node["server"] = ""
			case "unknown-field":
				node["settings"] = map[string]any{}
			}
			raw, _ := json.Marshal(node)
			if c, e := newPrivatePathCatalogue(parent, instance.Router(), map[string]json.RawMessage{"one": raw}); c != nil || e != errPrivatePath {
				t.Fatal("unsafe/substituted profile accepted", kind, e)
			}
		})
	}
	for _, raw := range []string{`null`, `[]`, `{`, `{"type":"http","type":"http","tag":"one","server":"proxy.example.invalid","server_port":443}`, `{"Type":"http","tag":"one","server":"proxy.example.invalid","server_port":443}`} {
		if c, e := newPrivatePathCatalogue(parent, instance.Router(), map[string]json.RawMessage{"one": json.RawMessage(raw)}); c != nil || e != errPrivatePath {
			t.Fatal("noncanonical input accepted")
		}
	}
	duplicate := valid()
	duplicate["tag"] = "two"
	one, _ := json.Marshal(valid())
	two, _ := json.Marshal(duplicate)
	if c, e := newPrivatePathCatalogue(parent, instance.Router(), map[string]json.RawMessage{"one": one, "two": two}); c != nil || e != errPrivatePath {
		t.Fatal("duplicate proxy aliases accepted")
	}
}

func TestPrivateCatalogueSSHHostPinBoundaries(t *testing.T) {
	instance, parent := wireNetworkBox(t, nil, []map[string]any{{"type": "direct", "tag": "existing"}}, nil)
	const pin = "ssh-ed25519 synthetic-host-key\r\n"
	limit := strings.Repeat("é", 4096)
	keys := make([]string, 16)
	for i := range keys {
		keys[i] = pin
	}
	check := func(pins any, allowed bool) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"type": "ssh", "tag": "one", "server": "proxy.example.invalid", "server_port": 22,
			"user": "fixture", "host_key": pins, "private_key": []string{"fixture\nfixture"},
		})
		if err != nil {
			t.Fatal(err)
		}
		c, err := newPrivatePathCatalogue(parent, instance.Router(), map[string]json.RawMessage{"one": raw})
		if !allowed {
			if err != errPrivatePath || c != nil {
				t.Fatal("invalid SSH pin list reached the catalogue")
			}
		} else if err != nil || c == nil || string(c.profiles["one"]) != string(raw) {
			t.Fatal("valid SSH profile rejected or changed")
		}
	}
	check(keys, true)
	check([]string{limit}, true)
	for _, bad := range []any{
		pin, []string{}, append(keys, pin), []any{pin, 42}, []string{"\u0085"},
		[]string{"first\x00second"}, []string{"first\rsecond"}, []string{pin, "first\nsecond"}, []string{limit + "\n"},
	} {
		check(bad, false)
	}
}

func TestPrivateCatalogueBoundsContextAndFreshTypedConstruction(t *testing.T) {
	instance, parent := wireNetworkBox(t, nil, []map[string]any{{"type": "direct", "tag": "existing"}}, nil)
	profiles := map[string]json.RawMessage{}
	for i := 0; i < 500; i++ {
		id := fmt.Sprintf("hop-%03d", i)
		profiles[id], _ = json.Marshal(map[string]any{"type": "http", "tag": id, "server": fmt.Sprintf("proxy-%03d.example.invalid", i), "server_port": 443})
	}
	c, e := newPrivatePathCatalogue(parent, instance.Router(), profiles)
	if e != nil || len(c.profiles) != 500 {
		t.Fatal("500-profile normalized snapshot rejected", e)
	}
	for _, args := range []struct {
		ctx      context.Context
		router   bool
		profiles map[string]json.RawMessage
	}{{nil, true, profiles}, {context.Background(), true, profiles}, {parent, false, profiles}, {parent, true, nil}, {parent, true, map[string]json.RawMessage{"invalid/id": profiles["hop-000"]}}, {parent, true, map[string]json.RawMessage{"one": make([]byte, 65537)}}} {
		router := instance.Router()
		if !args.router {
			router = nil
		}
		if c, e := newPrivatePathCatalogue(args.ctx, router, args.profiles); c != nil || e != errPrivatePath {
			t.Fatal("invalid catalogue precondition accepted")
		}
	}
	profiles["extra"] = profiles["hop-000"]
	if c, e := newPrivatePathCatalogue(parent, instance.Router(), profiles); c != nil || e != errPrivatePath {
		t.Fatal("catalogue count exceeded")
	}
	delete(profiles, "extra")
	for id, raw := range profiles {
		var node map[string]any
		_ = json.Unmarshal(raw, &node)
		node["password"] = strings.Repeat("x", 600)
		profiles[id], _ = json.Marshal(node)
	}
	if c, e := newPrivatePathCatalogue(parent, instance.Router(), profiles); c != nil || e != errPrivatePath {
		t.Fatal("aggregate catalogue byte limit exceeded")
	}
	ctx, cancel := context.WithCancel(parent)
	cancel()
	if c, e := newPrivatePathCatalogue(ctx, instance.Router(), map[string]json.RawMessage{"one": json.RawMessage(`{}`)}); c != nil || e != errPrivatePath {
		t.Fatal("cancelled parent admitted catalogue")
	}
	// A fresh private registry per construction prevents typed detour options
	// from one candidate mutating another. No adapter is added to the parent.
	for i := 0; i < 3; i++ {
		p, retained, e := buildPrivatePath(c.ctx, []string{"hop-000", "hop-001"}, c.create)
		if e != nil || retained != nil {
			t.Fatal("fresh private options failed", e)
		}
		if e = p.Close(); e != nil {
			t.Fatal(e)
		}
	}
	if len(instance.Outbound().Outbounds()) != 1 {
		t.Fatal("private construction mutated configured manager")
	}
	t.Run("constructor panic retains reservation across scope change", func(t *testing.T) {
		scope := strings.Repeat("a", 64)
		pool, e := newPrivatePathPool(parent, scope, 2, privatePoolLease(t))
		if e != nil {
			t.Fatal(e)
		}
		cleanupPrivatePool(t, pool)
		calls := 0
		if path, e := pool.prepare(scope, []string{"one"}, func(context.Context, string, string, string) (adapter.Outbound, error) {
			calls++
			panic("synthetic unknown allocation")
		}); path != nil || e != errPrivatePath {
			t.Fatal("constructor panic gained path authority")
		}
		if s := pool.snapshot(); s.Dynamic != 1 || s.Retained != 1 || s.Entries != 1 || calls != 1 {
			t.Fatal("unknown constructor allocation was lent to a replacement", s)
		}
		next := strings.Repeat("b", 64)
		if !pool.changeScope(next) {
			t.Fatal("scope did not change")
		}
		if path, e := pool.prepare(next, []string{"other"}, func(context.Context, string, string, string) (adapter.Outbound, error) {
			calls++
			return nil, errPrivatePath
		}); path != nil || e != errPrivatePath || calls != 1 {
			t.Fatal("scope change erased uncertain ownership")
		}
	})
}
