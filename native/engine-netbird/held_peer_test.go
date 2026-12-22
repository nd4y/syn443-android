// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func heldTestOptions(t *testing.T) OutboundOptions {
	t.Helper()
	dir, ns := managedTestDirectory(t)
	identity, err := prepareManagedIdentity(dir, ns)
	if err != nil {
		t.Fatal(err)
	}
	writeManagedTestKeys(t, dir)
	evidence, err := identity.seal()
	if err != nil {
		t.Fatal(err)
	}
	return OutboundOptions{ConnectionMode: "vless", ManagementURL: "https://" + probeHost,
		StateDirectory: dir, ManagedNamespace: ns, HoldForPath: true, HoldIdentityEvidence: evidence,
		DialerOptions: option.DialerOptions{Detour: "pool"}}
}

func newHeldTestPeer(t *testing.T, opts OutboundOptions, manager adapter.OutboundManager) *Deferred {
	t.Helper()
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.OutboundManager](ctx, manager)
	value, err := NewDeferredOutbound(ctx, nil, logger.NOP(), "overlay", opts)
	if err != nil {
		t.Fatal(err)
	}
	d := value.(*Deferred)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	d.current.newClient = func(embed.Options) (peerClient, error) {
		t.Error("held peer attempted SDK construction")
		return nil, errors.New("unexpected SDK")
	}
	return d
}

func startHeldTestPeer(t *testing.T, d *Deferred, reason string) {
	t.Helper()
	if err := d.Start(adapter.StartStateStarted); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for d.state.Load().(moduleState).Reason == "" && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if state := d.state.Load().(moduleState); state.Reason != reason || state.Retry != (retryState{}) {
		t.Fatalf("unexpected launch state %s / %s", state.Phase, state.Reason)
	}
}

func heldPeerFixture(t *testing.T) (*Deferred, map[string]adapter.Outbound, *reportTestURLGroup) {
	t.Helper()
	_, nodes, group := readinessFixture(t)
	d := newHeldTestPeer(t, heldTestOptions(t), graphManager{nodes: nodes})
	startHeldTestPeer(t, d, "awaiting_path")
	return d, nodes, group
}

func readHeldTestIdentity(d *Deferred) (controlIdentity, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.heldIdentityLocked(d.options.ManagedNamespace)
}

func TestHeldPeerRequiresExplicitManagedVLESSProfile(t *testing.T) {
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.OutboundManager](ctx, fakeManager{})
	opts := heldTestOptions(t)
	if raw := marshal(opts); !strings.Contains(raw, `"hold_for_path":true`) || !strings.Contains(raw, `"hold_identity_evidence":"`+opts.HoldIdentityEvidence+`"`) {
		t.Fatal("explicit launch profile lost hold fields")
	}
	if _, err := NewOutbound(ctx, nil, logger.NOP(), "overlay", opts); err != nil {
		t.Fatal("valid hold rejected", err)
	}
	for _, origin := range []string{"https://mesh.example.invalid:8443", "https://[2001:db8::1]", "https://8.8.4.4",
		"https://mesh.localhost", "https://mesh", "https://Upper.example.invalid", opts.ManagementURL + ":443",
		opts.ManagementURL + "/", opts.ManagementURL + "?"} {
		bad := opts
		bad.ManagementURL = origin
		if _, err := NewOutbound(ctx, nil, logger.NOP(), "overlay", bad); err == nil {
			t.Error("invalid hold origin accepted", origin)
		}
	}
	for name, change := range map[string]func(*OutboundOptions){
		"direct":       func(o *OutboundOptions) { o.ConnectionMode, o.Detour = "direct", "" },
		"empty":        func(o *OutboundOptions) { o.Detour = "" },
		"blank":        func(o *OutboundOptions) { o.Detour = " " },
		"self":         func(o *OutboundOptions) { o.Detour = "overlay" },
		"unmanaged":    func(o *OutboundOptions) { o.ManagedNamespace = "" },
		"setup":        func(o *OutboundOptions) { o.SetupKey = " " },
		"pending":      func(o *OutboundOptions) { o.CredentialPending = true },
		"recovering":   func(o *OutboundOptions) { o.RecoverExisting = true },
		"no proof":     func(o *OutboundOptions) { o.HoldIdentityEvidence = "" },
		"bad proof":    func(o *OutboundOptions) { o.HoldIdentityEvidence = "non-digest" },
		"orphan proof": func(o *OutboundOptions) { o.HoldForPath = false },
	} {
		bad := opts
		change(&bad)
		if _, err := NewOutbound(ctx, nil, logger.NOP(), "overlay", bad); err == nil {
			t.Error("invalid hold accepted", name)
		}
	}
	opts.HoldForPath, opts.HoldIdentityEvidence = false, ""
	if raw := marshal(opts); strings.Contains(raw, "hold_for_path") || strings.Contains(raw, "hold_identity_evidence") {
		t.Fatal("ordinary profile gained local fields")
	}
	// Ordinary VLESS still consults its checkpoint, even with sealed keys.
	if err := os.WriteFile(filepath.Join(opts.StateDirectory, "syn443-retry.json"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	d := newHeldTestPeer(t, opts, fakeManager{})
	startHeldTestPeer(t, d, "retry_checkpoint_invalid")
	if _, ok := readHeldTestIdentity(d); ok {
		t.Fatal("ordinary failed VLESS became a path hold")
	}
}

func TestHeldPeerKeepsRegisteredIdentityOfflineAndPrivate(t *testing.T) {
	opts := heldTestOptions(t)
	if err := os.WriteFile(filepath.Join(opts.StateDirectory, "syn443-retry.json"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	checkUnchanged := checkHeldTestFiles(t, opts.StateDirectory)
	d := newHeldTestPeer(t, opts, fakeManager{})
	if err := d.current.Start(adapter.StartStateStarted); !errors.Is(err, errManagedIdentity) {
		t.Fatal("direct SDK startup bypassed hold")
	}
	startHeldTestPeer(t, d, "awaiting_path")
	id, ok := readHeldTestIdentity(d)
	if !ok || id.namespace != opts.ManagedNamespace || id.evidence != opts.HoldIdentityEvidence ||
		id.client != reflect.ValueOf(d.current) || activeOutbound() == d.current {
		t.Fatal("wrong owner or held peer advertised as running")
	}
	dest := M.ParseSocksaddr("198.51.100.7:443")
	if c, err := d.DialContext(context.Background(), "tcp", dest); c != nil || err == nil {
		t.Fatal("private TCP escaped hold")
	}
	if c, err := d.ListenPacket(context.Background(), dest); c != nil || err == nil {
		t.Fatal("private UDP escaped hold")
	}
	var job diagnosticReport
	if json.Unmarshal([]byte(d.current.startDiagnosticJob(nil, nil, time.Second, time.Second)), &job) != nil || job.State != "unavailable" {
		t.Fatal("diagnostics started on held peer")
	}
	d.InterfaceUpdated()
	raw := DeferredStatus()
	var state struct {
		moduleState
		Peer        connectionReport `json:"peer_state"`
		Diagnostics diagnosticReport `json:"diagnostics"`
	}
	if json.Unmarshal([]byte(raw), &state) != nil || state.Phase != "Configured" || state.Reason != "awaiting_path" ||
		state.Mode != "vless" || state.Peer.Active || !state.Peer.ConnectionUnknown || state.Peer.ManagementConnected ||
		state.Peer.SignalConnected || state.Diagnostics.State != "unavailable" ||
		strings.Contains(raw, opts.ManagedNamespace) || strings.Contains(raw, opts.HoldIdentityEvidence) {
		t.Fatal("held status exposed identity or claimed readiness")
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	checkUnchanged()
}

// Include file identity so a rewrite with identical contents is observable.
func checkHeldTestFiles(t *testing.T, dir string) func() {
	t.Helper()
	type file struct {
		info os.FileInfo
		data string
	}
	snapshot := func() map[string]file {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		files := make(map[string]file)
		for _, entry := range entries {
			if entry.Name() == "identity.lock" {
				continue
			}
			info, err := entry.Info()
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			files[entry.Name()] = file{info, string(data)}
		}
		return files
	}
	before := snapshot()
	return func() {
		after := snapshot()
		if len(before) != len(after) {
			t.Fatal("hold created or removed state files")
		}
		for name, want := range before {
			if got, ok := after[name]; !ok || !os.SameFile(want.info, got.info) || got.data != want.data || !got.info.ModTime().Equal(want.info.ModTime()) {
				t.Fatal("hold changed state file", name)
			}
		}
	}
}

func TestHeldPeerRejectsInvalidOrBusyIdentityWithoutRepair(t *testing.T) {
	for _, reason := range []string{"missing config", "missing manifest", "unsealed", "foreign namespace",
		"substituted keys", "substituted receipt", "busy", "mixed detour", "lock symlink"} {
		t.Run(reason, func(t *testing.T) {
			opts := heldTestOptions(t)
			dir := opts.StateDirectory
			want := "identity_unavailable"
			var manager adapter.OutboundManager = fakeManager{}
			switch reason {
			case "missing config", "missing manifest", "lock symlink":
				name := "config.json"
				if reason == "missing manifest" {
					name = managedManifestName
				}
				if err := os.Remove(filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
				if reason == "lock symlink" {
					if err := os.Symlink(name, filepath.Join(dir, "identity.lock")); err != nil {
						t.Fatal(err)
					}
				}
			case "unsealed", "foreign namespace":
				manifest := managedManifest{SchemaVersion: 1, Namespace: opts.ManagedNamespace}
				if reason == "foreign namespace" {
					manifest.Namespace = "managed-netbird/" + strings.Repeat("A", 43)
					manifest.Initialized, manifest.IdentityEvidence = true, opts.HoldIdentityEvidence
				}
				if err := writeManagedManifest(dir, manifest); err != nil {
					t.Fatal(err)
				}
			case "substituted keys":
				writeManagedTestKeys(t, dir)
			case "substituted receipt":
				opts.HoldIdentityEvidence = strings.Repeat("A", 43)
			case "busy":
				unlock, err := acquireIdentity(dir)
				if err != nil {
					t.Fatal(err)
				}
				defer unlock()
			case "mixed detour":
				_, nodes, _ := readinessFixture(t)
				nodes["other"] = &graphOutbound{kind: "direct"}
				manager = graphManager{nodes: nodes}
				want = "capability_invalid"
			}
			checkUnchanged := checkHeldTestFiles(t, dir)
			d := newHeldTestPeer(t, opts, manager)
			startHeldTestPeer(t, d, want)
			if _, ok := readHeldTestIdentity(d); ok || d.state.Load().(moduleState).Phase != "NeedsAction" {
				t.Fatal("invalid hold available for probes")
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			checkUnchanged()
			if reason != "busy" && reason != "lock symlink" {
				unlock, err := acquireIdentity(dir)
				if err != nil {
					t.Fatal("failed hold leaked identity lock")
				}
				unlock()
			}
		})
	}
}

func TestHeldPeerReleasesIdentityOnCancelAndClose(t *testing.T) {
	opts := heldTestOptions(t)
	var last controlIdentity
	for _, shutdown := range []string{"cancel", "close"} {
		d := newHeldTestPeer(t, opts, fakeManager{})
		startHeldTestPeer(t, d, "awaiting_path")
		id, ok := readHeldTestIdentity(d)
		if !ok || id == last {
			t.Fatal("new hold did not acquire a distinct identity owner")
		}
		last = id
		if unlock, err := acquireIdentity(opts.StateDirectory); err == nil {
			unlock()
			t.Fatal("another writer acquired held keys")
		}
		if shutdown == "cancel" {
			d.cancel()
			select {
			case <-d.done:
			case <-time.After(3 * time.Second):
				t.Fatal("parent cancellation did not release hold")
			}
		} else if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		if _, ok := readHeldTestIdentity(d); ok {
			t.Fatal("retired hold available for probes")
		}
		unlock, err := acquireIdentity(opts.StateDirectory)
		if err != nil {
			t.Fatal("identity still locked after", shutdown)
		}
		unlock()
	}
}
