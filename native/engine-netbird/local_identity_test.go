// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/netbirdio/netbird/client/iface/netstack"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
)

func localTestOptions(t *testing.T) OutboundOptions {
	t.Helper()
	sum := sha256.Sum256([]byte("local-v1\x00https://mesh.example.invalid\x00local-device\x00overlay"))
	ns := "netbird/" + hex.EncodeToString(sum[:])
	return OutboundOptions{
		ConnectionMode: "vless", ManagementURL: "https://mesh.example.invalid", Hostname: "local-device",
		LocalNamespace: ns, StateDirectory: filepath.Join(t.TempDir(), filepath.FromSlash(ns)),
		SetupKey: "synthetic-temporary-grant", DialerOptions: option.DialerOptions{Detour: "vless"},
	}
}

func localTestContext() context.Context {
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.OutboundManager](ctx, fakeManager{})
	return ctx
}

func localTestPeer() *managedTestPeer {
	return &managedTestPeer{
		snapshot: embed.ConnectionSnapshot{ManagementConnected: true, SignalConnected: true, IP: "198.51.100.8/24"},
		start:    func(context.Context) error { return nil },
	}
}

func localTestOutbound(t *testing.T, opts OutboundOptions, create func(embed.Options) (peerClient, error)) *Outbound {
	t.Helper()
	value, err := NewOutbound(localTestContext(), nil, logger.NOP(), "overlay", opts)
	if err != nil {
		t.Fatal(err)
	}
	o := value.(*Outbound)
	o.newClient = create
	t.Cleanup(func() {
		if err := o.Close(); err != nil {
			t.Error(err)
		}
	})
	return o
}

func localTestRegistration(t *testing.T, opts OutboundOptions) (*Outbound, *managedTestPeer, string) {
	t.Helper()
	peer := localTestPeer()
	o := localTestOutbound(t, opts, func(embed.Options) (peerClient, error) {
		writeManagedTestKeys(t, opts.StateDirectory)
		return peer, nil
	})
	if err := o.Start(adapter.StartStateStarted); err != nil {
		t.Fatal(err)
	}
	var proof localRegistrationProof
	if json.Unmarshal([]byte(ManagedRegistrationProof()), &proof) != nil || proof.LocalNamespace != opts.LocalNamespace ||
		proof.Keyless || !managedDigest(proof.IdentityEvidence) {
		t.Fatal("first registration not bound to the local owner")
	}
	return o, peer, proof.IdentityEvidence
}

// Run the pinned SDK constructor with its actual offline storage, substituting
// only the network-facing lifecycle. No DNS, server or credentials are needed.
func TestLocalIdentityKeylessHandoverAndMissedReceipt(t *testing.T) {
	for _, name := range []string{netstack.EnvUseNetstackMode, netstack.EnvSkipProxy, "NB_DNS_STATE_FILE"} {
		t.Setenv(name, os.Getenv(name))
	}
	before := PhysicalResolver
	PhysicalResolver = func(context.Context, string) ([]net.IPAddr, error) {
		t.Error("offline constructor tried to resolve a host")
		return nil, errors.New("offline")
	}
	defer func() { PhysicalResolver = before }()
	base := localTestOptions(t)
	var expected string
	for attempt := 0; attempt < 3; attempt++ {
		opts := base
		if attempt == 1 {
			// A grant-bearing controller snapshot survived a missed Binder reply.
			opts.ConnectionMode, opts.Detour = "direct", ""
		} else if attempt == 2 {
			opts.SetupKey, opts.LocalIdentityEvidence = "", expected
		}
		peer := localTestPeer()
		peer.start = func(context.Context) error {
			m, err := readLocalManifest(opts.StateDirectory)
			if err != nil || !managedDigest(m.Evidence) || m.Registered != (attempt != 0) {
				t.Fatal("key generation or registration was not durably ordered")
			}
			if attempt == 0 {
				expected = m.Evidence
			} else if expected != m.Evidence {
				t.Fatal("peer changed across network restart")
			}
			return nil
		}
		o := localTestOutbound(t, opts, func(actual embed.Options) (peerClient, error) {
			want := ""
			if attempt == 0 {
				want = base.SetupKey
			}
			if actual.SetupKey != want || actual.JWTToken != "" || actual.DeviceName != opts.Hostname ||
				actual.ConfigPath != filepath.Join(opts.StateDirectory, "config.json") ||
				(actual.UnderlayDialer == nil) != (attempt == 1) || (actual.DirectResolver != nil) != (attempt == 1) {
				t.Fatal("unexpected SDK credentials, identity or underlay")
			}
			client, err := embed.New(actual)
			if err != nil {
				t.Fatal("pinned SDK refused the local config", err)
			}
			if err := client.Stop(context.Background()); !errors.Is(err, embed.ErrClientNotStarted) {
				t.Fatal("offline constructor started a peer")
			}
			return peer, nil
		})
		if err := o.Start(adapter.StartStateStarted); err != nil {
			t.Fatal(err)
		}
		if attempt != 0 {
			var proof localRegistrationProof
			raw := ManagedRegistrationProof()
			if json.Unmarshal([]byte(raw), &proof) != nil || proof.LocalNamespace != base.LocalNamespace ||
				!proof.Keyless || proof.IdentityEvidence != expected || strings.Contains(raw, `"namespace"`) ||
				strings.Contains(raw, base.SetupKey) || strings.Contains(raw, opts.StateDirectory) {
				t.Fatal("keyless registration crossed ownership or exposed private material")
			}
		}
		if err := o.Close(); err != nil || ManagedRegistrationProof() != "{}" {
			t.Fatal("retired owner retained proof", err)
		}
	}
	for _, name := range []string{localManifestName, "config.json"} {
		data, err := os.ReadFile(filepath.Join(base.StateDirectory, name))
		if err != nil || bytes.Contains(data, []byte(base.SetupKey)) {
			t.Fatal("SDK or registration state retained a grant", err)
		}
	}
	if _, err := os.Stat(filepath.Join(base.StateDirectory, managedManifestName)); !os.IsNotExist(err) {
		t.Fatal("local peer wrote managed state")
	}
}

func TestLocalIdentityRejectsMixedOrUnboundOptions(t *testing.T) {
	for name, modify := range map[string]func(*OutboundOptions){
		"managed":     func(o *OutboundOptions) { o.ManagedNamespace = "managed-netbird/" + strings.Repeat("A", 43) },
		"missing":     func(o *OutboundOptions) { o.SetupKey = "" },
		"both":        func(o *OutboundOptions) { o.LocalIdentityEvidence = strings.Repeat("A", 43) },
		"badEvidence": func(o *OutboundOptions) { o.SetupKey, o.LocalIdentityEvidence = "", "broken" },
		"noNamespace": func(o *OutboundOptions) { o.LocalNamespace, o.LocalIdentityEvidence = "", strings.Repeat("A", 43) },
		"origin":      func(o *OutboundOptions) { o.ManagementURL = "https://other.example.invalid" },
		"hostname":    func(o *OutboundOptions) { o.Hostname = "other" },
		"path":        func(o *OutboundOptions) { o.StateDirectory += "0" },
		"hold":        func(o *OutboundOptions) { o.HoldForPath = true },
		"recover":     func(o *OutboundOptions) { o.RecoverExisting = true },
		"pending":     func(o *OutboundOptions) { o.CredentialPending = true },
	} {
		t.Run(name, func(t *testing.T) {
			opts := localTestOptions(t)
			modify(&opts)
			if _, err := NewOutbound(localTestContext(), nil, logger.NOP(), "overlay", opts); !errors.Is(err, errLocalIdentity) {
				t.Fatal("mixed or ambiguous peer options accepted", err)
			}
		})
	}
	opts := localTestOptions(t)
	if _, err := NewOutbound(localTestContext(), nil, logger.NOP(), "other", opts); !errors.Is(err, errLocalIdentity) {
		t.Fatal("changed outbound tag kept the original peer")
	}
}

func TestLocalIdentityDoesNotConsumeGrantOnOfflineConstruction(t *testing.T) {
	opts := localTestOptions(t)
	offline := errors.New("offline")
	peer := localTestPeer()
	peer.start = func(context.Context) error { return offline }
	o := localTestOutbound(t, opts, func(embed.Options) (peerClient, error) {
		writeManagedTestKeys(t, opts.StateDirectory)
		return peer, nil
	})
	if err := o.Start(adapter.StartStateStarted); !errors.Is(err, offline) || ManagedRegistrationProof() != "{}" {
		t.Fatal("failed login produced a registration", err)
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	m, err := readLocalManifest(opts.StateDirectory)
	if err != nil || m.Registered || !managedDigest(m.Evidence) {
		t.Fatal("offline construction lost its key reservation", err)
	}
	recovery := opts
	recovery.SetupKey, recovery.LocalIdentityEvidence = "", m.Evidence
	blocked := localTestOutbound(t, recovery, func(embed.Options) (peerClient, error) {
		t.Fatal("unregistered state reached keyless SDK")
		return nil, nil
	})
	if err := blocked.Start(adapter.StartStateStarted); !errors.Is(err, errLocalIdentity) {
		t.Fatal("offline keys accepted as enrolled", err)
	}
	if err := blocked.Close(); err != nil {
		t.Fatal(err)
	}
	retry := localTestOutbound(t, opts, func(actual embed.Options) (peerClient, error) {
		if actual.SetupKey != opts.SetupKey {
			t.Fatal("grant lost before first successful login")
		}
		return localTestPeer(), nil
	})
	if err := retry.Start(adapter.StartStateStarted); err != nil || retry.identityEvidence != m.Evidence {
		t.Fatal("retry replaced the offline identity", err)
	}
}

func TestLocalIdentityRejectsDamagedOrUnownedStateBeforeSDK(t *testing.T) {
	for _, scenario := range []string{"missing", "foreign", "unowned", "alias", "missingManifest", "wrongReceipt",
		"changedKeys", "unreadableKeys", "changedManifest", "unregistered", "broadPermissions", "managed"} {
		t.Run(scenario, func(t *testing.T) {
			opts := localTestOptions(t)
			dir := opts.StateDirectory
			cfg := filepath.Join(dir, "config.json")
			manifest := filepath.Join(dir, localManifestName)
			var err error
			switch scenario {
			case "missing":
				opts.SetupKey, opts.LocalIdentityEvidence = "", strings.Repeat("A", 43)
			case "unowned":
				if err = os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				writeManagedTestKeys(t, dir)
			case "alias":
				err = os.Symlink(t.TempDir(), filepath.Dir(dir))
			default:
				owner, _, evidence := localTestRegistration(t, opts)
				if err = owner.Close(); err != nil {
					t.Fatal(err)
				}
				opts.SetupKey, opts.LocalIdentityEvidence = "", evidence
				switch scenario {
				case "foreign":
					fresh := localTestOptions(t)
					fresh.Hostname = "foreign"
					sum := sha256.Sum256([]byte("local-v1\x00https://mesh.example.invalid\x00foreign\x00overlay"))
					fresh.LocalNamespace = "netbird/" + hex.EncodeToString(sum[:])
					fresh.StateDirectory = filepath.Join(filepath.Dir(dir), filepath.Base(fresh.LocalNamespace))
					err = os.Rename(dir, fresh.StateDirectory)
					opts = fresh
				case "missingManifest":
					err = os.Remove(manifest)
				case "wrongReceipt":
					opts.LocalIdentityEvidence = strings.Repeat("A", 43)
				case "changedKeys":
					writeManagedTestKeys(t, dir)
				case "unreadableKeys":
					err = os.Remove(cfg)
				case "changedManifest":
					err = os.WriteFile(manifest, []byte(`{"version":1,"version":2}`), 0600)
				case "unregistered":
					err = (localManifest{Version: 1, Namespace: opts.LocalNamespace, Evidence: evidence}).save(dir)
				case "broadPermissions":
					err = os.Chmod(cfg, 0644)
				case "managed":
					err = os.WriteFile(filepath.Join(dir, managedManifestName), []byte("{}"), 0600)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			o := localTestOutbound(t, opts, func(embed.Options) (peerClient, error) {
				t.Fatal("identity loss or substitution reached the SDK")
				return nil, nil
			})
			if err = o.Start(adapter.StartStateStarted); !errors.Is(err, errLocalIdentity) {
				t.Fatal("unverified local peer was admitted", err)
			}
			if scenario == "missing" {
				if _, err := os.Stat(dir); !os.IsNotExist(err) {
					t.Fatal("missing peer directory created during recovery")
				}
			}
		})
	}
}

func TestLocalIdentityProofRequiresCurrentControlAndDurableKeys(t *testing.T) {
	opts := localTestOptions(t)
	owner, peer, _ := localTestRegistration(t, opts)
	other := localTestOutbound(t, opts, func(embed.Options) (peerClient, error) {
		t.Fatal("concurrent owner reached SDK")
		return nil, nil
	})
	if err := other.Start(adapter.StartStateStarted); err == nil {
		t.Fatal("concurrent local registration admitted")
	}
	if err := other.Close(); err != nil || activeOutbound() != owner {
		t.Fatal("contender displaced the registered owner", err)
	}
	good := peer.snapshot
	for _, sample := range []embed.ConnectionSnapshot{
		{SignalConnected: true, IP: "198.51.100.8"},
		{ManagementConnected: true, IP: "198.51.100.8"},
		{ManagementConnected: true, SignalConnected: true, IP: "127.0.0.1"},
		{ManagementConnected: true, SignalConnected: true, IP: "0.0.0.0"},
		{ManagementConnected: true, SignalConnected: true, IP: "invalid"},
	} {
		peer.snapshot = sample
		if ManagedRegistrationProof() != "{}" {
			t.Fatal("partial control state yielded a local registration")
		}
	}
	peer.snapshot = good
	if ManagedRegistrationProof() == "{}" {
		t.Fatal("fresh control did not restore proof")
	}
	writeManagedTestKeys(t, opts.StateDirectory)
	if ManagedRegistrationProof() != "{}" {
		t.Fatal("replaced keys still confirmed the prior registration")
	}
}

func TestLocalIdentityProofFencesStopAndHandover(t *testing.T) {
	for _, scenario := range []string{"stop", "handover"} {
		t.Run(scenario, func(t *testing.T) {
			opts := localTestOptions(t)
			peer := &managedBlockedPeer{entered: make(chan struct{}), release: make(chan struct{})}
			peer.snapshot = localTestPeer().snapshot
			peer.start = func(context.Context) error { return nil }
			o := localTestOutbound(t, opts, func(embed.Options) (peerClient, error) {
				writeManagedTestKeys(t, opts.StateDirectory)
				return peer, nil
			})
			if err := o.Start(adapter.StartStateStarted); err != nil {
				t.Fatal(err)
			}
			result := make(chan string, 1)
			go func() { result <- ManagedRegistrationProof() }()
			select {
			case <-peer.entered:
			case <-time.After(2 * time.Second):
				close(peer.release)
				t.Fatal("snapshot did not start")
			}
			if scenario == "stop" {
				if err := o.Close(); err != nil {
					close(peer.release)
					t.Fatal(err)
				}
			} else {
				o.InterfaceUpdated()
			}
			close(peer.release)
			select {
			case raw := <-result:
				if raw != "{}" {
					t.Fatal("late registration survived owner or path change")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("stale registration did not return")
			}
		})
	}
}

func TestLocalIdentityDeferredRecoveryRequiresOwnedStorage(t *testing.T) {
	opts := localTestOptions(t)
	opts.SetupKey, opts.LocalIdentityEvidence = "", strings.Repeat("A", 43)
	value, err := NewDeferredOutbound(localTestContext(), nil, logger.NOP(), "overlay", opts)
	if err != nil {
		t.Fatal(err)
	}
	d := value.(*Deferred)
	defer d.Close()
	d.current.newClient = func(embed.Options) (peerClient, error) {
		t.Error("missing identity reached SDK")
		return nil, errLocalIdentity
	}
	if err := d.Start(adapter.StartStateStarted); err != nil {
		t.Fatal(err)
	}
	select {
	case <-d.done:
		state := d.state.Load().(moduleState)
		if state.Phase != "NeedsAction" || state.Reason != "identity_unavailable" || state.Retry.Attempt != 0 {
			t.Fatal("unowned local identity was retried")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing identity was not fenced")
	}
	if _, err := os.Stat(opts.StateDirectory); !os.IsNotExist(err) {
		t.Fatal("deferred recovery created missing local storage")
	}
}

func TestLocalIdentityStopDuringSuccessfulStartPreservesKeylessRecovery(t *testing.T) {
	opts := localTestOptions(t)
	dir := opts.StateDirectory
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	// Reserve keys offline so the asynchronous fake never uses testing.T.
	release, err := acquireIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	id, err := prepareLocalIdentity(opts)
	if err != nil {
		t.Fatal(err)
	}
	writeManagedTestKeys(t, dir)
	if err := id.seal(false); err != nil {
		t.Fatal(err)
	}
	release()
	entered := make(chan struct{})
	peer := localTestPeer()
	peer.start = func(ctx context.Context) error {
		close(entered)
		<-ctx.Done()
		// The authenticated result was already committed by the SDK when
		// Stop cancelled the caller. No callback may publish the old owner.
		return nil
	}
	o := localTestOutbound(t, opts, func(embed.Options) (peerClient, error) { return peer, nil })
	started := make(chan error, 1)
	go func() { started <- o.Start(adapter.StartStateStarted) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("local owner never entered SDK Start")
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-started; !errors.Is(err, net.ErrClosed) || ManagedRegistrationProof() != "{}" || peer.stops.Load() != 1 {
		t.Fatal("cancelled owner published registration or failed to drain", err)
	}
	reopened := localTestOutbound(t, opts, func(actual embed.Options) (peerClient, error) {
		if actual.SetupKey != "" {
			t.Fatal("racing Stop replayed the grant after successful SDK Start")
		}
		return localTestPeer(), nil
	})
	if err := reopened.Start(adapter.StartStateStarted); err != nil {
		t.Fatal(err)
	}
	var proof localRegistrationProof
	if json.Unmarshal([]byte(ManagedRegistrationProof()), &proof) != nil || !proof.Keyless ||
		proof.LocalNamespace != opts.LocalNamespace || proof.IdentityEvidence != id.expected {
		t.Fatal("new owner failed to recover the exact registered peer")
	}
}

func TestLocalRecoveryKeepsIndependentRetryBudgetsAfterEnrollment(t *testing.T) {
	// The production bridge installs this dependency before a direct start.
	// Keep the fixture offline and make unintended DNS traffic observable.
	before := PhysicalResolver
	PhysicalResolver = func(context.Context, string) ([]net.IPAddr, error) {
		t.Error("offline retry fixture attempted a DNS lookup")
		return nil, errors.New("offline")
	}
	defer func() { PhysicalResolver = before }()
	for _, previous := range []string{"direct", "vless"} {
		t.Run(previous, func(t *testing.T) {
			opts := localTestOptions(t)
			shared := retryCheckpoint(opts)
			opts.ConnectionMode, opts.Detour = "direct", ""
			if retryCheckpoint(opts) != shared {
				t.Fatal("split enrollment budget")
			}
			opts.ConnectionMode, opts.Detour = "vless", "vless"
			owner, _, receipt := localTestRegistration(t, opts)
			if err := owner.Close(); err != nil {
				t.Fatal(err)
			}
			opts.SetupKey, opts.LocalIdentityEvidence = "", receipt
			byMode := func(mode string) OutboundOptions {
				o := opts
				if mode == "direct" {
					o.ConnectionMode, o.Detour = "direct", ""
				}
				return o
			}
			old := byMode(previous)
			path := retryCheckpoint(old)
			if path == shared {
				t.Fatal("keyless peer still using enrollment budget")
			}
			delay := retryState{Attempt: 7, Next: time.Now().Add(45 * time.Second).UnixMilli()}
			if err := writeRetry(path, delay); err != nil {
				t.Fatal(err)
			}
			next := "direct"
			if previous == "direct" {
				next = "vless"
			}
			other := byMode(next)
			if retryCheckpoint(other) == path || retryCheckpoint(other) == shared {
				t.Fatal("ambiguous retry scope")
			}
			check := func(o OutboundOptions, wait bool) {
				value, err := NewDeferredOutbound(localTestContext(), nil, logger.NOP(), "overlay", o)
				if err != nil {
					t.Fatal(err)
				}
				d := value.(*Deferred)
				defer d.Close()
				entered := make(chan bool, 1)
				d.current.newClient = func(actual embed.Options) (peerClient, error) {
					entered <- actual.SetupKey == "" && (actual.DirectResolver != nil) == (o.ConnectionMode == "direct")
					return localTestPeer(), nil
				}
				if err = d.Start(adapter.StartStateStarted); err != nil {
					t.Fatal(err)
				}
				timeout := time.NewTimer(3 * time.Second)
				defer timeout.Stop()
				poll := time.NewTicker(5 * time.Millisecond)
				defer poll.Stop()
				for {
					select {
					case keyless := <-entered:
						if wait || !keyless {
							t.Fatal("ignored backoff or reused grant")
						}
						return
					case <-poll.C:
						s := d.state.Load().(moduleState)
						if s.Reason == "retry_scheduled" {
							if !wait || s.Retry != delay {
								t.Fatalf("unexpected retry while wait=%t, attempt=%d", wait, s.Retry.Attempt)
							}
							return
						}
					case <-d.done:
						t.Fatal("unexpected recovery failure")
					case <-timeout.C:
						t.Fatal("transport switch was delayed")
					}
				}
			}
			check(old, true)
			check(other, false)
			check(old, true)
			alias := retryCheckpoint(other)
			if err := os.Symlink(path, alias); err != nil {
				t.Fatal(err)
			}
			if validLocalStorage(other) {
				t.Fatal("aliased backoff file admitted")
			}
		})
	}
}
