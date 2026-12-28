package netbird

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
)

// Simulate a controller that still holds a pending grant. No key from one
// attempt is ever used to initialize a new identity on subsequent attempts.
func managedPending(dir, namespace string, open func(embed.Options) (peerClient, error)) *Outbound {
	return &Outbound{
		ctx: context.Background(), logger: logger.NOP(), manager: fakeManager{},
		options: OutboundOptions{
			ConnectionMode: "vless", StateDirectory: dir, ManagedNamespace: namespace,
			SetupKey: "synthetic-setup", DialerOptions: option.DialerOptions{Detour: "vless"},
		},
		newClient: open,
	}
}

func managedStartFixture(t *testing.T) (string, string, string) {
	t.Helper()
	dir, namespace := managedTestDirectory(t)
	identity, err := prepareManagedIdentity(dir, namespace)
	if err != nil {
		t.Fatal(err)
	}
	writeManagedTestKeys(t, dir)
	evidence, err := identity.seal()
	if err != nil {
		t.Fatal(err)
	}
	return dir, namespace, evidence
}

func TestManagedRestartBeforeControllerProofSkipsSetup(t *testing.T) {
	dir, namespace := managedTestDirectory(t)
	var expected string
	for attempt := 0; attempt < 3; attempt++ {
		peer := &managedTestPeer{start: func(context.Context) error { return nil }}
		if attempt == 2 {
			peer.snapshot = embed.ConnectionSnapshot{ManagementConnected: true, SignalConnected: true, IP: "198.51.100.9/24"}
		}
		o := managedPending(dir, namespace, func(opts embed.Options) (peerClient, error) {
			if attempt == 0 {
				if opts.SetupKey == "" {
					t.Fatal("fresh owner missing grant")
				}
				writeManagedTestKeys(t, dir)
			} else if opts.SetupKey != "" {
				t.Fatal("grant reached SDK after successful Start")
			}
			return peer, nil
		})
		t.Cleanup(func() { _ = o.Close() })
		if err := o.Start(adapter.StartStateStarted); err != nil {
			t.Fatal(err)
		}
		if attempt == 0 {
			expected = o.identityEvidence
		}
		marker, err := readPrivateFile(filepath.Join(dir, managedStartName), 43, false)
		if err != nil || !managedDigest(expected) || string(marker) != expected || o.identityEvidence != expected {
			t.Fatal("private start result did not preserve the sealed identity")
		}
		if attempt == 1 && ManagedRegistrationProof() != "{}" {
			t.Fatal("a start marker alone must never authorize confirmation")
		}
		if attempt == 2 {
			var proof managedRegistrationProof
			if json.Unmarshal([]byte(ManagedRegistrationProof()), &proof) != nil ||
				proof.Namespace != namespace || proof.IdentityEvidence != expected {
				t.Fatal("missing proof after current authenticated restart")
			}
		}
		if err := o.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestManagedFailedStartPreservesSealedRetry(t *testing.T) {
	dir, namespace, evidence := managedStartFixture(t)
	offline := errors.New("fixture offline")
	for attempt := 0; attempt < 2; attempt++ {
		o := managedPending(dir, namespace, func(opts embed.Options) (peerClient, error) {
			if opts.SetupKey == "" {
				t.Fatal("key generation or failed Start consumed an unused grant")
			}
			return &managedTestPeer{start: func(context.Context) error {
				if attempt == 0 {
					return offline
				}
				return nil
			}}, nil
		})
		t.Cleanup(func() { _ = o.Close() })
		err := o.Start(adapter.StartStateStarted)
		if (attempt == 0 && !errors.Is(err, offline)) || (attempt == 1 && err != nil) {
			t.Fatal(err)
		}
		if err := o.Close(); err != nil {
			t.Fatal(err)
		}
		identity, err := prepareManagedIdentity(dir, namespace)
		if err != nil || identity.expected != evidence || identity.started != (attempt == 1) {
			t.Fatal("incorrect state after start attempt", attempt)
		}
	}
}

func TestManagedStartCorruptionRejectedBeforeSDK(t *testing.T) {
	for _, kind := range []string{"empty", "prefix", "trailing", "foreign", "directory", "link", "permissions", "unsealed"} {
		t.Run(kind, func(t *testing.T) {
			dir, namespace, evidence := managedStartFixture(t)
			path := filepath.Join(dir, managedStartName)
			var err error
			switch kind {
			case "directory":
				err = os.Mkdir(path, 0700)
			case "link":
				target := filepath.Join(t.TempDir(), "target")
				if err = os.WriteFile(target, []byte(evidence), 0600); err == nil {
					err = os.Symlink(target, path)
				}
			default:
				value := evidence
				switch kind {
				case "empty":
					value = ""
				case "prefix":
					value = evidence[:42]
				case "trailing":
					value += "\n"
				case "foreign":
					value = strings.TrimPrefix(namespace, "managed-netbird/")
				case "unsealed":
					if err = writeManagedManifest(dir, managedManifest{SchemaVersion: 1, Namespace: namespace}); err != nil {
						t.Fatal(err)
					}
				}
				err = os.WriteFile(path, []byte(value), 0600)
				if err == nil && kind == "permissions" {
					err = os.Chmod(path, 0644)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			o := managedPending(dir, namespace, func(embed.Options) (peerClient, error) {
				t.Fatal("invalid start marker reached SDK")
				return nil, errManagedIdentity
			})
			defer o.Close()
			if err = o.Start(adapter.StartStateStarted); !errors.Is(err, errManagedIdentity) || ManagedRegistrationProof() != "{}" {
				t.Fatal("invalid start result accepted")
			}
		})
	}
}

func TestManagedStartRechecksKeysAndManifest(t *testing.T) {
	for _, kind := range []string{"keys", "manifest", "marker"} {
		t.Run(kind, func(t *testing.T) {
			dir, namespace, _ := managedStartFixture(t)
			peer := &managedTestPeer{start: func(context.Context) error {
				switch kind {
				case "keys":
					writeManagedTestKeys(t, dir)
				case "manifest":
					return writeManagedManifest(dir, managedManifest{SchemaVersion: 1, Namespace: namespace})
				case "marker":
					return os.WriteFile(filepath.Join(dir, managedStartName), []byte("changed"), 0600)
				}
				return nil
			}}
			o := managedPending(dir, namespace, func(embed.Options) (peerClient, error) { return peer, nil })
			defer o.Close()
			if err := o.Start(adapter.StartStateStarted); !errors.Is(err, errManagedIdentity) || o.ready {
				t.Fatal("ownership changed during Start")
			}
			data, err := os.ReadFile(filepath.Join(dir, managedStartName))
			if kind == "marker" {
				if err != nil || string(data) != "changed" {
					t.Fatal("unexpected marker was overwritten")
				}
			} else if !os.IsNotExist(err) {
				t.Fatal("successful marker on an invalid identity")
			}
		})
	}
}

func TestManagedStopDuringSuccessfulStartKeepsKeylessRecovery(t *testing.T) {
	dir, namespace, evidence := managedStartFixture(t)
	entered := make(chan struct{})
	peer := &managedTestPeer{start: func(ctx context.Context) error {
		close(entered)
		<-ctx.Done()
		return nil
	}}
	o := managedPending(dir, namespace, func(embed.Options) (peerClient, error) { return peer, nil })
	defer o.Close()
	started := make(chan error, 1)
	go func() { started <- o.Start(adapter.StartStateStarted) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("SDK did not start")
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-started; !errors.Is(err, net.ErrClosed) || ManagedRegistrationProof() != "{}" || peer.stops.Load() != 1 {
		t.Fatal("closed instance published proof or did not drain", err)
	}
	restart := managedPending(dir, namespace, func(opts embed.Options) (peerClient, error) {
		if opts.SetupKey != "" {
			t.Fatal("cancelled caller lost completed start")
		}
		return &managedTestPeer{start: func(context.Context) error { return nil }}, nil
	})
	defer restart.Close()
	if err := restart.Start(adapter.StartStateStarted); err != nil || restart.identityEvidence != evidence {
		t.Fatal("recovery failed after concurrent close", err)
	}
}

func TestManagedStartWriteFailureStopsDeferredRetry(t *testing.T) {
	for _, mode := range []string{"immediate", "after-deadline"} {
		t.Run(mode, func(t *testing.T) {
			dir, namespace, _ := managedStartFixture(t)
			opts := managedPending(dir, namespace, nil).options
			opts.ManagementURL = "https://mesh.example.invalid"
			value, err := NewDeferredOutbound(localTestContext(), nil, logger.NOP(), "overlay", opts)
			if err != nil {
				t.Fatal(err)
			}
			d := value.(*Deferred)
			defer d.Close()
			if mode == "after-deadline" {
				d.startupTimeout = time.Second
			}
			peer := &managedTestPeer{start: func(ctx context.Context) error {
				// Reproduce a failure to commit the result after SDK success,
				// including when the deadline already won the select in run.
				if mode == "after-deadline" {
					<-ctx.Done()
				}
				return os.Mkdir(filepath.Join(dir, managedStartName), 0700)
			}}
			d.current.newClient = func(embed.Options) (peerClient, error) { return peer, nil }
			if err := d.Start(adapter.StartStateStarted); err != nil {
				t.Fatal(err)
			}
			select {
			case <-d.done:
				state := d.state.Load().(moduleState)
				if state.Phase != "NeedsAction" || state.Reason != "identity_unavailable" ||
					state.Retry.Attempt != 0 || peer.stops.Load() != 1 || ManagedRegistrationProof() != "{}" {
					t.Fatal("late success authorized another setup attempt or published proof")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("deferred retry did not stop after unrecorded success")
			}
		})
	}
}
