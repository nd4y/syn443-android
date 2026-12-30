// SPDX-License-Identifier: GPL-3.0-or-later
//go:build unix

package netbird

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func registrationOptions(t *testing.T, owner string) OutboundOptions {
	t.Helper()
	if owner == "local" {
		return localTestOptions(t)
	}
	dir, ns := managedTestDirectory(t)
	opts := managedPending(dir, ns, nil).options
	opts.ManagementURL = "https://mesh.example.invalid"
	return opts
}

func loseSetupResponse(t *testing.T, opts OutboundOptions) string {
	t.Helper()
	namespace := opts.LocalNamespace
	if namespace == "" {
		namespace = opts.ManagedNamespace
	}
	lost := errors.New("lost reply")
	var expected string
	o := localTestOutbound(t, opts, func(sdk embed.Options) (peerClient, error) {
		if sdk.SetupKey == "" || sdk.BeforeSetupRequest == nil {
			t.Fatal("first registration missing admission guard")
		}
		writeManagedTestKeys(t, opts.StateDirectory)
		peer := localTestPeer()
		peer.start = func(context.Context) error {
			var err error
			expected, err = managedConfigEvidence(opts.StateDirectory, namespace, false)
			if err != nil || !managedDigest(expected) ||
				!registrationAttemptMatches(opts.StateDirectory, expected, false) {
				t.Fatal("could not prepare an unsent identity")
			}
			if sdk.BeforeSetupRequest() != nil || !registrationAttemptMatches(opts.StateDirectory, expected, true) ||
				sdk.BeforeSetupRequest() == nil || ManagedRegistrationProof() != "{}" {
				t.Fatal("attempt admission was late, repeatable, or treated as a receipt")
			}
			return lost
		}
		return peer, nil
	})
	if err := o.Start(adapter.StartStateStarted); !errors.Is(err, lost) || o.startRecordFailed.Load() ||
		o.recoveringSetup.Load() || ManagedRegistrationProof() != "{}" {
		t.Fatal("unconfirmed request was treated as successful or corrupted")
	}
	if err := o.Close(); err != nil {
		t.Fatal("interrupted owner failed to close")
	}
	if opts.LocalNamespace != "" {
		m, err := readLocalManifest(opts.StateDirectory)
		if err != nil || m.Registered || m.Evidence != expected {
			t.Fatal("local interrupted owner was not left unconfirmed")
		}
	} else if _, err := os.Lstat(filepath.Join(opts.StateDirectory, managedStartName)); !os.IsNotExist(err) {
		t.Fatal("interrupted managed owner has a start result")
	}
	return expected
}

func TestInterruptedSetupRecoversSamePeer(t *testing.T) {
	for _, owner := range []string{"local", "managed"} {
		t.Run(owner, func(t *testing.T) {
			opts := registrationOptions(t, owner)
			expected := loseSetupResponse(t, opts)
			for attempt := 0; attempt < 3; attempt++ {
				// The controller can still have an old grant or present a new
				// grant after an account refresh. Neither may reach the SDK.
				if attempt > 0 {
					opts.SetupKey = "replacement-fixture"
				}
				o := localTestOutbound(t, opts, func(sdk embed.Options) (peerClient, error) {
					if sdk.SetupKey != "" || sdk.BeforeSetupRequest != nil {
						t.Fatal("recovery tried to submit setup material")
					}
					peer := localTestPeer()
					if attempt == 0 {
						peer.start = func(context.Context) error { return context.DeadlineExceeded }
					}
					return peer, nil
				})
				err := o.Start(adapter.StartStateStarted)
				if o.recoveringSetup.Load() != (attempt < 2) {
					t.Fatal("interrupted and confirmed starts are indistinguishable")
				}
				switch {
				case attempt == 0:
					if !errors.Is(err, context.DeadlineExceeded) || ManagedRegistrationProof() != "{}" {
						t.Fatal("offline recovery emitted proof")
					}
				case err != nil || o.identityEvidence != expected:
					t.Fatal("recovery did not reuse the sealed keys")
				case owner == "local":
					var proof localRegistrationProof
					if json.Unmarshal([]byte(ManagedRegistrationProof()), &proof) != nil ||
						!proof.Keyless || proof.IdentityEvidence != expected || proof.LocalNamespace != opts.LocalNamespace {
						t.Fatal("expected current local keyless proof")
					}
				default:
					var proof managedRegistrationProof
					if json.Unmarshal([]byte(ManagedRegistrationProof()), &proof) != nil ||
						proof.IdentityEvidence != expected || proof.Namespace != opts.ManagedNamespace {
						t.Fatal("expected current managed proof")
					}
				}
				if err := o.Close(); err != nil || ManagedRegistrationProof() != "{}" ||
					!registrationAttemptMatches(opts.StateDirectory, expected, true) {
					t.Fatal("closed owner left proof or lost its attempt")
				}
			}
		})
	}
}

func TestInterruptedSetupDistinguishesDenialAndStorage(t *testing.T) {
	for _, owner := range []string{"local", "managed"} {
		for _, scenario := range []string{"denied", "write_failed", "transient", "lost_then_denied"} {
			t.Run(owner+"/"+scenario, func(t *testing.T) {
				opts := registrationOptions(t, owner)
				if scenario != "write_failed" && scenario != "lost_then_denied" {
					loseSetupResponse(t, opts)
				} else {
					// Provision the SDK keys on the test thread, before the worker.
					warm := localTestOutbound(t, opts, func(sdk embed.Options) (peerClient, error) {
						writeManagedTestKeys(t, opts.StateDirectory)
						return &managedTestPeer{start: func(context.Context) error { return context.DeadlineExceeded }}, nil
					})
					if !errors.Is(warm.Start(adapter.StartStateStarted), context.DeadlineExceeded) || warm.Close() != nil {
						t.Fatal("offline preparation failed")
					}
				}
				value, err := NewDeferredOutbound(localTestContext(), nil, logger.NOP(), "overlay", opts)
				if err != nil {
					t.Fatal(err)
				}
				d := value.(*Deferred)
				defer d.Close()
				var attempts, setupRequests atomic.Int32
				build := func(sdk embed.Options) (peerClient, error) {
					return &managedTestPeer{start: func(context.Context) error {
						n := attempts.Add(1)
						if scenario == "write_failed" {
							if sdk.BeforeSetupRequest == nil || sdk.SetupKey == "" ||
								os.Mkdir(filepath.Join(opts.StateDirectory, registrationAttemptName), 0700) != nil ||
								sdk.BeforeSetupRequest() == nil {
								t.Error("unwritable admission allowed a request")
							}
							return status.Error(codes.InvalidArgument, "admission failed")
						}
						if scenario == "lost_then_denied" && n == 1 {
							// The first RPC lost its response. The SDK's outer
							// login retry now sees a local setup refusal.
							if sdk.SetupKey == "" || sdk.BeforeSetupRequest == nil || sdk.BeforeSetupRequest() != nil {
								t.Error("initial owner could not admit the setup request")
								return status.Error(codes.InvalidArgument, "admission failed")
							}
							setupRequests.Add(1)
							if sdk.BeforeSetupRequest() == nil {
								setupRequests.Add(1)
							}
							return status.Error(codes.InvalidArgument, "setup requires identity recovery")
						}
						if sdk.BeforeSetupRequest != nil || sdk.SetupKey != "" {
							t.Error("retry attempted to reuse a grant")
						}
						if scenario == "transient" && n == 1 {
							return status.Error(codes.Unavailable, "offline")
						}
						return status.Error(codes.InvalidArgument, "not enrolled")
					}}, nil
				}
				d.current.newClient = build
				factory := d.makePeer
				d.makePeer = func() (*Outbound, error) {
					o, err := factory()
					if err == nil {
						o.newClient = build
					}
					return o, err
				}
				if err := d.Start(adapter.StartStateStarted); err != nil {
					t.Fatal(err)
				}
				want, count := "enrollment_unconfirmed", int32(1)
				if scenario == "write_failed" {
					want = "identity_unavailable"
				}
				if scenario == "transient" || scenario == "lost_then_denied" {
					count++
				}
				select {
				case <-d.done:
					if scenario == "lost_then_denied" && setupRequests.Load() != 1 {
						t.Fatal("expected exactly one setup request before keyless recovery")
					}
					state := d.state.Load().(moduleState)
					if state.Phase != "NeedsAction" || state.Reason != want || attempts.Load() != count ||
						state.Retry.Attempt != int(count-1) || ManagedRegistrationProof() != "{}" {
						t.Fatal("failed enrollment was misclassified or repeated")
					}
				case <-time.After(6 * time.Second):
					t.Fatal("recovery did not terminate after definitive denial")
				}
			})
		}
	}
}
