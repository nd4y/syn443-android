// SPDX-License-Identifier: GPL-3.0-or-later
//go:build unix

package netbird

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"
)

// Both owners use the same disk format, but only their own manifest and
// successful Start may admit a confirmed keyless handoff.
type registrationDisk struct {
	dir, manifest, evidence string
	refusal                 error
	open                    func(confirmed bool) error
	seal, mark, finish      func() error
	state                   func() (evidence string, attempted, started bool)
}

func newRegistrationDisk(t *testing.T, owner string) *registrationDisk {
	t.Helper()
	d := new(registrationDisk)
	if owner == "local" {
		opts := localTestOptions(t)
		d.dir, d.manifest, d.refusal = opts.StateDirectory, localManifestName, errLocalIdentity
		if err := os.MkdirAll(d.dir, 0700); err != nil {
			t.Fatal(err)
		}
		var id *localIdentity
		d.open = func(confirmed bool) error {
			request := opts
			if confirmed {
				request.SetupKey, request.LocalIdentityEvidence = "", d.evidence
			}
			current, err := prepareLocalIdentity(request)
			if err == nil {
				id = current
			}
			return err
		}
		d.seal = func() error { return id.seal(false) }
		d.mark = func() error { return id.markAttempt() }
		d.finish = func() error { return id.seal(true) }
		d.state = func() (string, bool, bool) { return id.expected, id.attempted, id.manifest.Registered }
	} else {
		dir, namespace := managedTestDirectory(t)
		d.dir, d.manifest, d.refusal = dir, managedManifestName, errManagedIdentity
		var id *managedIdentity
		d.open = func(bool) error {
			current, err := prepareManagedIdentity(dir, namespace)
			if err == nil {
				id = current
			}
			return err
		}
		d.seal = func() error { _, err := id.seal(); return err }
		d.mark = func() error { return id.markAttempt() }
		d.finish = func() error { return id.completeStart() }
		d.state = func() (string, bool, bool) { return id.expected, id.attempted, id.started }
	}
	release, err := acquireIdentity(d.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	if err := d.open(false); err != nil {
		t.Fatal(err)
	}
	writeManagedTestKeys(t, d.dir)
	if !errors.Is(d.mark(), d.refusal) || d.seal() != nil {
		t.Fatal("only a sealed owner may reserve a setup request")
	}
	d.evidence, _, _ = d.state()
	if !managedDigest(d.evidence) {
		t.Fatal("missing sealed identity")
	}
	return d
}

func (d *registrationDisk) expect(t *testing.T, attempted, started bool) {
	t.Helper()
	evidence, actualAttempt, actualStart := d.state()
	if evidence != d.evidence || actualAttempt != attempted || actualStart != started {
		t.Fatal("unexpected registration state or changed identity")
	}
}

func TestRegistrationAttemptLifecycle(t *testing.T) {
	for _, owner := range []string{"local", "managed"} {
		t.Run(owner, func(t *testing.T) {
			d := newRegistrationDisk(t, owner)
			d.expect(t, false, false)
			if err := d.mark(); err != nil {
				t.Fatal(err)
			}
			d.expect(t, true, false)
			path := filepath.Join(d.dir, "syn443-registration-attempt-v1")
			record, err := os.ReadFile(path)
			info, statErr := os.Lstat(path)
			if err != nil || string(record) != "attempt-v1:"+d.evidence || statErr != nil ||
				info.Mode() != 0600 || !identityFileOwned(info) {
				t.Fatal("attempt record format or ownership changed")
			}
			manifest := filepath.Join(d.dir, d.manifest)
			first, err := os.Lstat(manifest)
			if err != nil || !errors.Is(d.mark(), d.refusal) || d.open(false) != nil {
				t.Fatal("second dispatch or missing durable attempt")
			}
			d.expect(t, true, false)
			if owner == "local" && !errors.Is(d.open(true), d.refusal) {
				t.Fatal("an attempt alone authorized a local registration receipt")
			}
			if !errors.Is(d.mark(), d.refusal) || d.seal() != nil {
				t.Fatal("could not reopen the sealed identity")
			}
			if now, err := os.Lstat(manifest); err != nil || !os.SameFile(first, now) {
				t.Fatal("unchanged identity was replaced during recovery")
			}
			if d.finish() != nil || d.open(true) != nil {
				t.Fatal("recovery replayed a grant or failed to preserve the same keys")
			}
			d.expect(t, true, true)
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(info, after) || !errors.Is(d.mark(), d.refusal) {
				t.Fatal("registration rewrote the attempt or allowed a second request")
			}
		})
	}
}

func TestRegistrationAttemptCompatibility(t *testing.T) {
	for _, owner := range []string{"local", "managed"} {
		t.Run(owner, func(t *testing.T) {
			d := newRegistrationDisk(t, owner)
			if d.open(false) != nil || d.seal() != nil {
				t.Fatal("offline construction incorrectly spent the credential")
			}
			d.expect(t, false, false)
			// A legacy Start or a successful login with existing keys has no
			// first-dispatch record. Neither requires enrollment on restart.
			if d.finish() != nil || d.open(true) != nil || d.seal() != nil || d.finish() != nil {
				t.Fatal("legacy keyless registration was lost")
			}
			d.expect(t, false, true)
			if !errors.Is(d.mark(), d.refusal) {
				t.Fatal("already registered owner allowed a setup request")
			}
			if _, err := os.Lstat(filepath.Join(d.dir, registrationAttemptName)); !os.IsNotExist(err) {
				t.Fatal("keyless startup invented a setup attempt")
			}
		})
	}
}

func TestRegistrationAttemptRejectsDamagedRecord(t *testing.T) {
	for _, owner := range []string{"local", "managed"} {
		t.Run(owner, func(t *testing.T) {
			for _, kind := range []string{"empty", "prefix", "trailing", "foreign", "start", "permissions", "execute", "directory", "symlink", "hardlink", "removed"} {
				t.Run(kind, func(t *testing.T) {
					d := newRegistrationDisk(t, owner)
					if err := d.mark(); err != nil {
						t.Fatal(err)
					}
					path := filepath.Join(d.dir, registrationAttemptName)
					var err error
					switch kind {
					case "removed":
						err = os.Remove(path)
					case "permissions":
						err = os.Chmod(path, 0644)
					case "execute":
						err = os.Chmod(path, 0700)
					case "directory":
						if err = os.Remove(path); err == nil {
							err = os.Mkdir(path, 0700)
						}
					case "hardlink":
						err = os.Link(path, path+".alias")
					case "symlink":
						if err = os.Rename(path, path+".target"); err == nil {
							err = os.Symlink(path+".target", path)
						}
					default:
						value := map[string]string{
							"empty": "", "prefix": "attempt-v1:" + d.evidence[:42],
							"trailing": "attempt-v1:" + d.evidence + "\n",
							"foreign":  "attempt-v1:" + strings.Repeat("A", 43),
							"start":    d.evidence,
						}[kind]
						err = os.WriteFile(path, []byte(value), 0600)
					}
					if err != nil {
						t.Fatal(err)
					}
					if !errors.Is(d.finish(), d.refusal) || !errors.Is(d.seal(), d.refusal) || !errors.Is(d.mark(), d.refusal) {
						t.Fatal("modified attempt permitted Start, reseal or dispatch")
					}
					d.expect(t, true, false)
					// Only the live owner remembers a removed file. On disk an
					// absent file is indistinguishable from an older profile.
					if kind != "removed" && !errors.Is(d.open(false), d.refusal) {
						t.Fatal("reopened damaged record")
					}
				})
			}
		})
	}
}

func TestRegistrationAttemptRechecksIdentity(t *testing.T) {
	for _, owner := range []string{"local", "managed"} {
		t.Run(owner, func(t *testing.T) {
			for _, change := range []string{"keys", "manifest", "linked_keys", "linked_manifest", "preexisting", "attempt_as_start"} {
				t.Run(change, func(t *testing.T) {
					d := newRegistrationDisk(t, owner)
					path := filepath.Join(d.dir, registrationAttemptName)
					manifest := filepath.Join(d.dir, d.manifest)
					var err error
					switch change {
					case "keys":
						writeManagedTestKeys(t, d.dir)
					case "manifest":
						err = os.WriteFile(manifest, []byte("{}"), 0600)
					case "linked_keys":
						err = os.Link(filepath.Join(d.dir, "config.json"), path+".alias")
					case "linked_manifest":
						err = os.Link(manifest, path+".alias")
					case "preexisting":
						err = os.WriteFile(path, []byte("attempt-v1:"+d.evidence), 0600)
					case "attempt_as_start":
						err = os.WriteFile(filepath.Join(d.dir, managedStartName), []byte("attempt-v1:"+d.evidence), 0600)
					}
					if err != nil {
						t.Fatal(err)
					}
					if !errors.Is(d.mark(), d.refusal) || !errors.Is(d.finish(), d.refusal) {
						t.Fatal("stale owner dispatched or accepted a changed identity")
					}
					d.expect(t, false, false)
					if change == "preexisting" {
						if d.open(false) != nil || !errors.Is(d.mark(), d.refusal) {
							t.Fatal("existing attempt was overwritten or replayed")
						}
						d.expect(t, true, false)
					} else if _, err := os.Lstat(path); !os.IsNotExist(err) || !errors.Is(d.open(false), d.refusal) {
						t.Fatal("unexpected setup record or invalid ownership accepted on reopen")
					}
				})
			}
		})
	}
}

func TestLocalRecoveryEvidenceRequiresExclusiveBinding(t *testing.T) {
	base := localTestOptions(t)
	base.SetupKey = ""
	digest := strings.Repeat("A", 43)
	if err := json.Unmarshal([]byte(`{"local_recovery_evidence":"`+digest+`"}`), &base); err != nil ||
		base.LocalRecoveryEvidence != digest || !validLocalOptions("overlay", base) ||
		retryCheckpoint(base) != filepath.Join(base.StateDirectory, sharedRetryFile) {
		t.Fatal("recovery projection was lost or treated as a confirmed receipt")
	}
	for name, modify := range map[string]func(*OutboundOptions){
		"missing_namespace": func(o *OutboundOptions) { o.LocalNamespace = "" },
		"other_owner":       func(o *OutboundOptions) { o.Hostname = "other" },
		"other_path":        func(o *OutboundOptions) { o.StateDirectory += "0" },
		"setup":             func(o *OutboundOptions) { o.SetupKey = "synthetic" },
		"confirmed":         func(o *OutboundOptions) { o.LocalIdentityEvidence = digest },
		"managed":           func(o *OutboundOptions) { o.ManagedNamespace = "managed-netbird/" + digest },
		"pending":           func(o *OutboundOptions) { o.CredentialPending = true },
		"recover":           func(o *OutboundOptions) { o.RecoverExisting = true },
		"hold":              func(o *OutboundOptions) { o.HoldForPath = true },
		"hold_evidence":     func(o *OutboundOptions) { o.HoldIdentityEvidence = digest },
		"short":             func(o *OutboundOptions) { o.LocalRecoveryEvidence = digest[:42] },
		"padded":            func(o *OutboundOptions) { o.LocalRecoveryEvidence += "=" },
		"noncanonical":      func(o *OutboundOptions) { o.LocalRecoveryEvidence = digest[:42] + "B" },
		"alphabet":          func(o *OutboundOptions) { o.LocalRecoveryEvidence = "/" + digest[1:] },
	} {
		t.Run(name, func(t *testing.T) {
			opts := base
			modify(&opts)
			if _, err := NewOutbound(localTestContext(), nil, logger.NOP(), "overlay", opts); !errors.Is(err, errLocalIdentity) {
				t.Fatal("mixed or unbound recovery accepted")
			}
		})
	}
}

func TestLocalRecoveryEvidenceRequiresExistingOwner(t *testing.T) {
	for _, name := range []string{"missing_directory", "empty_directory", "missing_manifest", "missing_keys", "changed_keys",
		"foreign_receipt", "lost_attempt", "foreign_attempt", "damaged_legacy_attempt"} {
		t.Run(name, func(t *testing.T) {
			opts := localTestOptions(t)
			dir := opts.StateDirectory
			missing := ""
			other := strings.Repeat("A", 43)
			evidence := other
			var err error
			switch name {
			case "missing_directory":
				missing = filepath.Dir(dir)
			case "empty_directory":
				err = os.MkdirAll(dir, 0700)
				missing = filepath.Join(dir, localManifestName)
			case "damaged_legacy_attempt":
				owner, _, confirmed := localTestRegistration(t, opts)
				if err := owner.Close(); err != nil {
					t.Fatal(err)
				}
				evidence = confirmed
				err = os.WriteFile(filepath.Join(dir, registrationAttemptName), []byte("damaged"), 0600)
			default:
				evidence = loseSetupResponse(t, opts)
				switch name {
				case "missing_manifest":
					missing = filepath.Join(dir, localManifestName)
					err = os.Remove(missing)
				case "missing_keys":
					missing = filepath.Join(dir, "config.json")
					err = os.Remove(missing)
				case "changed_keys":
					writeManagedTestKeys(t, dir)
				case "foreign_receipt":
					evidence = other
				case "lost_attempt":
					missing = filepath.Join(dir, registrationAttemptName)
					err = os.Remove(missing)
				case "foreign_attempt":
					err = os.WriteFile(filepath.Join(dir, registrationAttemptName), []byte(registrationAttemptPrefix+other), 0600)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			opts.SetupKey, opts.LocalRecoveryEvidence = "", evidence
			refuse := func(embed.Options) (peerClient, error) {
				t.Error("invalid recovery reached the SDK")
				return nil, errLocalIdentity
			}
			o := localTestOutbound(t, opts, refuse)
			if !errors.Is(o.Start(adapter.StartStateStarted), errLocalIdentity) || o.Close() != nil || ManagedRegistrationProof() != "{}" {
				t.Fatal("invalid recovery did not fail closed")
			}
			value, err := NewDeferredOutbound(localTestContext(), nil, logger.NOP(), "overlay", opts)
			if err != nil {
				t.Fatal(err)
			}
			d := value.(*Deferred)
			defer d.Close()
			d.current.newClient = refuse
			if d.Start(adapter.StartStateStarted) != nil {
				t.Fatal("deferred recovery did not start")
			}
			select {
			case <-d.done:
				state := d.state.Load().(moduleState)
				if state.Phase != "NeedsAction" || state.Reason != "identity_unavailable" || state.Retry.Attempt != 0 {
					t.Fatal("invalid recovery was retried or misclassified")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("invalid recovery did not terminate")
			}
			if missing != "" {
				if _, err := os.Lstat(missing); !os.IsNotExist(err) {
					t.Fatal("recovery recreated missing state")
				}
			}
		})
	}
}

func TestLocalRecoveryEvidenceRestoresOnlyAfterLiveStart(t *testing.T) {
	for _, name := range []string{"interrupted", "legacy_registered"} {
		t.Run(name, func(t *testing.T) {
			opts := localTestOptions(t)
			legacy := name == "legacy_registered"
			var expected string
			if legacy {
				owner, _, evidence := localTestRegistration(t, opts)
				if owner.Close() != nil {
					t.Fatal("previous owner did not close")
				}
				expected = evidence
			} else {
				expected = loseSetupResponse(t, opts)
			}
			opts.SetupKey, opts.LocalRecoveryEvidence = "", expected
			for _, online := range []bool{false, true} {
				o := localTestOutbound(t, opts, func(sdk embed.Options) (peerClient, error) {
					if sdk.SetupKey != "" || sdk.JWTToken != "" || sdk.BeforeSetupRequest != nil ||
						sdk.ConfigPath != filepath.Join(opts.StateDirectory, "config.json") {
						t.Fatal("recovery attempted another enrollment or selected other storage")
					}
					peer := localTestPeer()
					peer.start = func(context.Context) error {
						if ManagedRegistrationProof() != "{}" {
							t.Fatal("disk state alone produced a live receipt")
						}
						if !online {
							return context.DeadlineExceeded
						}
						return nil
					}
					return peer, nil
				})
				err := o.Start(adapter.StartStateStarted)
				m, readErr := readLocalManifest(opts.StateDirectory)
				if readErr != nil || m.Registered != (legacy || online) || m.Evidence != expected ||
					!registrationAttemptMatches(opts.StateDirectory, expected, !legacy) || o.recoveringSetup.Load() != !legacy {
					t.Fatal("recovery changed owner, registration, or attempt history")
				}
				if !online {
					if !errors.Is(err, context.DeadlineExceeded) || ManagedRegistrationProof() != "{}" {
						t.Fatal("failed recovery produced a receipt")
					}
				} else {
					var proof localRegistrationProof
					if err != nil || json.Unmarshal([]byte(ManagedRegistrationProof()), &proof) != nil ||
						!proof.Keyless || proof.LocalNamespace != opts.LocalNamespace || proof.IdentityEvidence != expected {
						t.Fatal("live recovery did not confirm the original keyless owner")
					}
				}
				if o.Close() != nil || ManagedRegistrationProof() != "{}" {
					t.Fatal("closed recovery retained a receipt")
				}
			}
		})
	}
}

func TestLocalRecoveryEvidenceFencesMarkerLossDuringStart(t *testing.T) {
	opts := localTestOptions(t)
	expected := loseSetupResponse(t, opts)
	opts.SetupKey, opts.LocalRecoveryEvidence = "", expected
	o := localTestOutbound(t, opts, func(sdk embed.Options) (peerClient, error) {
		if sdk.SetupKey != "" || sdk.BeforeSetupRequest != nil {
			t.Fatal("recovery attempted enrollment")
		}
		peer := localTestPeer()
		peer.start = func(context.Context) error {
			return os.Remove(filepath.Join(opts.StateDirectory, registrationAttemptName))
		}
		return peer, nil
	})
	if !errors.Is(o.Start(adapter.StartStateStarted), errLocalIdentity) || !o.startRecordFailed.Load() || ManagedRegistrationProof() != "{}" {
		t.Fatal("a racing marker loss authorized a receipt")
	}
	m, err := readLocalManifest(opts.StateDirectory)
	if err != nil || m.Evidence != expected || m.Registered || !registrationAttemptMatches(opts.StateDirectory, expected, false) {
		t.Fatal("marker loss was repaired or promoted to registration")
	}
}
