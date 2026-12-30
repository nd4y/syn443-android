// SPDX-License-Identifier: GPL-3.0-or-later
//go:build unix

package netbird

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
