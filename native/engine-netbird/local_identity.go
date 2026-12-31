// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

var errLocalIdentity = errors.New("local netbird identity unavailable")

const localManifestName = "syn443-local-identity.json"

// Match the Android projector exactly. Neither the network mode nor the grant
// is part of the stable peer identity. A managed namespace can never match.
func validLocalOptions(tag string, opts OutboundOptions) bool {
	if opts.LocalNamespace == "" {
		return opts.LocalIdentityEvidence == "" && opts.LocalRecoveryEvidence == "" && opts.LocalPeerService == ""
	}
	if opts.LocalPeerService != "" {
		if _, ok := localServiceEndpoint(opts.LocalPeerService); !ok {
			return false
		}
	}
	if opts.ManagedNamespace != "" || opts.CredentialPending || opts.RecoverExisting ||
		opts.HoldForPath || opts.HoldIdentityEvidence != "" || tag == "" || opts.Hostname == "" ||
		strings.ContainsRune(tag+opts.Hostname+opts.ManagementURL, 0) {
		return false
	}
	sum := sha256.Sum256([]byte("local-v1\x00" + opts.ManagementURL + "\x00" + opts.Hostname + "\x00" + tag))
	key := hex.EncodeToString(sum[:])
	dir := opts.StateDirectory
	if opts.LocalNamespace != "netbird/"+key || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir ||
		filepath.Base(dir) != key || filepath.Base(filepath.Dir(dir)) != "netbird" {
		return false
	}
	if recovery := opts.LocalRecoveryEvidence; recovery != "" {
		return opts.SetupKey == "" && opts.LocalIdentityEvidence == "" && len(recovery) == 43 && managedDigest(recovery)
	}
	if opts.LocalIdentityEvidence != "" {
		return opts.SetupKey == "" && managedDigest(opts.LocalIdentityEvidence)
	}
	return opts.SetupKey != "" && strings.TrimSpace(opts.SetupKey) == opts.SetupKey
}

// Before MkdirAll, chmod or opening the lock, reject aliases of another peer.
// The Android app-storage root itself may be a system alias.
func validLocalStorage(opts OutboundOptions) bool {
	dir := opts.StateDirectory
	parent := filepath.Dir(dir)
	root, err := os.Stat(filepath.Dir(parent))
	if err != nil || !root.IsDir() {
		return false
	}
	for _, path := range []string{parent, dir} {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			return opts.LocalIdentityEvidence == "" && opts.LocalRecoveryEvidence == ""
		}
		if err != nil || !info.IsDir() {
			return false
		}
	}
	for _, name := range []string{"identity.lock", "config.json", "state.json", sharedRetryFile, directRetryFile, vlessRetryFile, localManifestName, registrationAttemptName} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if opts.LocalRecoveryEvidence != "" && (name == localManifestName || name == "config.json") && err != nil {
			return false
		}
		if !os.IsNotExist(err) && (err != nil || !info.Mode().IsRegular()) {
			return false
		}
	}
	for _, name := range []string{managedManifestName, managedStartName} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

// The private directory lock covers every transition. Keys are sealed before
// SDK Start. A separate attempt record prevents a second setup request.
// Only successful authenticated Start sets Registered.
type localManifest struct {
	Version    int    `json:"version"`
	Namespace  string `json:"localNamespace"`
	Evidence   string `json:"identityEvidence"`
	Registered bool   `json:"registered"`
}

func readLocalManifest(dir string) (localManifest, error) {
	data, err := readPrivateFile(filepath.Join(dir, localManifestName), 1024, false)
	if err != nil {
		return localManifest{}, err
	}
	var m localManifest
	if json.Unmarshal(data, &m) != nil || m.Version != 1 || (m.Registered || m.Evidence != "") && !managedDigest(m.Evidence) {
		return localManifest{}, errLocalIdentity
	}
	wire, err := json.Marshal(m)
	if err != nil || !bytes.Equal(wire, data) {
		return localManifest{}, errLocalIdentity
	}
	return m, nil
}

func (m localManifest) save(dir string) error {
	wire, err := json.Marshal(m)
	if err != nil {
		return errLocalIdentity
	}
	f, err := os.CreateTemp(dir, ".local-identity-*")
	if err != nil {
		return errLocalIdentity
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(wire); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil || os.Rename(f.Name(), filepath.Join(dir, localManifestName)) != nil ||
		syncManagedDirectory(dir) != nil {
		return errLocalIdentity
	}
	if actual, err := readLocalManifest(dir); err != nil || actual != m {
		return errLocalIdentity
	}
	return nil
}

type localIdentity struct {
	dir       string
	manifest  localManifest
	expected  string
	attempted bool
}

func prepareLocalIdentity(opts OutboundOptions) (*localIdentity, error) {
	dir, namespace := opts.StateDirectory, opts.LocalNamespace
	if !validLocalStorage(opts) {
		return nil, errLocalIdentity
	}
	m, err := readLocalManifest(dir)
	if os.IsNotExist(err) && opts.LocalIdentityEvidence == "" && opts.LocalRecoveryEvidence == "" {
		// Never adopt SDK state from an unowned or damaged directory.
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, errLocalIdentity
		}
		for _, entry := range entries {
			if entry.Name() != "identity.lock" && entry.Name() != sharedRetryFile {
				return nil, errLocalIdentity
			}
		}
		m = localManifest{Version: 1, Namespace: namespace}
		if m.save(dir) != nil || syncManagedDirectory(filepath.Dir(dir)) != nil {
			return nil, errLocalIdentity
		}
	} else if err != nil || m.Namespace != namespace {
		return nil, errLocalIdentity
	}
	if opts.LocalIdentityEvidence != "" && (!m.Registered || m.Evidence != opts.LocalIdentityEvidence) {
		return nil, errLocalIdentity
	}
	// Reuse the SDK file validator, scoped with the distinct local namespace.
	evidence, err := managedConfigEvidence(dir, namespace, false)
	if err != nil && (!os.IsNotExist(err) || m.Evidence != "") || m.Evidence != "" && evidence != m.Evidence {
		return nil, errLocalIdentity
	}
	attempted, err := readRegistrationAttempt(dir, m.Evidence)
	if err != nil {
		return nil, errLocalIdentity
	}
	// The caller can identify a previous dispatch, never authorize a new one.
	// Older registered peers may predate the separate attempt record.
	if recovery := opts.LocalRecoveryEvidence; recovery != "" && (m.Evidence != recovery || !attempted && !m.Registered) {
		return nil, errLocalIdentity
	}
	return &localIdentity{dir: dir, manifest: m, expected: evidence, attempted: attempted}, nil
}

func (id *localIdentity) seal(registered bool) error {
	actual, err := readLocalManifest(id.dir)
	if err != nil || actual != id.manifest || !validLocalStorage(OutboundOptions{StateDirectory: id.dir}) ||
		!registrationAttemptMatches(id.dir, actual.Evidence, id.attempted) {
		return errLocalIdentity
	}
	evidence, err := managedConfigEvidence(id.dir, actual.Namespace, true)
	if err != nil || id.expected != "" && evidence != id.expected || syncManagedDirectory(id.dir) != nil {
		return errLocalIdentity
	}
	actual.Evidence = evidence
	actual.Registered = actual.Registered || registered
	if actual != id.manifest && actual.save(id.dir) != nil {
		return errLocalIdentity
	}
	id.expected, id.manifest = evidence, actual
	return nil
}

// Check the durable files again after the SDK snapshot. An interrupted or
// damaged write cannot authorize Android to discard the only grant.
func localRegistrationCurrent(opts OutboundOptions, evidence string) bool {
	if !validLocalStorage(opts) {
		return false
	}
	m, err := readLocalManifest(opts.StateDirectory)
	if err != nil || !m.Registered || m.Namespace != opts.LocalNamespace || m.Evidence != evidence {
		return false
	}
	if _, err = readRegistrationAttempt(opts.StateDirectory, m.Evidence); err != nil {
		return false
	}
	actual, err := managedConfigEvidence(opts.StateDirectory, opts.LocalNamespace, false)
	return err == nil && actual == evidence
}
