// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"os"
	"path/filepath"
)

// This record only forbids a second setup request. It is not evidence that
// the provider accepted the first request, or that SDK Start succeeded.
const (
	registrationAttemptName   = "syn443-registration-attempt-v1"
	registrationAttemptPrefix = "attempt-v1:"
	registrationAttemptSize   = len(registrationAttemptPrefix) + 43
)

// Evidence is the sealed digest of the namespace and both SDK public keys.
// An unsealed owner cannot adopt a pending request, even with usable keys.
func readRegistrationAttempt(dir, evidence string) (bool, error) {
	path := filepath.Join(dir, registrationAttemptName)
	before, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil || !registrationFileSupported || !managedDigest(evidence) ||
		before.Mode() != 0600 || before.Size() != int64(registrationAttemptSize) || !identityFileOwned(before) {
		return false, errManagedIdentity
	}
	data, err := readPrivateFile(path, int64(registrationAttemptSize), false)
	after, statErr := os.Lstat(path)
	if err != nil || statErr != nil || !os.SameFile(before, after) ||
		after.Mode() != 0600 || !identityFileOwned(after) || string(data) != registrationAttemptPrefix+evidence {
		return false, errManagedIdentity
	}
	return true, nil
}

func registrationAttemptMatches(dir, evidence string, attempted bool) bool {
	actual, err := readRegistrationAttempt(dir, evidence)
	return err == nil && actual == attempted
}

// The identity.lock owner is the only writer. Publish the entire record
// with a synced rename so a concurrent controller cannot mistake a zero
// length or partially written file for permanent identity corruption.
// A crash before publication is retryable because the RPC has not run.
func writeRegistrationAttempt(dir, evidence string) error {
	if !registrationFileSupported || !managedDigest(evidence) ||
		!registrationAttemptMatches(dir, evidence, false) {
		return errManagedIdentity
	}
	record := []byte(registrationAttemptPrefix + evidence)
	if writeManagedFile(dir, registrationAttemptName, record) != nil ||
		!registrationAttemptMatches(dir, evidence, true) {
		return errManagedIdentity
	}
	return nil
}

func (id *localIdentity) markAttempt() error {
	if id == nil || id.attempted || id.manifest.Registered || !managedDigest(id.expected) ||
		id.manifest.Evidence != id.expected || id.seal(false) != nil ||
		writeRegistrationAttempt(id.dir, id.expected) != nil {
		return errLocalIdentity
	}
	id.attempted = true
	return nil
}

func (id *managedIdentity) markAttempt() error {
	if id == nil || id.attempted || id.started || id.checkSealed() != nil ||
		writeRegistrationAttempt(id.directory, id.expected) != nil {
		return errManagedIdentity
	}
	id.attempted = true
	return nil
}
