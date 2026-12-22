// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

// Capture the exact launch under the identity lock. The manifest alone is
// not a registration receipt: it is sealed before the first SDK Start.
type heldPeerBinding struct {
	namespace, directory, evidence, origin, detour string
}

func (opts OutboundOptions) heldBinding() heldPeerBinding {
	if !opts.HoldForPath || opts.ConnectionMode != "vless" || opts.DirectICESeconds != 0 ||
		opts.SetupKey != "" || opts.CredentialPending || opts.RecoverExisting {
		return heldPeerBinding{}
	}
	return heldPeerBinding{opts.ManagedNamespace, opts.StateDirectory, opts.HoldIdentityEvidence, opts.ManagementURL, opts.Detour}
}

func validHeldOptions(opts OutboundOptions) bool {
	b := opts.heldBinding()
	return b.detour != "" && len(b.detour) <= 64 && strings.TrimSpace(b.detour) == b.detour &&
		managedDigest(b.evidence) && validateManagedPath(b.directory, b.namespace) == nil &&
		validDirectReturnOrigin(b.origin)
}

// Both observations must have the same canonical HTTPS authority, with a
// DNS name for TLS and no explicit port. Parsing never invokes a resolver.
func validDirectReturnOrigin(origin string) bool {
	host, _, ok := managementProbeTarget(origin)
	if !ok || origin != "https://"+host || host != strings.ToLower(host) || strings.HasSuffix(host, ".localhost") {
		return false
	}
	dot := strings.LastIndexByte(host, '.')
	return dot > 0 && dot+1 < len(host) && host[dot+1] >= 'a' && host[dot+1] <= 'z'
}

func (d *Deferred) runHeldPeer() {
	d.mu.RLock()
	owner := d.current
	d.mu.RUnlock()
	if owner == nil {
		d.set("NeedsAction", "identity_unavailable", retryState{})
		return
	}
	defer func() { d.closeErr = owner.Close() }()
	if d.ctx.Err() != nil {
		return
	}
	if _, err := validatedVLESSDetour(owner.manager, owner.options.Detour); err != nil {
		d.set("NeedsAction", "capability_invalid", retryState{})
		return
	}
	if !owner.holdRegisteredIdentity() {
		d.set("NeedsAction", "identity_unavailable", retryState{})
		return
	}
	d.set("Configured", "awaiting_path", retryState{})
	<-d.ctx.Done()
}

// Unlike SDK startup, a hold may never create, repair, sync or reseal SDK
// state. Acquire the same exclusive lock before reading either private file.
func (o *Outbound) holdRegisteredIdentity() bool {
	b := o.options.heldBinding()
	if !validHeldOptions(o.options) || validateManagedDirectory(b.directory, b.namespace) != nil {
		return false
	}
	// acquireIdentity opens with O_CREATE. A dangling lock symlink must
	// not turn that into accidental creation of a missing SDK file.
	if info, err := os.Lstat(filepath.Join(b.directory, "identity.lock")); err != nil && !os.IsNotExist(err) || err == nil && !info.Mode().IsRegular() {
		return false
	}
	release, err := acquireIdentity(b.directory)
	if err != nil {
		return false
	}
	defer func() {
		if release != nil {
			release()
		}
	}()
	manifest, err := readManagedManifest(b.directory)
	if err != nil || !manifest.Initialized || manifest.Namespace != b.namespace || manifest.IdentityEvidence != b.evidence {
		return false
	}
	evidence, err := managedConfigEvidence(b.directory, b.namespace, false)
	if err != nil || evidence != b.evidence {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || o.ctx.Err() != nil || o.ready || o.client != nil || o.releaseIdentity != nil {
		return false
	}
	o.held, o.identityEvidence, o.releaseIdentity = &b, evidence, release
	release = nil // From here on Close releases the lock, including parent cancellation.
	return true
}

// Caller holds d.mu. Never wait for the owner, open files or consult the
// outbound manager here. A new hold of the same keys is a different owner.
func (d *Deferred) heldIdentityLocked(namespace string) (controlIdentity, bool) {
	owner := d.current
	if owner == nil || d.Outbound != owner || d.ctx == nil || d.ctx.Err() != nil || d.reportUpdates != 0 ||
		namespace == "" || namespace != d.options.ManagedNamespace || !owner.mu.TryRLock() {
		return controlIdentity{}, false
	}
	defer owner.mu.RUnlock()
	b := owner.held
	if b == nil || owner.closed || owner.ready || owner.client != nil || owner.underlay != nil || owner.releaseIdentity == nil ||
		*b != d.options.heldBinding() || *b != owner.options.heldBinding() ||
		owner.identityEvidence != b.evidence || !managedDigest(b.evidence) {
		return controlIdentity{}, false
	}
	return controlIdentity{namespace, b.evidence, reflect.ValueOf(owner)}, true
}
