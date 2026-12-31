// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	netbird "io.syn443/engine-netbird"
)

// This root runs in its own scratch container, independently of the managed
// interruption, the direct bridge and the emergency latency measurement.
func TestHostedNetBirdLocalRegistrationInterruption(t *testing.T) {
	runHostedRegistrationInterruption(t, true)
}

func interruptedLocalNamespace() string {
	digest := sha256.Sum256([]byte("local-v1\x00" + hostedServerURL + "\x00hosted-peer-a\x00mesh"))
	return "netbird/" + hex.EncodeToString(digest[:])
}

func pendingHostedLocalOwner(t *testing.T, directory, namespace string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(directory, "syn443-registration-attempt-v1"))
	if err != nil || len(raw) != 54 {
		t.Fatal("missing local setup attempt")
	}
	evidence, ok := strings.CutPrefix(string(raw), "attempt-v1:")
	if !ok || !netbird.HostedLocalOwnerMatches(directory, namespace, evidence, false) {
		t.Fatal("local owner was not interrupted before registration commit")
	}
	requireHostedSetupAttempt(t, directory, evidence)
	return evidence
}

func recoverInterruptedLocalOwner(t *testing.T, ctx context.Context, root string, owner *directLocalOwner,
	ready hostedPeerReady, sender netip.Addr, db *sql.DB, assigned interruptedAssignments) {
	t.Helper()
	endpoint := ready.Endpoints[0]
	if _, err := os.Lstat(filepath.Join(root, "sender.key")); !os.IsNotExist(err) || netbird.ManagedRegistrationProof() != "{}" {
		t.Fatal("interrupted sender retained setup material or a live receipt")
	}
	sameAssignments := func(t *testing.T) {
		t.Helper()
		hostedUntil(t, ctx, "provider assignments or setup usage changed", func() bool {
			after, ok := readInterruptedAssignments(ctx, db, sender, endpoint.Addr())
			return ok && after == assigned
		})
	}
	sameAssignments(t)

	// The IP-only bootstrap has no reason to query the physical resolver.
	// Observe both the SDK and the box through the same bounded DNS fixture.
	peerDNS := newHostedPeerDNS(t, ready.Name)
	recovered, platform := hostedLocalRouter(t, owner, endpoint.Addr(), peerDNS)
	mesh, ok := recovered.box.Outbound().Outbound("mesh")
	if !ok {
		t.Fatal("missing recovery outbound")
	}
	connected := func() bool {
		return hostedPeerAssignment(endpoint.Addr(), "direct", "", false, ready.Name) &&
			netbird.HostedLocalRecoveryIsKeyless(owner.namespace, owner.evidence, sender)
	}
	committed := func() bool {
		return netbird.HostedLocalOwnerMatches(owner.directory, owner.namespace, owner.evidence, true)
	}
	if !t.Run("same_peer_keyless_recovery", func(t *testing.T) {
		hostedUntil(t, ctx, "existing peer did not reconnect without setup", connected)
		owner.confirm(t, ctx, true)
		if !committed() || peerDNS.controls.Load() != 0 || peerDNS.unexpected.Load() != 0 {
			t.Fatal("local recovery did not commit the original owner using IP-only bootstrap")
		}
		sameAssignments(t)
	}) {
		return
	}
	requireNoDeliveries := func(t *testing.T) {
		t.Helper()
		for _, name := range []string{"endpoint.1.deliveries", "endpoint.2.deliveries", "endpoint.3.deliveries",
			"endpoint.4.deliveries", "endpoint.5.deliveries"} {
			if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
				t.Fatal("unexpected delivery before the local challenges")
			}
		}
	}
	var resolved netip.Addr
	if !t.Run("local_peer_dns", func(t *testing.T) {
		if _, found := recovered.dnsRouter.LookupReverseMapping(endpoint.Addr()); found || !connected() {
			t.Fatal("local peer address was not cold before DNS")
		}
		hostedLocalRouterProbe(t, ctx, recovered, endpoint.Addr(), false, false)
		hostedLocalRouterProbe(t, ctx, recovered, endpoint.Addr(), true, false)
		hostedLocalRouted(t, recovered, platform, false)
		requireNoDeliveries(t)

		resolved = peerDNS.verifyForPath(t, ctx, recovered.routes.ctx, endpoint.Addr(), "direct", "", false)
		name, found := recovered.dnsRouter.LookupReverseMapping(resolved)
		if resolved != endpoint.Addr() || !found || name != ready.Name || !connected() {
			t.Fatal("local DNS no longer identified the connected peer")
		}
	}) {
		return
	}
	delivered := func() bool {
		_, err := os.Lstat(filepath.Join(root, "endpoint.2.deliveries"))
		return os.IsNotExist(err) && hostedDeliveryCount(root, 1) == 1 && hostedDeliveryCount(root, 3) == 1
	}
	routed := func() bool {
		return hostedDeliveryCount(root, 4) == 1 && hostedDeliveryCount(root, 5) == 1 && platform.sockets.Load() == 0
	}
	if !t.Run("local_peer_tcp_udp", func(t *testing.T) {
		requireNoDeliveries(t)
		if !connected() || !hostedProbe(ctx, mesh, netip.AddrPortFrom(resolved, endpoint.Port()), 1) ||
			hostedDeliveryCount(root, 1) != 1 {
			t.Fatal("keyless TCP delivery failed")
		}
		if !hostedUDPProbe(ctx, mesh, netip.AddrPortFrom(resolved, ready.UDP.Port())) {
			t.Fatal("keyless UDP delivery failed")
		}
		if !delivered() || !connected() {
			t.Fatal("unexpected final delivery count or path")
		}
		hostedLocalRouted(t, recovered, platform, false)
		hostedLocalRouterProbe(t, ctx, recovered, resolved, false, true)
		hostedLocalRouterProbe(t, ctx, recovered, resolved, true, true)
		hostedLocalRouted(t, recovered, platform, true)
		if !delivered() || !routed() || !connected() {
			t.Fatal("unexpected final delivery count or path")
		}
		owner.confirm(t, ctx, true)
	}) {
		return
	}
	t.Run("same_assignments_after_retirement", func(t *testing.T) {
		requireStoppedOverlay(t, recovered.Close)
		owner.retired(t)
		sameAssignments(t)
		if !committed() || !delivered() || !routed() || peerDNS.controls.Load() != 1 || peerDNS.unexpected.Load() != 0 {
			t.Fatal("retirement changed the original identity or delivery counts")
		}
	})
}
