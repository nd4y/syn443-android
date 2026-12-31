// SPDX-License-Identifier: GPL-3.0-or-later
// Compiled only by the isolated hosted test with a Go overlay.
package netbird

import (
	"context"
	"errors"
	"net/netip"
	"strings"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
)

// The first process must be terminated with a successful SDK login but
// before the outer Start has a chance to persist the result.
type hostedInterruptedClient struct {
	*embed.Client
	pause func(context.Context, *embed.Client)
}

func (c *hostedInterruptedClient) Start(ctx context.Context) error {
	if err := c.Client.Start(ctx); err != nil {
		return err
	}
	c.pause(ctx, c.Client)
	return errors.New("interruption did not occur at the requested boundary")
}

func HostedStartBeforeCommit(ctx context.Context, options OutboundOptions, pause func(context.Context, *embed.Client)) error {
	if options.ConnectionMode != "direct" || (options.ManagedNamespace == "") == (options.LocalNamespace == "") ||
		options.SetupKey == "" || pause == nil {
		return errors.New("not an interrupted registration fixture")
	}
	ctx = service.ContextWithDefaultRegistry(ctx)
	// Direct mode must never ask for a detour.
	service.MustRegister[adapter.OutboundManager](ctx, &struct{ adapter.OutboundManager }{})
	out, err := NewOutbound(ctx, nil, logger.NOP(), "mesh", options)
	if err != nil {
		return err
	}
	owner := out.(*Outbound)
	defer owner.Close()
	owner.newClient = func(sdk embed.Options) (peerClient, error) {
		if sdk.BeforeSetupRequest == nil || sdk.SetupKey == "" {
			return nil, errors.New("guarded first SDK startup required")
		}
		client, err := embed.New(sdk)
		if err != nil {
			return nil, err
		}
		return &hostedInterruptedClient{client, pause}, nil
	}
	return owner.Start(adapter.StartStateStarted)
}

// The recovery process uses the ordinary registry and the original embedded
// client. Prove a stale grant in the incoming plan did not reach that client.
func HostedRecoveryIsKeyless() bool {
	owner := activeOutbound()
	if owner == nil {
		return false
	}
	owner.mu.RLock()
	sdk, ok := owner.client.(*embed.Client)
	current := owner.ready && !owner.closed && owner.options.SetupKey != "" && owner.recoveringSetup.Load()
	owner.mu.RUnlock()
	return current && ok && sdk.HostedNoSetupMaterial() && activeOutbound() == owner
}

// Read the SDK files independently of the live proof, including while the
// sender is stopped at the pre-commit barrier. Never initialize missing state.
func HostedLocalOwnerMatches(directory, namespace, evidence string, registered bool) bool {
	if !managedDigest(evidence) || !validLocalStorage(OutboundOptions{StateDirectory: directory, LocalRecoveryEvidence: evidence}) {
		return false
	}
	m, err := readLocalManifest(directory)
	if err != nil || m.Namespace != namespace || m.Evidence != evidence || m.Registered != registered ||
		!registrationAttemptMatches(directory, evidence, true) {
		return false
	}
	actual, err := managedConfigEvidence(directory, namespace, false)
	return err == nil && actual == evidence
}

// Recovery of a local import has no grant even at the controller boundary.
// Require the live sender's own address, independent of the remote roster.
func HostedLocalRecoveryIsKeyless(namespace, evidence string, sender netip.Addr) bool {
	owner := activeOutbound()
	if owner == nil || !sender.Is4() || !sender.IsGlobalUnicast() {
		return false
	}
	owner.mu.RLock()
	sdk, ok := owner.client.(*embed.Client)
	opts := owner.options
	current := owner.ready && !owner.closed && owner.localKeyless && owner.identityEvidence == evidence &&
		owner.recoveringSetup.Load() && !owner.setupAdmitted.Load() && opts.SetupKey == "" && opts.ManagedNamespace == "" &&
		opts.LocalNamespace == namespace && opts.LocalRecoveryEvidence == evidence && opts.LocalIdentityEvidence == ""
	owner.mu.RUnlock()
	if !current || !ok || !sdk.HostedNoSetupMaterial() {
		return false
	}
	snapshot := sdk.ConnectionSnapshot()
	host, _, _ := strings.Cut(snapshot.IP, "/")
	ip, err := netip.ParseAddr(host)
	return err == nil && ip == sender && snapshot.ManagementConnected && snapshot.SignalConnected && activeOutbound() == owner
}
