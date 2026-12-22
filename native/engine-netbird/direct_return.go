// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"crypto/x509"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"time"
)

// ValidDirectReturnTarget mirrors the signed direct_return_ipv4 contract.
// The caller must also bind this exact pair to its current policy and network.
func ValidDirectReturnTarget(origin, address string) bool {
	return validDirectReturnOrigin(origin) && publicReturnIPv4(address)
}

func publicReturnIPv4(address string) bool {
	if len(address) < 7 || len(address) > 15 {
		return false
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	b := ip.As4()
	return b[0] != 0 && b[0] < 224 &&
		!(b[0] == 100 && b[1] >= 64 && b[1] <= 127) &&
		!(b[0] == 192 && b[1] == 0 && (b[2] == 0 || b[2] == 2)) &&
		!(b[0] == 198 && (b[1] == 18 || b[1] == 19 || b[1] == 51 && b[2] == 100)) &&
		!(b[0] == 203 && b[1] == 0 && b[2] == 113)
}

// DirectReturnRemoteMatches validates the connected peer, not a host name
// supplied by the caller. Go may store an IPv4 TCP peer in a 16-byte net.IP.
func DirectReturnRemoteMatches(remote net.Addr, address string) bool {
	tcp, ok := remote.(*net.TCPAddr)
	return ok && tcp != nil && tcp.Zone == "" && tcp.Port == 443 && publicReturnIPv4(address) &&
		tcp.IP.To4() != nil && tcp.IP.String() == address
}

// This adapter can only hand over the one supplied socket. The DNS name
// identifies the TLS authority and must never reach an OS dialer.
type returnSocket struct {
	conn    *managementProbeConn
	target  string
	address string
	live    func() bool
	taken   atomic.Bool
}

func (s *returnSocket) DialContext(ctx context.Context, network, target string) (net.Conn, error) {
	if ctx.Err() != nil || network != "tcp" || target != s.target || !s.taken.CompareAndSwap(false, true) ||
		!DirectReturnRemoteMatches(s.conn.RemoteAddr(), s.address) || !s.live() {
		return nil, net.ErrClosed
	}
	return s.conn, nil
}

// DirectReturnReadiness is opaque and single-use. A copy has no authority.
type DirectReturnReadiness struct{ _ byte }

func (DirectReturnReadiness) String() string   { return "DirectReturnReadiness([redacted])" }
func (DirectReturnReadiness) GoString() string { return "DirectReturnReadiness([redacted])" }

type returnOwner struct {
	peer      *Outbound
	identity  controlIdentity
	epoch     uint64
	underlay  *trackedUnderlay
	transport context.Context
	detour    string
}

// Called with d.mu held. Never wait for SDK work or consult the outbound
// manager under the lifecycle locks.
func (d *Deferred) returnOwnerLocked(namespace, origin string) returnOwner {
	o := d.current
	if d.options.HoldForPath {
		identity := d.heldPathLocked(namespace, origin, d.options.Detour)
		if identity.namespace == "" {
			return returnOwner{}
		}
		// No SDK transport exists during a hold. InterfaceUpdated revokes
		// the in-flight probe and retires its epoch under this same lock.
		return returnOwner{peer: o, identity: identity, epoch: d.reportEpoch, detour: d.options.Detour}
	}
	if o == nil || d.ctx == nil || d.ctx.Err() != nil || d.reportUpdates != 0 ||
		d.options.HoldIdentityEvidence != "" || d.options.ConnectionMode != "vless" || d.options.ManagedNamespace != namespace ||
		d.options.ManagementURL != origin || d.options.Detour == "" ||
		d.options.SetupKey != "" || d.options.CredentialPending || d.options.RecoverExisting ||
		!o.mu.TryRLock() {
		return returnOwner{}
	}
	defer o.mu.RUnlock()
	opts := o.options
	client := reflect.ValueOf(o.client)
	u := o.underlay
	if opts.HoldForPath || opts.HoldIdentityEvidence != "" || o.closed || !o.ready || client.Kind() != reflect.Pointer || client.IsNil() ||
		opts.ConnectionMode != "vless" || opts.Detour != d.options.Detour || opts.ManagementURL != origin ||
		opts.ManagedNamespace != namespace || opts.StateDirectory != d.options.StateDirectory ||
		validateManagedPath(opts.StateDirectory, namespace) != nil ||
		opts.SetupKey != "" || opts.CredentialPending || opts.RecoverExisting || !managedDigest(o.identityEvidence) ||
		u == nil || !u.mu.TryLock() {
		return returnOwner{}
	}
	defer u.mu.Unlock()
	dialer, ok := u.dialer.(vlessGroupDialer)
	if !ok || dialer.tag != opts.Detour || u.closed || u.epoch == nil || u.epoch.Err() != nil {
		return returnOwner{}
	}
	return returnOwner{peer: o, identity: controlIdentity{namespace, o.identityEvidence, client},
		epoch: d.reportEpoch, underlay: u, transport: u.epoch, detour: opts.Detour}
}

type directReturnSample struct {
	ticket          *DirectReturnReadiness
	owner           returnOwner
	origin, address string
	selected        string
	leaf            reflect.Value
	sampled         time.Time
	revoked         <-chan struct{}
	consuming       bool // guarded by Deferred.mu
}

func (*directReturnSample) String() string   { return "DirectReturnSample([redacted])" }
func (*directReturnSample) GoString() string { return "DirectReturnSample([redacted])" }

func (p *directReturnSample) sameLeaf() bool {
	tag, leaf := managementLeaf(p.owner.peer.manager, p.owner.detour)
	return tag != "" && tag == p.selected && reflect.ValueOf(leaf) == p.leaf
}

func (p *directReturnSample) liveLocked(d *Deferred) bool {
	select {
	case <-p.revoked:
		return false
	default:
	}
	age := time.Since(p.sampled)
	return age >= 0 && age < 30*time.Second && d.returnOwnerLocked(p.owner.identity.namespace, p.origin) == p.owner
}

// ProbeDirectReturn takes ownership of connected, even on rejection. It
// verifies management only. It cannot start a peer or change its underlay.
func (d *Deferred) ProbeDirectReturn(ctx context.Context, namespace, origin, address string, connected net.Conn) *DirectReturnReadiness {
	return d.probeDirectReturn(ctx, namespace, origin, address, connected, nil, &controlProbeSlot)
}

func (d *Deferred) probeDirectReturn(parent context.Context, namespace, origin, address string, connected net.Conn,
	roots *x509.CertPool, slot *atomic.Bool) *DirectReturnReadiness {
	if connected == nil || reflect.ValueOf(connected).Kind() == reflect.Pointer && reflect.ValueOf(connected).IsNil() {
		return nil
	}
	socket := &managementProbeConn{Conn: connected}
	defer socket.Close()
	if d == nil || parent == nil || parent.Err() != nil || !ValidDirectReturnTarget(origin, address) ||
		!DirectReturnRemoteMatches(socket.RemoteAddr(), address) || !d.mu.TryLock() {
		return nil
	}
	if d.probeCancel != nil {
		d.mu.Unlock()
		return nil
	}
	d.controlReady, d.returnReady = nil, nil
	owner := d.returnOwnerLocked(namespace, origin)
	if owner.peer == nil {
		d.mu.Unlock()
		return nil
	}
	started := time.Now()
	ctx, cancel := context.WithDeadline(parent, started.Add(managementProbeTimeout))
	d.probeCancel = cancel
	d.mu.Unlock()
	stopPeer := context.AfterFunc(d.ctx, cancel)
	if owner.transport != nil {
		defer context.AfterFunc(owner.transport, cancel)()
	}
	defer func() {
		stopPeer()
		cancel()
		d.mu.Lock()
		d.probeCancel = nil
		d.mu.Unlock()
	}()
	selected, leaf := managementLeaf(owner.peer.manager, owner.detour)
	if leaf == nil || ctx.Err() != nil || !d.reportEpochReady(owner.peer, owner.epoch) {
		return nil
	}
	p := &directReturnSample{owner: owner, origin: origin, address: address, sampled: started,
		revoked: parent.Done(), selected: selected, leaf: reflect.ValueOf(leaf)}
	dial := &returnSocket{conn: socket, target: strings.TrimPrefix(origin, "https://") + ":443", address: address,
		live: func() bool {
			if ctx.Err() != nil || !p.sameLeaf() || !d.mu.TryRLock() {
				return false
			}
			defer d.mu.RUnlock()
			return ctx.Err() == nil && p.liveLocked(d)
		}}
	if !probeManagementBounded(ctx, origin, dial, roots, slot) || socket.Close() != nil || !p.sameLeaf() {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if ctx.Err() != nil || !p.liveLocked(d) {
		return nil
	}
	p.ticket = &DirectReturnReadiness{}
	d.returnReady = p
	return p.ticket
}

// ConsumeDirectReturn spends the original handle even on mismatch. A new
// probe or network update can supersede it during the unlocked graph lookup.
func (d *Deferred) ConsumeDirectReturn(ticket *DirectReturnReadiness, namespace, origin, address string) bool {
	if d == nil || ticket == nil {
		return false
	}
	d.mu.Lock()
	p := d.returnReady
	if p == nil || p.ticket != ticket || p.consuming {
		d.mu.Unlock()
		return false
	}
	if !p.liveLocked(d) {
		d.returnReady = nil
		d.mu.Unlock()
		return false
	}
	p.consuming = true
	d.mu.Unlock()
	valid := p.owner.identity.namespace == namespace && p.origin == origin && p.address == address && p.sameLeaf()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.returnReady != p {
		return false
	}
	d.returnReady = nil
	return valid && p.liveLocked(d)
}
