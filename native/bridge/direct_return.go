// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"net"
	"os"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"golang.org/x/sys/unix"
	netbird "io.syn443/engine-netbird"
)

type directReturnPeer interface {
	adapter.Outbound
	ProbeDirectReturn(context.Context, string, string, string, net.Conn) *netbird.DirectReturnReadiness
	ConsumeDirectReturn(*netbird.DirectReturnReadiness, string, string, string) bool
}

// DirectReturnCheck can observe the current managed peer once. The caller must
// independently bind the signed permission and the physical network to the fd.
type DirectReturnCheck struct {
	binding *directReturnBinding
}

type directReturnBinding struct {
	state                        atomic.Int32
	ctx                          context.Context
	cancel                       context.CancelFunc
	runtime                      *Runtime
	routes                       *routeRunner
	owner                        *privateAdaptiveOwner
	routeEpoch, epoch            uint64
	lease                        *leaseGuard
	authority                    *leaseState
	created, deadline, modeUntil int64
	scope, mode, tag, namespace  string
	origin, address              string
	peer                         directReturnPeer
	observed                     *netbird.DirectReturnReadiness
}

func (*DirectReturnCheck) String() string   { return "DirectReturnCheck([redacted])" }
func (*DirectReturnCheck) GoString() string { return "DirectReturnCheck([redacted])" }

// NewDirectReturnCheck has no dialer. Only the JVM can supply a connected
// socket protected from the tunnel and bound to the confirmed underlay.
func (e *Runtime) NewDirectReturnCheck(tag, namespace, origin, address string, nativeEpoch int64, scope string, deadline int64) *DirectReturnCheck {
	if e == nil || e.adaptive == nil || e.routes == nil || e.routes.ctx == nil || e.routes.ctx.Err() != nil ||
		e.routes.lookup == nil || e.platform == nil || !privateManagedLease(e.platform.lease) ||
		!restrictedManagementTag.MatchString(tag) || !managedOverlayNamespace(namespace) ||
		nativeEpoch <= 0 || !privateScopeID.MatchString(scope) || !netbird.ValidDirectReturnTarget(origin, address) {
		return nil
	}
	lease := e.platform.lease
	authority := lease.state.Load()
	now := lease.clock()
	if now < 0 || deadline <= now || deadline-now > 30_000 || deadline > authority.deadline {
		return nil
	}
	routeEpoch := e.routes.ownerEpoch.Load()
	outbound, ok := e.routes.lookup(tag)
	peer, isPeer := outbound.(directReturnPeer)
	if !ok || !isPeer || reflect.ValueOf(peer).Kind() != reflect.Pointer || reflect.ValueOf(peer).IsNil() || peer.Tag() != tag {
		return nil
	}
	ctx, cancel := context.WithTimeout(e.routes.ctx, time.Duration(deadline-now)*time.Millisecond)
	owner := e.adaptive
	b := &directReturnBinding{
		ctx: ctx, cancel: cancel, runtime: e, routes: e.routes, owner: owner, routeEpoch: routeEpoch, epoch: uint64(nativeEpoch),
		lease: lease, authority: authority, created: now, deadline: deadline, scope: scope, tag: tag, namespace: namespace,
		origin: origin, address: address, peer: peer,
	}
	owner.mu.Lock()
	b.mode, b.modeUntil = owner.mode, owner.modeUntilBootMS
	valid := b.currentLocked()
	if valid {
		// Both directions use the same cancellation slot. A restored mode or
		// a renewed lease cannot revive a previous observation.
		owner.retireManagementLocked()
		owner.cancelManagement = cancel
		if prev := e.routes.management.Swap(&cancel); prev != nil {
			(*prev)()
		}
	}
	owner.mu.Unlock()
	if !valid || !b.live() {
		cancel()
		return nil
	}
	return &DirectReturnCheck{binding: b}
}

func (b *directReturnBinding) currentLocked() bool {
	o := b.owner
	switch b.mode {
	case "CELLULAR", "WIFI":
	case "HOME_WIFI":
		if b.modeUntil <= 0 {
			return false
		}
	default:
		return false
	}
	if o.epoch != b.epoch || o.scope != b.scope || o.mode != b.mode || o.modeUntilBootMS != b.modeUntil ||
		b.modeUntil != 0 && b.deadline > b.modeUntil || !o.currentLocked() || o.hub.pool.lease != b.lease ||
		o.hub.pool.modeUntilBootMS.Load() != b.modeUntil {
		return false
	}
	now := b.lease.clock()
	return now >= b.created && now < b.deadline && b.lease.state.Load() == b.authority &&
		b.routes.ownerEpoch.Load() == b.routeEpoch && b.ctx.Err() == nil
}

func (b *directReturnBinding) live() bool {
	if b.ctx.Err() != nil || b.runtime.adaptive != b.owner || b.runtime.routes != b.routes ||
		b.runtime.platform == nil || b.runtime.platform.lease != b.lease || b.routes.ownerEpoch.Load() != b.routeEpoch {
		return false
	}
	out, ok := b.routes.lookup(b.tag)
	if !ok || reflect.ValueOf(out) != reflect.ValueOf(b.peer) {
		return false
	}
	b.owner.mu.Lock()
	defer b.owner.mu.Unlock()
	return b.currentLocked()
}

// The host keeps the borrowed fd alive for the duration of Probe. Never put it
// in an os.File: its finalizer could close a descriptor later reused by Java.
func duplicateReturnTCP(fd int32) net.Conn {
	if fd < 0 {
		return nil
	}
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	file := os.NewFile(uintptr(dup), "direct-return")
	if file == nil {
		_ = unix.Close(dup)
		return nil
	}
	defer file.Close()
	if kind, err := unix.GetsockoptInt(dup, unix.SOL_SOCKET, unix.SO_TYPE); err != nil || kind != unix.SOCK_STREAM {
		return nil
	}
	if protocol, err := unix.GetsockoptInt(dup, unix.SOL_SOCKET, unix.SO_PROTOCOL); err != nil || protocol != unix.IPPROTO_TCP {
		return nil
	}
	if _, err := unix.Getpeername(dup); err != nil {
		return nil
	}
	// FileConn creates its own descriptor. The intermediate dup closes here.
	conn, err := net.FileConn(file)
	if err != nil {
		return nil
	}
	if _, ok := conn.(*net.TCPConn); !ok || conn.RemoteAddr() == nil {
		_ = conn.Close()
		return nil
	}
	return conn
}

// Probe borrows an already connected socket. Even a rejected fd spends this attempt.
func (c *DirectReturnCheck) Probe(fd int32) bool {
	return c.probe(fd, duplicateReturnTCP)
}

func (c *DirectReturnCheck) probe(fd int32, duplicate func(int32) net.Conn) bool {
	if c == nil || c.binding == nil {
		return false
	}
	b := c.binding
	if !b.state.CompareAndSwap(managementReady, managementRunning) {
		return false
	}
	if !b.live() {
		c.Cancel()
		return false
	}
	conn := duplicate(fd)
	if conn == nil || !netbird.DirectReturnRemoteMatches(conn.RemoteAddr(), b.address) || !b.live() {
		if conn != nil {
			_ = conn.Close()
		}
		c.Cancel()
		return false
	}
	// The peer owns the duplicate, including on failure and cancellation.
	b.observed = b.peer.ProbeDirectReturn(b.ctx, b.namespace, b.origin, b.address, conn)
	if b.observed == nil || !b.live() || !b.state.CompareAndSwap(managementRunning, managementObserved) {
		c.Cancel()
		return false
	}
	return true
}

// Consume also rechecks the peer's underlay. No second consume is possible.
func (c *DirectReturnCheck) Consume() bool {
	if c == nil || c.binding == nil {
		return false
	}
	b := c.binding
	if !b.state.CompareAndSwap(managementObserved, managementConsuming) {
		return false
	}
	defer c.Cancel()
	return b.live() && b.peer.ConsumeDirectReturn(b.observed, b.namespace, b.origin, b.address) && b.live() &&
		b.state.CompareAndSwap(managementConsuming, managementRetired)
}

func (c *DirectReturnCheck) Cancel() {
	if c != nil && c.binding != nil {
		c.binding.state.Store(managementRetired)
		c.binding.cancel()
	}
}
