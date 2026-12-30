// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"errors"
	tun "github.com/sagernet/sing-tun"
	"golang.org/x/sys/unix"
	"math"
	"sync/atomic"
)

var errLeaseExpired = errors.New("managed authorization expired")
var errLeaseRestart = errors.New("expired TUN requires a new owner")

type leaseGuard struct {
	state      atomic.Pointer[leaseState]
	clock      func() int64
	trial      bool
	trialStart int64
}
type leaseState struct {
	deadline int64
	expired  bool
}

func bootMillis() int64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil || ts.Sec < 0 || ts.Sec > math.MaxInt64/1000 {
		return math.MaxInt64
	}
	return ts.Sec*1000 + ts.Nsec/1_000_000
}

// A trial is born with its original absolute BOOTTIME cutoff. No ordinary
// lease update can turn it into a renewable or unmanaged owner.
func newTrialLease(deadline int64, clock func() int64) (*leaseGuard, error) {
	if clock == nil || deadline <= 1 || deadline > 9007199254740991 {
		return nil, errors.New("invalid trial authorization deadline")
	}
	now := clock()
	if now <= 0 || now >= deadline || deadline-now > 120000 {
		return nil, errLeaseExpired
	}
	g := &leaseGuard{clock: clock, trial: true, trialStart: now}
	g.state.Store(&leaseState{deadline: deadline})
	return g, nil
}

func (g *leaseGuard) allowed() bool {
	for {
		s := g.state.Load()
		if s == nil || s.expired {
			return false
		}
		if g.trial {
			now := g.clock()
			if now >= g.trialStart && now < s.deadline {
				// A revoke or expiry may have won during the clock read.
				return g.state.Load() == s
			}
		} else if s.deadline == 0 || g.clock() < s.deadline {
			return true
		}
		// Renewal and expiry linearize on the same state; an old read cannot revoke a new lease.
		if g.state.CompareAndSwap(s, &leaseState{deadline: s.deadline, expired: true}) {
			return false
		}
	}
}
func (g *leaseGuard) set(deadline int64) error {
	if g.trial {
		// Revocation is terminal even before the next packet or clock read.
		s := g.state.Load()
		if deadline != 1 || s == nil || s.expired ||
			!g.state.CompareAndSwap(s, &leaseState{deadline: 1, expired: true}) {
			return errLeaseRestart
		}
		return nil
	}
	if deadline < 0 || deadline > 9007199254740991 {
		return errors.New("invalid authorization deadline")
	}
	for {
		s := g.state.Load()
		if s != nil && s.expired {
			return errLeaseRestart
		}
		if g.state.CompareAndSwap(s, &leaseState{deadline: deadline}) {
			return nil
		}
	}
}

type guardedTun struct {
	tun.Tun
	guard *leaseGuard
}

func (t *guardedTun) Read(buffer []byte) (int, error) {
	if !t.guard.allowed() {
		return 0, errLeaseExpired
	}
	n, e := t.Tun.Read(buffer)
	if !t.guard.allowed() {
		return 0, errLeaseExpired
	}
	return n, e
}
func (t *guardedTun) Write(buffer []byte) (int, error) {
	if !t.guard.allowed() {
		return 0, errLeaseExpired
	}
	return t.Tun.Write(buffer)
}

type guardedLinuxTun struct {
	*guardedTun
	linux tun.LinuxTUN
}

func (t *guardedLinuxTun) FrontHeadroom() int      { return t.linux.FrontHeadroom() }
func (t *guardedLinuxTun) BatchSize() int          { return t.linux.BatchSize() }
func (t *guardedLinuxTun) TXChecksumOffload() bool { return t.linux.TXChecksumOffload() }
func (t *guardedLinuxTun) BatchRead(buffers [][]byte, offset int, sizes []int) (int, error) {
	if !t.guard.allowed() {
		clear(sizes)
		return 0, errLeaseExpired
	}
	n, e := t.linux.BatchRead(buffers, offset, sizes)
	if !t.guard.allowed() {
		for i := range sizes {
			sizes[i] = 0
		}
		return 0, errLeaseExpired
	}
	return n, e
}
func (t *guardedLinuxTun) BatchWrite(buffers [][]byte, offset int) (int, error) {
	if !t.guard.allowed() {
		return 0, errLeaseExpired
	}
	return t.linux.BatchWrite(buffers, offset)
}
func protectTun(t tun.Tun, g *leaseGuard) tun.Tun {
	base := &guardedTun{t, g}
	var guarded tun.Tun = base
	if linux, ok := t.(tun.LinuxTUN); ok {
		guarded = &guardedLinuxTun{base, linux}
	}
	return protectStackTun(guarded, t, g)
}

// The controller derives this from authenticated absolute expiry and CLOCK_BOOTTIME.
// No wakeup/periodic timer is needed to deny packets after a suspended device wakes.
func (e *Runtime) SetLeaseDeadline(deadline int64) error {
	previous := e.platform.lease.state.Load()
	if err := e.platform.lease.set(deadline); err != nil {
		return err
	}
	if deadline > 0 {
		e.retireLocalGroups()
	}
	if e.routes != nil {
		// The proof belongs to a particular lease, including renewals
		// that happen to retain the same numeric deadline.
		e.routes.retireManagement()
	}
	if e.routes != nil && deadline > 0 && (previous == nil || previous.deadline == 0 || deadline < previous.deadline) {
		e.routes.stop()
	}
	if e.adaptive != nil && deadline == 1 {
		e.adaptive.Close()
	}
	return nil
}
