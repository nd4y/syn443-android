// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"bytes"
	"errors"
	"os"
	"runtime"
	"sync/atomic"
)

var errTrialHost = errors.New("temporary VPN host unavailable")

// A kernel timer belongs to the whole process. Once reserved, the process
// cannot be reused for a second trial or an ordinary connection. Never arm
// a timer in a host which has attempted ordinary SDK construction.
type trialProcess struct{ mode atomic.Uint32 }

var engineProcess trialProcess

const (
	ordinaryHost  = 1
	temporaryHost = 2
)

func (p *trialProcess) ordinary() bool {
	return p.mode.CompareAndSwap(0, ordinaryHost) || p.mode.Load() == ordinaryHost
}

func trialHostName(cmdline []byte) bool {
	name, _, ok := bytes.Cut(cmdline, []byte{0})
	return ok && string(name) == "io.syn443.android:engine"
}

type trialRuntimeFactory func([]byte, *leaseGuard) (*Runtime, error)

func (p *trialProcess) start(candidate []byte, expectedHash string, deadline int64,
	clock func() int64, arm func(int64) bool, create trialRuntimeFactory) (*Runtime, error) {
	if arm == nil || create == nil || p.mode.Load() != 0 {
		return nil, errTrialHost
	}
	g, err := newTrialLease(deadline, clock)
	if err != nil {
		return nil, err
	}
	config, err := trialRuntimeConfig(candidate, expectedHash)
	if err != nil {
		return nil, errTrialHost
	}
	defer clear(config)
	if !g.allowed() || !p.mode.CompareAndSwap(0, temporaryHost) || !arm(deadline) || !g.allowed() {
		return nil, errTrialHost
	}
	engine, err := create(config, g)
	if err != nil || engine == nil {
		_ = g.set(1)
		return nil, errTrialHost
	}
	if !g.allowed() {
		_ = engine.Close()
		return nil, errLeaseExpired
	}
	return engine, nil
}

// NewTrialRuntime accepts only one compiled, independently authorized route
// and the original exclusive boot-time deadline. No caller-supplied rendered
// TUN, alternate target process, renewable lease or fallback is accepted.
func NewTrialRuntime(candidate []byte, expectedHash string, fd int32, protector Protector,
	name string, index int32, deadline int64) (*Runtime, error) {
	if runtime.GOOS != "android" || fd < 0 || protector == nil || name == "" || index <= 0 {
		return nil, errTrialHost
	}
	cmdline, err := os.ReadFile("/proc/self/cmdline")
	if err != nil || !trialHostName(cmdline) {
		return nil, errTrialHost
	}
	return engineProcess.start(candidate, expectedHash, deadline, bootMillis, armTrialProcessTimer,
		func(config []byte, g *leaseGuard) (*Runtime, error) {
			route := renderedTrialRoute(config, expectedHash)
			if route == nil {
				return nil, errTrialHost
			}
			e, err := newGuardedRuntime(string(config), "", fd, &trialProtector{g, protector}, nil,
				name, index, deadline, false, g)
			if err != nil || e == nil {
				return nil, errTrialHost
			}
			e.runningTrial = route
			return e, nil
		})
}

// Keep expiry checks around work that may block in the platform process.
type trialProtector struct {
	lease    *leaseGuard
	upstream Protector
}

func (p *trialProtector) Protect(fd int32) error {
	if !p.lease.allowed() {
		return errLeaseExpired
	}
	err := p.upstream.Protect(fd)
	if !p.lease.allowed() {
		return errLeaseExpired
	}
	return err
}

func (p *trialProtector) ExchangeDNS(query []byte) ([]byte, error) {
	if !p.lease.allowed() {
		return nil, errLeaseExpired
	}
	reply, err := p.upstream.ExchangeDNS(query)
	if !p.lease.allowed() {
		clear(reply)
		return nil, errLeaseExpired
	}
	return reply, err
}

func (p *trialProtector) PhysicalInterfaces() (string, error) {
	if !p.lease.allowed() {
		return "", errLeaseExpired
	}
	value, err := p.upstream.PhysicalInterfaces()
	if !p.lease.allowed() {
		return "", errLeaseExpired
	}
	return value, err
}

func (g *leaseGuard) trialCurrent() bool {
	return g == nil || !g.trial || g.allowed()
}

func startGuardedSDK(g *leaseGuard, start func() error) error {
	if !g.trialCurrent() {
		return errLeaseExpired
	}
	if err := start(); err != nil {
		return err
	}
	if !g.trialCurrent() {
		return errLeaseExpired
	}
	return nil
}
