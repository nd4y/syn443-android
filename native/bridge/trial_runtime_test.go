// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"bytes"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestTrialHostRejectsNonDedicatedOwnerAndReentry(t *testing.T) {
	for _, raw := range []string{"", "io.syn443.android:engine", "io.syn443.android\x00",
		"io.syn443.android:controller\x00", "other:engine\x00", "io.syn443.android:engine2\x00"} {
		if trialHostName([]byte(raw)) {
			t.Fatal("wrong process accepted")
		}
	}
	if !trialHostName([]byte("io.syn443.android:engine\x00arg")) {
		t.Fatal("engine refused")
	}
	input := []byte(trialKotlinCandidate)
	hash := trialRouteDigest(input)
	if e, err := NewTrialRuntime(input, hash, 1, dnsProtector{}, "loopback", 1, bootMillis()+20000); e != nil || err == nil {
		t.Fatal("outside engine host")
	}
	clock := func() int64 { return 100 }
	var ordinary trialProcess
	if !ordinary.ordinary() || !ordinary.ordinary() {
		t.Fatal("ordinary host changed")
	}
	armed := 0
	arm := func(d int64) bool { armed++; return d == 501 }
	created := 0
	var retained []byte
	build := func(config []byte, g *leaseGuard) (*Runtime, error) {
		if armed != 1 || !g.trial || !g.allowed() || len(config) == 0 {
			t.Fatal("wrong construction order")
		}
		created++
		retained = config
		return &Runtime{platform: &platform{lease: g}}, nil
	}
	if e, err := ordinary.start(input, hash, 501, clock, arm, build); e != nil || err == nil || armed != 0 {
		t.Fatal("ordinary process acquired timer")
	}
	var p trialProcess
	engine, err := p.start(input, hash, 501, clock, arm, build)
	if err != nil || engine == nil || !engine.platform.lease.trial || p.ordinary() || created != 1 || armed != 1 {
		t.Fatal("exclusive ownership")
	}
	if !bytes.Equal(retained, make([]byte, len(retained))) || string(input) != trialKotlinCandidate {
		t.Fatal("unowned buffers")
	}
	if e, err := p.start(input, hash, 501, clock, arm, build); e != nil || err == nil || armed != 1 || created != 1 {
		t.Fatal("second checkout")
	}
}

func TestTrialWatchdogArmFailureNeverStarts(t *testing.T) {
	raw := []byte(trialKotlinCandidate)
	hash := trialRouteDigest(raw)
	for _, phase := range []string{"bad-hash", "unbounded", "arm-error", "late-arm", "sdk-error"} {
		var p trialProcess
		now := int64(100)
		clock := func() int64 { return now }
		digest, until := hash, int64(120)
		if phase == "bad-hash" {
			digest = trialRouteDigest([]byte("other"))
		}
		if phase == "unbounded" {
			until = 0
		}
		attempts := 0
		arm := func(target int64) bool {
			attempts++
			if target != 120 {
				t.Fatal("deadline changed")
			}
			if phase == "late-arm" {
				now = target
			}
			return phase != "arm-error"
		}
		var held *leaseGuard
		create := func(_ []byte, g *leaseGuard) (*Runtime, error) {
			held = g
			return nil, errors.New("synthetic start failure")
		}
		e, err := p.start(raw, digest, until, clock, arm, create)
		if e != nil || err == nil || (held != nil) != (phase == "sdk-error") || held != nil && held.allowed() {
			t.Fatal("creation escaped its fence", phase)
		}
		if attempts > 1 || (attempts == 0) != (phase == "bad-hash" || phase == "unbounded") {
			t.Fatal("arm attempts", phase)
		}
		if attempts == 1 && p.ordinary() {
			t.Fatal("dedicated process recycled", phase)
		}
	}
}

func TestTrialHostConcurrentOrdinaryAndTemporaryAreDisjoint(t *testing.T) {
	input := []byte(trialKotlinCandidate)
	hash := trialRouteDigest(input)
	for range 24 {
		var p trialProcess
		var wg sync.WaitGroup
		var normal, temporary, armed atomic.Int32
		ready := make(chan struct{})
		for i := range 6 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-ready
				if i%2 == 0 {
					if p.ordinary() {
						normal.Add(1)
					}
					return
				}
				engine, err := p.start(input, hash, 102, func() int64 { return 100 },
					func(int64) bool { armed.Add(1); return true },
					func([]byte, *leaseGuard) (*Runtime, error) { return &Runtime{}, nil })
				if err == nil && engine != nil {
					temporary.Add(1)
				}
			}()
		}
		close(ready)
		wg.Wait()
		if temporary.Load() != armed.Load() || !(normal.Load() == 3 && temporary.Load() == 0 || normal.Load() == 0 && temporary.Load() == 1) {
			t.Fatal("shared or repeated process timer")
		}
	}
}

func TestTrialDeadlineCrossedDuringStart(t *testing.T) {
	now := int64(500)
	g, err := newTrialLease(600, func() int64 { return now })
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	start := func() error { calls++; now = 600; return nil }
	if !errors.Is(startGuardedSDK(g, start), errLeaseExpired) || calls != 1 {
		t.Fatal("late start acknowledged")
	}
	now = 550
	if !errors.Is(startGuardedSDK(g, start), errLeaseExpired) || calls != 1 {
		t.Fatal("used expired host")
	}
	failure := errors.New("synthetic error")
	if !errors.Is(startGuardedSDK(nil, func() error { return failure }), failure) {
		t.Fatal("ordinary error changed")
	}
	var options option.TunPlatformOptions
	if _, err := (&platform{lease: g, fd: -1}).OpenInterface(nil, options); !errors.Is(err, errLeaseExpired) {
		t.Fatal("late TUN access")
	}
}

type trialBlockingProtector struct {
	hit  func()
	data []byte
}

func (p trialBlockingProtector) Protect(int32) error                 { p.hit(); return nil }
func (p trialBlockingProtector) ExchangeDNS([]byte) ([]byte, error)  { p.hit(); return p.data, nil }
func (p trialBlockingProtector) PhysicalInterfaces() (string, error) { p.hit(); return "sample", nil }

func TestTrialPlatformRefusesLateEffectsAndClearsDNS(t *testing.T) {
	for _, kind := range []string{"socket", "dns", "interfaces"} {
		now := int64(500)
		g, err := newTrialLease(600, func() int64 { return now })
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		reply := []byte{1, 2, 3}
		proxy := trialProtector{g, trialBlockingProtector{func() { calls++; now = 600 }, reply}}
		for range 2 {
			switch kind {
			case "socket":
				if !errors.Is(proxy.Protect(1), errLeaseExpired) {
					t.Fatal("late protected FD")
				}
			case "dns":
				if data, err := proxy.ExchangeDNS(nil); data != nil || !errors.Is(err, errLeaseExpired) || !bytes.Equal(reply, []byte{0, 0, 0}) {
					t.Fatal("late DNS payload")
				}
			case "interfaces":
				if data, err := proxy.PhysicalInterfaces(); data != "" || !errors.Is(err, errLeaseExpired) {
					t.Fatal("late physical interface")
				}
			}
		}
		if calls != 1 {
			t.Fatal("platform accessed after expiry")
		}
	}
}

func TestTrialRuntimeBuildsExactCandidateAndCannotOutliveRevocation(t *testing.T) {
	input := []byte(trialKotlinCandidate)
	before := bytes.Clone(input)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	var owner trialProcess
	protector := new(checkPlanNoPlatform)
	const deadline int64 = 20000
	armed := false
	clock := func() int64 { return 100 }
	arm := func(d int64) bool { armed = d == deadline; return armed }
	create := func(raw []byte, g *leaseGuard) (*Runtime, error) {
		if !armed || !g.trial || g.state.Load().deadline != deadline {
			t.Fatal("wrong owner at construction")
		}
		return newGuardedRuntime(string(raw), "", int32(reader.Fd()), &trialProtector{g, protector}, nil, "fixture", 1, deadline, false, g)
	}
	engine, err := owner.start(input, trialRouteDigest(input), deadline, clock, arm, create)
	if err != nil || engine == nil {
		t.Fatal("candidate rejected at SDK construction", err)
	}
	defer engine.Close()
	if !bytes.Equal(input, before) || !engine.platform.lease.trial || !engine.platform.lease.allowed() || engine.trialBase || owner.ordinary() {
		t.Fatal("temporary runtime escaped its candidate or lease")
	}
	if engine.SetLeaseDeadline(0) == nil || engine.SetLeaseDeadline(deadline+1) == nil || !engine.platform.lease.allowed() {
		t.Fatal("lease mutation")
	}
	if err := engine.SetLeaseDeadline(1); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(engine.Start(), errLeaseExpired) || engine.SetLeaseDeadline(deadline) == nil || protector.calls.Load() != 0 {
		t.Fatal("revoked runtime started or reached the platform")
	}
}
