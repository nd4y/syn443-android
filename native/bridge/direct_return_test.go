// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"golang.org/x/sys/unix"
	netbird "io.syn443/engine-netbird"
)

// Synthetic policy values. Only the borrowed descriptor test opens a TCP
// connection, and its peer is a local loopback fixture.
const returnTestOrigin, returnTestIP = "https://overlay.example.invalid", "8.8.4.4"

type returnTestPeer struct {
	*managementTestPeer
	ready *netbird.DirectReturnReadiness
}

func (p *returnTestPeer) ProbeDirectReturn(ctx context.Context, namespace, origin, address string, conn net.Conn) *netbird.DirectReturnReadiness {
	defer conn.Close()
	p.probes.Add(1)
	if ctx.Err() != nil || namespace != testManagementNamespace || origin != returnTestOrigin || address != returnTestIP {
		return nil
	}
	if p.duringProbe != nil {
		p.duringProbe(ctx)
	}
	return p.ready
}

func (p *returnTestPeer) ConsumeDirectReturn(ticket *netbird.DirectReturnReadiness, namespace, origin, address string) bool {
	p.spends.Add(1)
	if p.duringSpend != nil {
		p.duringSpend()
	}
	return !p.reject && ticket != nil && ticket == p.ready && namespace == testManagementNamespace &&
		origin == returnTestOrigin && address == returnTestIP
}

type returnTestFixture struct {
	*managementTestFixture
	direct *returnTestPeer
}

func newReturnFixture(t *testing.T) *returnTestFixture {
	t.Helper()
	m := newManagementTestFixture(t)
	f := &returnTestFixture{m, &returnTestPeer{m.peer, &netbird.DirectReturnReadiness{}}}
	f.runtime.routes.lookup = func(tag string) (adapter.Outbound, bool) { return f.direct, tag == "mesh" }
	f.configure(t, "WIFI", 0)
	return f
}

func (f *returnTestFixture) checkReturn(t *testing.T) *DirectReturnCheck {
	t.Helper()
	c := f.runtime.NewDirectReturnCheck("mesh", testManagementNamespace, returnTestOrigin, returnTestIP, f.epoch, f.scope, f.until)
	if c == nil {
		t.Fatal("current direct return grant rejected")
	}
	t.Cleanup(c.Cancel)
	return c
}

type returnTestSocket struct {
	net.Conn
	addr   net.TCPAddr
	closes atomic.Int32
}

func (s *returnTestSocket) RemoteAddr() net.Addr     { return &s.addr }
func (s *returnTestSocket) Close() error             { s.closes.Add(1); return nil }
func (s *returnTestSocket) duplicate(int32) net.Conn { return s }
func newReturnSocket() *returnTestSocket {
	return &returnTestSocket{addr: net.TCPAddr{IP: net.ParseIP(returnTestIP), Port: 443}}
}

func TestDirectReturnCheckSingleUse(t *testing.T) {
	for _, mode := range []string{"WIFI", "CELLULAR", "HOME_WIFI"} {
		t.Run(mode, func(t *testing.T) {
			f := newReturnFixture(t)
			var until int64
			if mode == "HOME_WIFI" {
				until = f.until
			}
			f.configure(t, mode, until)
			// A single owner may collect several independent observations.
			for i := int32(1); i <= 3; i++ {
				c := f.checkReturn(t)
				alias := *c
				s := newReturnSocket()
				if c.Consume() || !c.probe(7, s.duplicate) || alias.probe(7, s.duplicate) || !alias.Consume() ||
					c.Consume() || c.probe(7, s.duplicate) || s.closes.Load() != 1 ||
					f.peer.probes.Load() != i || f.peer.spends.Load() != i {
					t.Fatal("lost, repeated or leaked an observation")
				}
			}
		})
	}
}

func TestDirectReturnCheckRequiresCurrentGrant(t *testing.T) {
	f := newReturnFixture(t)
	reject := func(tag, ns, origin, ip string, epoch int64, scope string, until int64) {
		t.Helper()
		if c := f.runtime.NewDirectReturnCheck(tag, ns, origin, ip, epoch, scope, until); c != nil {
			c.Cancel()
			t.Fatal("invalid direct return authority admitted")
		}
	}
	current := func() {
		t.Helper()
		reject("mesh", testManagementNamespace, returnTestOrigin, returnTestIP, f.epoch, f.scope, f.until)
	}
	for _, origin := range []string{"", "https://8.8.4.4", "https://label", "https://Upper.invalid", returnTestOrigin + "/", returnTestOrigin + ":443"} {
		reject("mesh", testManagementNamespace, origin, returnTestIP, f.epoch, f.scope, f.until)
	}
	for _, ip := range []string{"",
		net.IPv4(10, 0, 0, 1).String(),
		net.IPv4(100, 64, 1, 2).String(),
		net.IPv4(192, 0, 2, 1).String(), "::ffff:8.8.4.4", "overlay.example.invalid"} {
		reject("mesh", testManagementNamespace, returnTestOrigin, ip, f.epoch, f.scope, f.until)
	}
	reject("missing", testManagementNamespace, returnTestOrigin, returnTestIP, f.epoch, f.scope, f.until)
	reject("mesh", "", returnTestOrigin, returnTestIP, f.epoch, f.scope, f.until)
	reject("mesh", testManagementNamespace, returnTestOrigin, returnTestIP, f.epoch+1, f.scope, f.until)
	reject("mesh", testManagementNamespace, returnTestOrigin, returnTestIP, f.epoch, strings.Repeat("d", 64), f.until)
	reject("mesh", testManagementNamespace, returnTestOrigin, returnTestIP, f.epoch, f.scope, f.until+1)
	reject("mesh", testManagementNamespace, returnTestOrigin, returnTestIP, f.epoch, f.scope, f.now.Load())
	f.configure(t, "CELLULAR_RESTRICTED", f.until)
	current()
	f.configure(t, "CELLULAR", f.until-1)
	current()
	f.configure(t, "HOME_WIFI", f.until-1)
	current()
	f.configure(t, "WIFI", 0)
	if err := f.runtime.platform.lease.set(f.until - 1); err != nil {
		t.Fatal(err)
	}
	current()
	if f.peer.probes.Load() != 0 || f.peer.spends.Load() != 0 {
		t.Fatal("invalid authority reached a peer")
	}
}

func TestDirectReturnCheckRejectsStaleAuthority(t *testing.T) {
	for _, name := range []string{"wrong-port", "wrong-ip", "cancel-in-dup", "no-ticket", "expired-in-probe",
		"rewind", "deadline", "mode-restored", "grant-restored", "owner", "route", "lease", "peer", "replacement",
		"close", "underlay", "changed-in-consume"} {
		t.Run(name, func(t *testing.T) {
			f := newReturnFixture(t)
			f.configure(t, "HOME_WIFI", f.until)
			c, s := f.checkReturn(t), newReturnSocket()
			dup := s.duplicate
			switch name {
			case "wrong-port":
				s.addr.Port++
			case "wrong-ip":
				s.addr.IP = net.ParseIP("8.8.8.8")
			case "cancel-in-dup":
				dup = func(int32) net.Conn { c.Cancel(); return s }
			case "no-ticket":
				f.direct.ready = nil
			case "expired-in-probe":
				f.peer.duringProbe = func(context.Context) { f.now.Store(f.until) }
			}
			beforePeer := name == "wrong-port" || name == "wrong-ip" || name == "cancel-in-dup"
			want := !beforePeer && name != "no-ticket" && name != "expired-in-probe"
			if c.probe(7, dup) != want || s.closes.Load() != 1 || (f.peer.probes.Load() == 0) != beforePeer {
				t.Fatal("unexpected peer admission or socket lifetime")
			}
			switch name {
			case "rewind":
				f.now.Add(-1)
			case "deadline":
				f.now.Store(f.until)
			case "mode-restored":
				f.configure(t, "CELLULAR_RESTRICTED", f.until)
				f.configure(t, "HOME_WIFI", f.until)
			case "grant-restored":
				f.configure(t, "HOME_WIFI", f.until+1)
				f.configure(t, "HOME_WIFI", f.until)
			case "owner":
				f.runtime.InvalidateAdaptiveContext()
				f.configure(t, "HOME_WIFI", f.until)
			case "route":
				f.runtime.routes.networkChanged()
			case "lease":
				if err := f.runtime.SetLeaseDeadline(f.runtime.platform.lease.state.Load().deadline); err != nil {
					t.Fatal(err)
				}
			case "peer":
				f.direct = &returnTestPeer{f.peer, f.direct.ready}
			case "replacement":
				f.checkReturn(t)
			case "close":
				f.owner.Close()
			case "underlay":
				f.peer.reject = true
			case "changed-in-consume":
				f.peer.duringSpend = f.runtime.routes.networkChanged
			}
			wantSpend := name == "underlay" || name == "changed-in-consume"
			if c.Consume() || c.Consume() || c.probe(7, dup) || (f.peer.spends.Load() == 1) != wantSpend || s.closes.Load() != 1 {
				t.Fatal("stale result survived or a check was reused")
			}
		})
	}
}

func TestDirectReturnCheckConcurrentCancel(t *testing.T) {
	for _, step := range []string{"probe", "consume"} {
		t.Run(step, func(t *testing.T) {
			f := newReturnFixture(t)
			c, s := f.checkReturn(t), newReturnSocket()
			entered, release := make(chan struct{}), make(chan struct{})
			finish := sync.OnceFunc(func() { close(release) })
			defer finish()
			block := func() { close(entered); <-release }
			run := func() bool { return c.probe(7, s.duplicate) }
			if step == "consume" {
				if !run() {
					t.Fatal("missing initial observation")
				}
				f.peer.duringSpend, run = block, c.Consume
			} else {
				f.peer.duringProbe = func(context.Context) { block() }
			}
			result := make(chan bool, 1)
			go func() { result <- run() }()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("peer did not enter the exchange")
			}
			go c.Cancel()
			select {
			case <-c.binding.ctx.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("cancellation waited for the peer")
			}
			finish()
			select {
			case ok := <-result:
				if ok || c.Consume() || c.probe(7, s.duplicate) || s.closes.Load() != 1 {
					t.Fatal("late peer result survived cancellation")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("peer did not retire")
			}
		})
	}
}

func TestDirectReturnCheckBorrowedDescriptor(t *testing.T) {
	f := newReturnFixture(t)
	for _, kind := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
		fd, err := unix.Socket(unix.AF_INET, kind|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		c := f.checkReturn(t)
		if c.Probe(int32(fd)) || c.probe(7, newReturnSocket().duplicate) || c.Consume() {
			t.Error("unconnected socket accepted or attempt reused")
		}
		if err := unix.Close(fd); err != nil {
			t.Fatal("borrowed socket closed by bridge")
		}
	}
	// A real connected TCP socket may be duplicated. A loopback destination
	// cannot match the signed address. EOF after closing the sole host fd
	// proves that neither the intermediate dup nor the net.Conn leaked.
	done := make(chan error, 1)
	server := listenWire(t, func(conn net.Conn) {
		_, err := conn.Read(make([]byte, 1))
		done <- err
	})
	client, err := net.DialTimeout("tcp4", server.listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	file, err := client.(*net.TCPConn).File()
	_ = client.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	fd := int32(file.Fd())
	duplicate := duplicateReturnTCP(fd)
	if duplicate == nil || duplicate.Close() != nil {
		t.Fatal("connected TCP descriptor not duplicated")
	}
	c := f.checkReturn(t)
	if c.Probe(fd) || c.Consume() || f.peer.probes.Load() != 0 {
		t.Fatal("foreign TCP endpoint reached the peer")
	}
	if _, err := unix.Getpeername(int(fd)); err != nil || file.Close() != nil {
		t.Fatal("bridge took ownership of the host fd")
	}
	select {
	case err := <-done:
		if err != io.EOF {
			t.Fatal("foreign endpoint received traffic or timed out")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("socket duplicate leaked")
	}
}
