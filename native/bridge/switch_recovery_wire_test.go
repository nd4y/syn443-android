package bridge

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/interrupt"
	M "github.com/sagernet/sing/common/metadata"
)

// Each target records the bytes it actually received. A phase can hold back
// echoes until both protocols have reached the target and the path changes.
type switchTrafficLedger struct {
	mu       sync.Mutex
	seen     map[uint64]int
	gates    map[uint64]<-chan struct{}
	arrivals chan uint64
}

func newSwitchTrafficLedger() *switchTrafficLedger {
	return &switchTrafficLedger{seen: map[uint64]int{}, gates: map[uint64]<-chan struct{}{}, arrivals: make(chan uint64, 512)}
}

func (l *switchTrafficLedger) record(frame []byte) <-chan struct{} {
	id := binary.BigEndian.Uint64(frame)
	l.mu.Lock()
	l.seen[id]++
	gate := l.gates[id]
	l.mu.Unlock()
	l.arrivals <- id
	return gate
}

func (l *switchTrafficLedger) hold(id uint64, gate <-chan struct{}) {
	l.mu.Lock()
	l.gates[id] = gate
	l.mu.Unlock()
}

func (l *switchTrafficLedger) snapshot() map[uint64]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return maps.Clone(l.seen)
}

// TCP proxy accounting is based on complete, actually forwarded eight-byte
// frames, independently of the target receipt and the client echo result.
type switchFrameWriter struct {
	ledger *switchTrafficLedger
	frame  [8]byte
	used   int
}

func (w *switchFrameWriter) Write(p []byte) (int, error) {
	size := len(p)
	for len(p) > 0 {
		n := copy(w.frame[w.used:], p)
		w.used += n
		p = p[n:]
		if w.used == len(w.frame) {
			w.ledger.record(w.frame[:])
			w.used = 0
		}
	}
	return size, nil
}

func switchWaitEcho(ctx context.Context, gate <-chan struct{}) bool {
	if gate == nil {
		return true
	}
	select {
	case <-gate:
		return true
	case <-ctx.Done():
		return false
	}
}

func switchTrafficDeadline(deadline time.Time, budget time.Duration) time.Time {
	limit := time.Now().Add(budget)
	if deadline.Before(limit) {
		return deadline
	}
	return limit
}

func switchRecoveryTCPProxy(t *testing.T, ctx context.Context, destination string, ledger *switchTrafficLedger) *wireFixture {
	t.Helper()
	deadline, _ := ctx.Deadline()
	return listenWire(t, func(client net.Conn) {
		_ = client.SetDeadline(deadline)
		reader := bufio.NewReader(client)
		request, err := http.ReadRequest(reader)
		if err != nil || request.Method != http.MethodConnect || request.Host != destination {
			return
		}
		upstream, err := (&net.Dialer{}).DialContext(ctx, "tcp", destination)
		if err != nil {
			return
		}
		defer upstream.Close()
		_ = upstream.SetDeadline(deadline)
		if _, err = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		forward := make(chan struct{})
		go func() {
			defer close(forward)
			_, _ = io.Copy(io.MultiWriter(upstream, &switchFrameWriter{ledger: ledger}), reader)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(client, upstream)
		_ = client.Close()
		_ = upstream.Close()
		<-forward
	})
}

func switchRecoveryUDPTarget(t *testing.T, ctx context.Context, ledger *switchTrafficLedger) *net.UDPConn {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer workers.Wait()
		var buffer [128]byte
		for {
			n, source, err := socket.ReadFromUDP(buffer[:])
			if err != nil {
				return
			}
			if n != 8 {
				continue
			}
			frame := append([]byte(nil), buffer[:n]...)
			gate := ledger.record(frame)
			workers.Add(1)
			go func() {
				defer workers.Done()
				if switchWaitEcho(ctx, gate) {
					_, _ = socket.WriteToUDP(frame, source)
				}
			}()
		}
	}()
	t.Cleanup(func() {
		_ = socket.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("UDP target did not retire")
		}
	})
	return socket
}

type switchWireFlow struct {
	member, network string
	tcp             net.Conn
	udp             net.PacketConn
	destination     *net.UDPAddr
}

var errSwitchUnexpectedEcho = errors.New("unexpected traffic echo")

func (f switchWireFlow) close() {
	if f.tcp != nil {
		_ = f.tcp.Close()
	}
	if f.udp != nil {
		_ = f.udp.Close()
	}
}

func (f switchWireFlow) exchange(deadline time.Time, id uint64) error {
	var payload, reply [8]byte
	binary.BigEndian.PutUint64(payload[:], id)
	if f.tcp != nil {
		if err := f.tcp.SetDeadline(deadline); err != nil {
			return err
		}
		if n, err := f.tcp.Write(payload[:]); err != nil || n != len(payload) {
			if err != nil {
				return err
			}
			return io.ErrShortWrite
		}
		if _, err := io.ReadFull(f.tcp, reply[:]); err != nil {
			return err
		}
	} else {
		if err := f.udp.SetDeadline(deadline); err != nil {
			return err
		}
		if _, err := f.udp.WriteTo(payload[:], f.destination); err != nil {
			return err
		}
		var packet [128]byte
		n, source, err := f.udp.ReadFrom(packet[:])
		if err != nil {
			return err
		}
		if n != len(reply) || source == nil || source.String() != f.destination.String() {
			return errSwitchUnexpectedEcho
		}
		copy(reply[:], packet[:n])
	}
	if reply != payload {
		return errSwitchUnexpectedEcho
	}
	return nil
}

// A target receipt plus per-exit counts cannot detect two proxies exchanging
// equally many datagrams. Decode each sequence at the exit that forwarded it.
type switchUDPProxyTrace [2]*switchTrafficLedger

func (trace switchUDPProxyTrace) observer(t *testing.T, member int) func([]byte) {
	return func(payload []byte) {
		if len(payload) != 8 {
			t.Error("malformed UDP sequence at proxy")
			return
		}
		trace[member].record(payload)
	}
}

func (trace switchUDPProxyTrace) matches(want [2]map[uint64]int) bool {
	return maps.Equal(trace[0].snapshot(), want[0]) && maps.Equal(trace[1].snapshot(), want[1])
}

func TestUDPSelectorProxyTraceRejectsEqualCountSubstitution(t *testing.T) {
	want := [2]map[uint64]int{{1: 1, 2: 1}, {3: 1, 4: 1}}
	for _, test := range []struct {
		name string
		ids  [2][2]uint64
		ok   bool
	}{
		{"reordered", [2][2]uint64{{2, 1}, {4, 3}}, true},
		{"swapped", [2][2]uint64{{1, 3}, {2, 4}}, false},
		{"duplicate", [2][2]uint64{{1, 1}, {3, 4}}, false},
		{"unexpected-on-reserve", [2][2]uint64{{1, 2}, {3, 5}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			trace := switchUDPProxyTrace{newSwitchTrafficLedger(), newSwitchTrafficLedger()}
			var frame [8]byte
			for member, ids := range test.ids {
				observe := trace.observer(t, member)
				for _, id := range ids {
					binary.BigEndian.PutUint64(frame[:], id)
					observe(frame[:])
				}
			}
			if trace.matches(want) != test.ok {
				t.Fatal("incorrect UDP sequence attribution")
			}
		})
	}
}

func TestConcurrentTCPUDPSelectorSwitchAndRefusalRecoveryAccountsEveryFlow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	tcpLedger, udpLedger := newSwitchTrafficLedger(), newSwitchTrafficLedger()
	tcpAFrames, tcpBFrames := newSwitchTrafficLedger(), newSwitchTrafficLedger()
	tcpTarget := listenWire(t, func(conn net.Conn) {
		_ = conn.SetDeadline(deadline)
		var frame [8]byte
		for {
			if _, err := io.ReadFull(conn, frame[:]); err != nil {
				return
			}
			if !switchWaitEcho(ctx, tcpLedger.record(frame[:])) {
				return
			}
			if n, err := conn.Write(frame[:]); err != nil || n != len(frame) {
				return
			}
		}
	})
	tcpAddress := tcpTarget.listener.Addr().String()
	udpTarget := switchRecoveryUDPTarget(t, ctx, udpLedger)
	udpAddress := udpTarget.LocalAddr().(*net.UDPAddr)
	tcpA := switchRecoveryTCPProxy(t, ctx, tcpAddress, tcpAFrames)
	tcpB := switchRecoveryTCPProxy(t, ctx, tcpAddress, tcpBFrames)
	udpFrames := switchUDPProxyTrace{newSwitchTrafficLedger(), newSwitchTrafficLedger()}
	udpA, udpAForwarded := socksUDPWireObserved(t, udpAddress, udpFrames.observer(t, 0))
	udpB, udpBForwarded := socksUDPWireObserved(t, udpAddress, udpFrames.observer(t, 1))
	selectorNode := func(tag, primary, reserve string) map[string]any {
		return map[string]any{"type": "selector", "tag": tag, "default": primary,
			"outbounds": []string{primary, reserve}, "interrupt_exist_connections": false}
	}
	box := wireBox(t, tcpA.node("http", "tcp-a"), tcpB.node("http", "tcp-b"), udpA.node("socks", "udp-a"), udpB.node("socks", "udp-b"),
		selectorNode("tcp-group", "tcp-a", "tcp-b"), selectorNode("udp-group", "udp-a", "udp-b"))
	tcpGroup, tcpOK := box.Outbound().Outbound("tcp-group")
	udpGroup, udpOK := box.Outbound().Outbound("udp-group")
	if !tcpOK || !udpOK {
		t.Fatal("configured selectors missing")
	}
	tcpSelector, udpSelector := tcpGroup.(routeSelector), udpGroup.(routeSelector)
	selectMember := func(member string) {
		t.Helper()
		if !tcpSelector.SelectOutbound("tcp-"+member) || !udpSelector.SelectOutbound("udp-"+member) ||
			tcpSelector.Now() != "tcp-"+member || udpSelector.Now() != "udp-"+member {
			t.Fatal("approved selector member did not become current")
		}
	}
	open := func(network, member string) (switchWireFlow, error) {
		flow := switchWireFlow{member: member, network: network, destination: udpAddress}
		var err error
		external := interrupt.ContextWithIsExternalConnection(ctx)
		if network == "tcp" {
			flow.tcp, err = tcpGroup.DialContext(external, "tcp", M.ParseSocksaddr(tcpAddress))
		} else {
			flow.udp, err = udpGroup.ListenPacket(external, M.ParseSocksaddr(udpAddress.String()))
		}
		return flow, err
	}
	var tcpConnections, udpAssociations [2]int32
	index := func(member string) int {
		if member == "a" {
			return 0
		}
		return 1
	}
	openPair := func(member string) []switchWireFlow {
		t.Helper()
		if tcpSelector.Now() != "tcp-"+member || udpSelector.Now() != "udp-"+member {
			t.Fatal("new flows expected on a different member")
		}
		flows := make([]switchWireFlow, 0, 4)
		for n := 0; n < 2; n++ {
			for _, network := range []string{"tcp", "udp"} {
				flow, err := open(network, member)
				if err != nil {
					t.Fatal("approved connection could not be established", err)
				}
				t.Cleanup(flow.close)
				flows = append(flows, flow)
				if network == "tcp" {
					tcpConnections[index(member)]++
				} else {
					udpAssociations[index(member)]++
				}
			}
		}
		// Existing SOCKS fixture has a short accept deadline; extend only its
		// own accepted control sockets to this test's single bounded deadline.
		proxy := udpA
		if member == "b" {
			proxy = udpB
		}
		proxy.mu.Lock()
		for conn := range proxy.connections {
			_ = conn.SetDeadline(deadline)
		}
		proxy.mu.Unlock()
		return flows
	}
	wantTCP, wantUDP := map[uint64]int{}, map[uint64]int{}
	wantTCPFrames := [2]map[uint64]int{{}, {}}
	wantUDPFrames := [2]map[uint64]int{{}, {}}
	var wantUDPForwarded [2]int32
	var sequence uint64
	var successful, interruptedCount int
	account := func() {
		t.Helper()
		if !maps.Equal(tcpLedger.snapshot(), wantTCP) || !maps.Equal(udpLedger.snapshot(), wantUDP) ||
			!maps.Equal(tcpAFrames.snapshot(), wantTCPFrames[0]) || !maps.Equal(tcpBFrames.snapshot(), wantTCPFrames[1]) ||
			!udpFrames.matches(wantUDPFrames) {
			t.Fatal("missing, duplicate or incorrectly routed sequence at proxy or target")
		}
		if tcpA.calls.Load() != tcpConnections[0] || tcpB.calls.Load() != tcpConnections[1] ||
			tcpTarget.calls.Load() != tcpConnections[0]+tcpConnections[1] || udpA.calls.Load() != udpAssociations[0] || udpB.calls.Load() != udpAssociations[1] ||
			udpAForwarded.Load() != wantUDPForwarded[0] || udpBForwarded.Load() != wantUDPForwarded[1] ||
			int(wantUDPForwarded[0]+wantUDPForwarded[1]) != len(wantUDP) {
			t.Fatal("connection or datagram count does not match the actual proxy and target observations")
		}
	}
	// One simultaneous round with all echoes held at the targets. A path
	// change cannot happen before each TCP/UDP payload has actually arrived.
	round := func(flows []switchWireFlow, action func(), failMember string) {
		t.Helper()
		gate, failedGate, start := make(chan struct{}), make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(gate) })
		releaseFailed := sync.OnceFunc(func() { close(failedGate) })
		var workers sync.WaitGroup
		defer func() { release(); releaseFailed(); workers.Wait() }()
		type result struct {
			id   uint64
			flow switchWireFlow
			err  error
		}
		results := make(chan result, len(flows))
		pendingTCP, pendingUDP := map[uint64]bool{}, map[uint64]bool{}
		pendingProxy := [2]map[uint64]string{{}, {}}
		for _, flow := range flows {
			sequence++
			id := sequence
			flowGate := gate
			if flow.member == failMember {
				flowGate = failedGate
			}
			// IDs are unique across protocols. Wait for the expected proxy as
			// well as the target before releasing an echo or changing paths.
			pendingProxy[index(flow.member)][id] = flow.network
			if flow.network == "tcp" {
				wantTCP[id], wantTCPFrames[index(flow.member)][id] = 1, 1
				tcpLedger.hold(id, flowGate)
				pendingTCP[id] = true
			} else {
				wantUDP[id], wantUDPFrames[index(flow.member)][id] = 1, 1
				wantUDPForwarded[index(flow.member)]++
				udpLedger.hold(id, flowGate)
				pendingUDP[id] = true
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				<-start
				limit := switchTrafficDeadline(deadline, 5*time.Second)
				results <- result{id, flow, flow.exchange(limit, id)}
			}()
		}
		close(start)
		for len(pendingTCP)+len(pendingUDP)+len(pendingProxy[0])+len(pendingProxy[1]) > 0 {
			select {
			case id := <-tcpLedger.arrivals:
				if !pendingTCP[id] {
					t.Fatal("unexpected TCP target arrival")
				}
				delete(pendingTCP, id)
			case id := <-udpLedger.arrivals:
				if !pendingUDP[id] {
					t.Fatal("unexpected UDP target arrival")
				}
				delete(pendingUDP, id)
			case id := <-tcpAFrames.arrivals:
				if pendingProxy[0][id] != "tcp" {
					t.Fatal("unexpected TCP sequence on primary proxy")
				}
				delete(pendingProxy[0], id)
			case id := <-tcpBFrames.arrivals:
				if pendingProxy[1][id] != "tcp" {
					t.Fatal("unexpected TCP sequence on reserve proxy")
				}
				delete(pendingProxy[1], id)
			case id := <-udpFrames[0].arrivals:
				if pendingProxy[0][id] != "udp" {
					t.Fatal("unexpected UDP sequence on primary proxy")
				}
				delete(pendingProxy[0], id)
			case id := <-udpFrames[1].arrivals:
				if pendingProxy[1][id] != "udp" {
					t.Fatal("unexpected UDP sequence on reserve proxy")
				}
				delete(pendingProxy[1], id)
			case early := <-results:
				t.Fatal("flow ended before its target released the echo", early.id, early.err)
			case <-ctx.Done():
				t.Fatal("concurrent traffic did not reach both targets")
			}
		}
		// The healthy member may keep getting responses while the other
		// member's pending flows are held and its sockets are retired.
		if failMember != "" {
			release()
		}
		if action != nil {
			action()
		}
		release()
		releaseFailed()
		for range flows {
			select {
			case result := <-results:
				if result.flow.member == failMember {
					if result.err == nil || errors.Is(result.err, errSwitchUnexpectedEcho) {
						t.Fatal("retired selected path silently completed an interrupted flow")
					}
					interruptedCount++
				} else {
					if result.err != nil {
						t.Fatal("independent live flow failed", result.id, result.err)
					}
					successful++
				}
			case <-ctx.Done():
				t.Fatal("concurrent flow results not fully accounted")
			}
		}
		workers.Wait()
		account()
	}
	first := openPair("a")
	round(first, nil, "")
	round(first, func() { selectMember("b") }, "")
	second := openPair("b")
	active := append(append([]switchWireFlow(nil), first...), second...)
	round(active, nil, "")
	round(active, func() { selectMember("a") }, "")
	returned := openPair("a")
	active = append(active, returned...)
	round(active, nil, "")
	retire := func(proxy *wireFixture) {
		t.Helper()
		_ = proxy.listener.Close()
		proxy.mu.Lock()
		for conn := range proxy.connections {
			_ = conn.Close()
		}
		proxy.mu.Unlock()
		finished := make(chan struct{})
		go func() { proxy.workers.Wait(); close(finished) }()
		select {
		case <-finished:
		case <-ctx.Done():
			t.Fatal("refused proxy did not retire its actual connections")
		}
	}
	round(active, func() { retire(tcpA); retire(udpA) }, "a")
	if tcpSelector.SelectOutbound("unassigned") || udpSelector.SelectOutbound("unassigned") ||
		tcpSelector.Now() != "tcp-a" || udpSelector.Now() != "udp-a" {
		t.Fatal("refusal silently changed selection")
	}
	// Fresh traffic must fail while the retired A members are still selected.
	// The attempted IDs must never appear in either target's receipt.
	var refused sync.WaitGroup
	refusal := make(chan error, 2)
	for _, network := range []string{"tcp", "udp"} {
		sequence++
		id := sequence
		refused.Add(1)
		go func() {
			defer refused.Done()
			flow, err := open(network, "a")
			if err == nil {
				if network == "tcp" {
					// The selected HTTP proxy's listener is closed. Returning an
					// established TCP connection already constitutes an escape.
					err = errSwitchUnexpectedEcho
				} else {
					err = flow.exchange(switchTrafficDeadline(deadline, 2*time.Second), id)
				}
			}
			flow.close()
			refusal <- err
		}()
	}
	refused.Wait()
	for range 2 {
		if err := <-refusal; err == nil || errors.Is(err, errSwitchUnexpectedEcho) {
			t.Fatal("refused selected path silently escaped to another route")
		}
	}
	account()
	selectMember("b")
	recovered := openPair("b")
	round(append(append([]switchWireFlow(nil), second...), recovered...), nil, "")
	if interruptedCount != len(first)+len(returned) || successful+interruptedCount+2 != int(sequence) {
		t.Fatal("not every started sequence was classified as echoed, interrupted or refused")
	}
}
