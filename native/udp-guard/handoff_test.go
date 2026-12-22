package udpnat

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type handoffFlow chan N.PacketConn

func (f handoffFlow) NewPacketConnectionEx(_ context.Context, c N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	f <- c
}

type handoffSink struct {
	t        *testing.T
	conn     *natConn
	dst      M.Socksaddr
	received [][]byte
}

func (s *handoffSink) WritePacket(*buf.Buffer, M.Socksaddr) error {
	panic("unexpected outbound write")
}

func (s *handoffSink) NewPacketEx(b *buf.Buffer, dst M.Socksaddr) {
	defer b.Release()
	if !s.conn.handlerAccess.TryLock() {
		s.t.Fatal("callback dispatched under publication lock")
	}
	s.conn.handlerAccess.Unlock()
	if dst != s.dst {
		s.t.Fatal("wrong destination")
	}
	s.received = append(s.received, bytes.Clone(b.Bytes()))
}

func TestDNSFirstDatagramHandoff(t *testing.T) {
	for _, cache := range []string{"shared", "single"} {
		for _, install := range []string{"during_copy", "after_enqueue"} {
			t.Run(syn443Variant+"/"+cache+"/"+install, func(t *testing.T) {
				checkHandoff(t, cache == "shared", install == "during_copy")
			})
		}
	}
}

func checkHandoff(t *testing.T, shared, duringCopy bool) {
	src := M.ParseSocksaddr("192.0.2.1:53000")
	sink := &handoffSink{t: t, dst: M.ParseSocksaddr("192.0.2.2:53")}
	flow := make(handoffFlow, 1)
	service := New(flow, func(_, _ M.Socksaddr, _ any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
		return true, context.Background(), sink, nil
	}, time.Minute, shared)
	defer service.Purge()
	// Force the real publication and one-shot drain between the old nil
	// snapshot and enqueue. No timer or scheduler luck decides this ordering.
	syn443BeforeCopy = func(c *natConn) {
		if sink.conn != nil {
			t.Fatal("unexpected second first-packet hook")
		}
		sink.conn = c
		if duringCopy {
			c.SetHandler(sink)
		}
	}
	sends := 0
	syn443BeforeSend = func(c *natConn) {
		sends++
		unlocked := c.handlerAccess.TryLock()
		if unlocked {
			c.handlerAccess.Unlock()
		}
		if unlocked != (syn443Variant == "upstream") {
			t.Fatal("unexpected publication lock state at enqueue")
		}
	}
	defer func() { syn443BeforeCopy, syn443BeforeSend = nil, nil }()
	query := []byte{1, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1}
	service.NewPacket([][]byte{query[:4], query[4:]}, src, sink.dst, nil)
	syn443BeforeCopy = nil
	select {
	case started := <-flow:
		if sink.conn == nil || started != sink.conn {
			t.Fatal("connection identity changed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("connection callback missing")
	}
	c := sink.conn
	if !duringCopy {
		if len(c.packetChan) != 1 || len(sink.received) != 0 {
			t.Fatal("expected one buffered datagram before publication")
		}
		c.SetHandler(sink)
	}
	// The original code MUST exhibit the loss in the forced interleaving.
	// The control ordering and the fixed code must deliver exactly once.
	stranded := 0
	if syn443Variant == "upstream" && duringCopy {
		stranded = 1
	}
	if len(c.packetChan) != stranded || len(sink.received) != 1-stranded {
		t.Fatal("unexpected first datagram disposition")
	}
	if stranded == 0 && !bytes.Equal(sink.received[0], query) {
		t.Fatal("first datagram changed")
	}
	second := bytes.Clone(query)
	second[1], second[len(second)-3] = 2, 28
	service.NewPacket([][]byte{second}, src, sink.dst, nil)
	if len(c.packetChan) != stranded || len(sink.received) != 2-stranded || !bytes.Equal(sink.received[1-stranded], second) {
		t.Fatal("second datagram did not use the published handler exactly once")
	}
	if (duringCopy && sends != stranded) || (!duringCopy && sends != 1) {
		t.Fatal("unexpected queue access count")
	}
	if stranded == 1 {
		packet := <-c.packetChan
		defer N.PutPacketBuffer(packet)
		defer packet.Buffer.Release()
		if packet.Destination != sink.dst || !bytes.Equal(packet.Buffer.Bytes(), query) {
			t.Fatal("stranded packet was not the original request")
		}
	}
}
