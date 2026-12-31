package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"time"
)

// The tests exercise only the standalone transport, with no external peer.
type refusalSocket struct {
	net.Conn
	input  io.Reader
	write  func([]byte) (int, error)
	closed atomic.Bool
}

func (s *refusalSocket) Read(p []byte) (int, error) { return s.input.Read(p) }
func (s *refusalSocket) Write(p []byte) (int, error) {
	if s.write != nil {
		return s.write(p)
	}
	return len(p), nil
}
func (s *refusalSocket) Close() error {
	s.closed.Store(true)
	return nil
}

func freshRefusal(t *testing.T, input io.Reader) (*refusalWire, *refusalSocket) {
	t.Helper()
	raw := &refusalSocket{input: io.MultiReader(bytes.NewBufferString(banner), input)}
	wire := &refusalWire{observedWire: &observedWire{Conn: raw, prefix: "SSH-2.0-"}}
	if _, err := io.ReadFull(wire, make([]byte, len(banner))); err != nil {
		t.Fatal("missing identification")
	}
	return wire, raw
}

func sendRefusalReply(t *testing.T, wire *refusalWire) {
	t.Helper()
	wire.signed.Store(true)
	if n, err := wire.Write([]byte{1}); n != 1 || err != nil || !wire.sent.Load() {
		t.Fatal("missing signed write")
	}
}

func disconnectPacket() []byte {
	// SSH_MSG_DISCONNECT, reason 3, empty description and language, six bytes of padding.
	packet := make([]byte, 24)
	binary.BigEndian.PutUint32(packet, 20)
	packet[4], packet[5], packet[9] = 6, 1, 3
	return packet
}

func TestStandaloneRefusalRequiresOrderedHalfClose(t *testing.T) {
	for _, test := range []struct {
		name     string
		packet   []byte
		consumed int
	}{
		{"eof", nil, 0},
		{"observed-eof", nil, -1},
		{"disconnect-buffered", disconnectPacket(), 24},
		{"disconnect-fragment", disconnectPacket(), 8},
		{"disconnect-pending", disconnectPacket(), 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			wire, raw := freshRefusal(t, iotest.OneByteReader(bytes.NewReader(test.packet)))
			sendRefusalReply(t, wire)
			if test.consumed < 0 {
				if n, err := wire.Read(make([]byte, 1)); n != 0 || err != io.EOF {
					t.Fatal("missing EOF")
				}
			} else if _, err := io.ReadFull(wire, make([]byte, test.consumed)); err != nil {
				t.Fatal("incomplete disconnect")
			}
			_ = wire.Close()
			_ = wire.Close()
			calls := 0
			fin := func() error {
				calls++
				if !wire.eof || raw.closed.Load() {
					t.Fatal("incorrect shutdown order")
				}
				return nil
			}
			end := time.Now().Add(attemptLimit)
			if !wire.finish(fin, end) || wire.finish(fin, end) || calls != 1 || raw.closed.Load() {
				t.Fatal("expected exactly one half-close without a full close")
			}
			if _, err := wire.Read(make([]byte, 1)); err != net.ErrClosed {
				t.Fatal("late SSH read")
			}
			if _, err := wire.Write([]byte{1}); err != net.ErrClosed {
				t.Fatal("late SSH write")
			}
		})
	}
}

func TestStandaloneRefusalRejectsUncleanOrExtraInput(t *testing.T) {
	packet := disconnectPacket()
	wrong := disconnectPacket()
	wrong[5] = 21
	badPad := disconnectPacket()
	badPad[4] = 2
	badLength := disconnectPacket()
	badLength[13] = 99
	for name, input := range map[string]io.Reader{
		"reset":         iotest.ErrReader(syscall.ECONNRESET),
		"timeout":       iotest.ErrReader(os.ErrDeadlineExceeded),
		"truncated":     iotest.ErrReader(io.ErrUnexpectedEOF),
		"without-eof":   io.MultiReader(bytes.NewReader(packet), iotest.ErrReader(syscall.ECONNRESET)),
		"partial":       bytes.NewReader(packet[:23]),
		"two":           io.MultiReader(bytes.NewReader(packet), bytes.NewReader(packet)),
		"other-message": bytes.NewReader(wrong),
		"short-padding": bytes.NewReader(badPad),
		"bad-string":    bytes.NewReader(badLength),
		"oversize":      bytes.NewReader(make([]byte, refusalLimit+100)),
	} {
		t.Run(name, func(t *testing.T) {
			wire, _ := freshRefusal(t, input)
			sendRefusalReply(t, wire)
			end := time.Now().Add(attemptLimit)
			if wire.finish(func() error { t.Fatal("unexpected half-close"); return nil }, end) ||
				wire.received > refusalLimit+1 {
				t.Fatal("accepted invalid or excessive input")
			}
		})
	}
}

func TestStandaloneRefusalRejectsEarlyEndAndTransportFailure(t *testing.T) {
	for _, fault := range []string{"early-eof", "read-reset", "unsigned", "short-write", "broken-pipe", "expired", "shutdown"} {
		t.Run(fault, func(t *testing.T) {
			wire, raw := freshRefusal(t, bytes.NewReader(nil))
			if fault == "early-eof" {
				_, _ = wire.Read(make([]byte, 1))
			}
			if fault != "unsigned" {
				sendRefusalReply(t, wire)
			}
			switch fault {
			case "read-reset":
				raw.input = iotest.ErrReader(syscall.ECONNRESET)
				_, _ = wire.Read(make([]byte, 1))
				raw.input = bytes.NewReader(nil)
			case "short-write", "broken-pipe":
				raw.write = func([]byte) (int, error) {
					if fault == "short-write" {
						return 0, nil
					}
					return 0, syscall.EPIPE
				}
				_, _ = wire.Write([]byte{1})
			}
			end := time.Now().Add(attemptLimit)
			if fault == "expired" {
				end = time.Now().Add(-time.Second)
			}
			closed := false
			ok := wire.finish(func() error { closed = true; return syscall.EPIPE }, end)
			if ok || closed != (fault == "shutdown") {
				t.Fatal("invalid transport outcome")
			}
		})
	}
}

func TestStandaloneRefusalTracksFirstSignedWriteInFlight(t *testing.T) {
	packet := disconnectPacket()
	for _, test := range []struct {
		name string
		tail []byte
		n    int
		err  error
		ok   bool
	}{
		{"eof", nil, 2, nil, true},
		{"disconnect", packet, 2, nil, true},
		{"truncated", packet[:23], 2, nil, false},
		{"duplicate", bytes.Repeat(packet, 2), 2, nil, false},
		{"short-write", packet, 1, nil, false},
		{"broken-pipe", nil, 0, syscall.EPIPE, false},
		{"full-with-error", packet, 2, syscall.EPIPE, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			wire, raw := freshRefusal(t, iotest.OneByteReader(bytes.NewReader(test.tail)))
			started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			raw.write = func([]byte) (int, error) {
				close(started)
				<-release
				return test.n, test.err
			}
			wire.signed.Store(true)
			var n int
			var err error
			go func() {
				n, err = wire.Write([]byte{1, 2})
				close(done)
			}()
			<-started
			// Force every byte and EOF to arrive before Conn.Write returns.
			// The reader must not wait on the writer or infer successful delivery.
			got, readErr := io.ReadAll(wire)
			provisional := wire.eof && !wire.failed.Load() && !wire.sent.Load() && bytes.Equal(wire.tail, test.tail)
			_ = wire.Close()
			close(release)
			wire.waitForFirstReply()
			sent, failed := wire.sent.Load(), wire.failed.Load()
			<-done
			if readErr != nil || !bytes.Equal(got, test.tail) || !provisional {
				t.Fatal("lost provisional reply tail or accepted an incomplete write")
			}
			full := test.n == 2 && test.err == nil
			if n != test.n || err != test.err || sent != full || failed != !full {
				t.Fatal("first signed write outcome lost")
			}
			calls := 0
			fin := func() error { calls++; return nil }
			end := time.Now().Add(attemptLimit)
			if wire.finish(fin, end) != test.ok || wire.finish(fin, end) ||
				(test.ok && calls != 1) || (!test.ok && calls != 0) || raw.closed.Load() {
				t.Fatal("invalid half-close after overlapping write")
			}
		})
	}
}

func TestStandaloneRefusalRejectsEOFAfterSigningBeforeWrite(t *testing.T) {
	wire, _ := freshRefusal(t, bytes.NewReader(nil))
	wire.signed.Store(true)
	if n, err := wire.Write(nil); n != 0 || err != nil {
		t.Fatal("unexpected empty write result")
	}
	if _, err := wire.Read(make([]byte, 1)); err != errProtocol || !wire.failed.Load() {
		t.Fatal("signing or an empty write admitted an early EOF")
	}
	sendRefusalReply(t, wire)
	wire.waitForFirstReply()
	if wire.finish(func() error { t.Fatal("unexpected half-close"); return nil }, time.Now().Add(attemptLimit)) {
		t.Fatal("later signed write repaired an early EOF")
	}
}

type heldRead struct {
	started chan struct{}
	release chan struct{}
}

func (r heldRead) Read([]byte) (int, error) {
	close(r.started) // A second transport reader must never enter.
	<-r.release
	return 0, io.EOF
}

func TestStandaloneRefusalJoinsConcurrentReadWriteAndClose(t *testing.T) {
	for _, failWrite := range []bool{false, true} {
		reader := heldRead{make(chan struct{}), make(chan struct{})}
		wire, raw := freshRefusal(t, reader)
		sendRefusalReply(t, wire)
		writing, release := make(chan struct{}), make(chan struct{})
		raw.write = func(p []byte) (int, error) {
			close(writing)
			<-release
			if failWrite {
				return 0, syscall.EPIPE
			}
			return len(p), nil
		}
		readDone, writeDone := make(chan struct{}), make(chan struct{})
		go func() { _, _ = wire.Read(make([]byte, 1)); close(readDone) }()
		go func() { _, _ = wire.Write([]byte{2}); close(writeDone) }()
		<-reader.started
		<-writing
		_ = wire.Close()
		finished := make(chan bool, 1)
		var halfClosed atomic.Bool
		go func() {
			finished <- wire.finish(func() error { halfClosed.Store(true); return nil }, time.Now().Add(attemptLimit))
		}()
		close(reader.release)
		<-readDone
		if halfClosed.Load() || raw.closed.Load() {
			t.Fatal("closed during write")
		}
		close(release)
		<-writeDone
		if <-finished == failWrite || halfClosed.Load() == failWrite || raw.closed.Load() {
			t.Fatal("concurrent shutdown lost the transport outcome")
		}
	}
}
