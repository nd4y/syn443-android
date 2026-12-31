package main

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// Exercise both kernel half-closes without needing an emulator or a remote
// address. The Android instrumentation additionally checks the real SSH pin.
func TestStandaloneRefusalFramesOrderBothTCPFin(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	end := time.Now().Add(5 * time.Second)
	if err := ln.SetDeadline(end); err != nil {
		t.Fatal(err)
	}
	ingress, err := (&net.Dialer{Deadline: end}).Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer ingress.Close()
	guest := ingress.(*net.TCPConn)
	runner, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	if guest.SetDeadline(end) != nil || runner.SetDeadline(end) != nil {
		t.Fatal("missing deadline")
	}
	wire := &refusalFrames{Conn: runner}
	refusal := &refusalWire{observedWire: &observedWire{Conn: wire, prefix: "SSH-2.0-"}}
	put := func(frame string) {
		t.Helper()
		if len(frame) > 255 {
			t.Fatal("test frame size")
		}
		if n, err := io.WriteString(guest, string([]byte{0, byte(len(frame))})+frame); err != nil || n != 2+len(frame) {
			t.Fatal("write frame")
		}
	}
	put(banner[:8])
	put(banner[8:])
	received := make([]byte, len(banner))
	if _, err := io.ReadFull(refusal, received); err != nil || !bytes.Equal(received, []byte(banner)) {
		t.Fatal("client SSH identification")
	}
	sendRefusalReply(t, refusal)
	var ack [1]byte
	if _, err := io.ReadFull(guest, ack[:]); err != nil || ack[0] != 1 {
		t.Fatal("missing signed reply")
	}
	put(string(disconnectPacket()))
	put("")
	// This must succeed with the guest upload still physically open.
	if !refusal.finish(runner.CloseWrite, end) {
		t.Fatal("server did not send FIN")
	}
	if n, err := guest.Read(ack[:]); n != 0 || err != io.EOF {
		t.Fatal("no real server FIN")
	}
	if err := guest.CloseWrite(); err != nil {
		t.Fatal("client FIN")
	}
	if wire.finish() != nil || !time.Now().Before(end) {
		t.Fatal("no real client FIN")
	}
}
