package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
)

const framedRefusalID = "\x00\x08SSH-2.0-"

func newRefusalFrameReader(input io.Reader) *refusalFrames {
	return &refusalFrames{Conn: &refusalSocket{input: input}}
}

func TestStandaloneRefusalFramesSplitHeaders(t *testing.T) {
	// Short reads on both sides. A zero pair inside a payload is ordinary data.
	input := framedRefusalID + "\x00\x01x\x00\x03\x00\x00y\x00\x00"
	frame := newRefusalFrameReader(iotest.OneByteReader(strings.NewReader(input)))
	for _, want := range []byte("SSH-2.0-x\x00\x00y") {
		var b [1]byte
		if n, err := frame.Read(b[:]); n != 1 || err != nil || b[0] != want {
			t.Fatal("split frame did not preserve the SSH stream")
		}
	}
	var b [1]byte
	if n, err := frame.Read(b[:]); n != 0 || err != io.EOF {
		t.Fatal("missing logical EOF")
	}
	if frame.finish() != nil {
		t.Fatal("physical EOF did not complete the exchange")
	}
}

func TestStandaloneRefusalFramesPayloadBounds(t *testing.T) {
	block := bytes.Repeat([]byte{0x00, 0x7f, 0xff, 0x20}, 2048)
	for _, extra := range []bool{false, true} {
		parts := []io.Reader{strings.NewReader(framedRefusalID)}
		// All readers share one 8 KiB payload. The identification is outside the limit.
		for i := 0; i < 32; i++ {
			parts = append(parts, strings.NewReader("\x20\x00"), bytes.NewReader(block))
		}
		if extra {
			parts = append(parts, strings.NewReader("\x00\x01x"))
		}
		parts = append(parts, strings.NewReader("\x00\x00"))
		frame := newRefusalFrameReader(io.MultiReader(parts...))
		buf := make([]byte, len(block))
		if _, err := io.ReadFull(frame, buf[:8]); err != nil || string(buf[:8]) != "SSH-2.0-" {
			t.Fatal("missing identification")
		}
		for i := 0; i < 32; i++ {
			if _, err := io.ReadFull(frame, buf); err != nil || !bytes.Equal(buf, block) {
				t.Fatal("valid maximum-size payload was lost")
			}
		}
		n, err := frame.Read(buf)
		if extra {
			if n != 0 || err == nil || err == io.EOF || frame.finish() == nil {
				t.Fatal("accepted a byte above the aggregate limit")
			}
		} else if n != 0 || err != io.EOF || frame.finish() != nil {
			t.Fatal("rejected the exact aggregate limit")
		}
	}
}

func TestStandaloneRefusalFramesRejectMalformedInput(t *testing.T) {
	const payload = framedRefusalID + "\x00\x01x"
	for name, input := range map[string]io.Reader{
		"empty":                strings.NewReader(""),
		"partial-first-header": strings.NewReader("\x00"),
		"zero-first":           strings.NewReader("\x00\x00"),
		"short-identification": strings.NewReader("\x00\x08SSH-2.0"),
		"split-identification": strings.NewReader("\x00\x07SSH-2.0\x00\x01-\x00\x01x\x00\x00"),
		"long-identification":  strings.NewReader("\x00\x09SSH-2.0-x\x00\x01y\x00\x00"),
		"wrong-identification": strings.NewReader("\x00\x08SSH-1.0-\x00\x01x\x00\x00"),
		"no-payload":           strings.NewReader(framedRefusalID + "\x00\x00"),
		"partial-payload":      strings.NewReader(framedRefusalID + "\x00\x02x"),
		"missing-terminal":     strings.NewReader(payload),
		"partial-terminal":     strings.NewReader(payload + "\x00"),
		"reset":                io.MultiReader(strings.NewReader(payload), iotest.ErrReader(syscall.ECONNRESET)),
		"timeout":              io.MultiReader(strings.NewReader(payload), iotest.ErrReader(os.ErrDeadlineExceeded)),
		"oversized-frame": io.MultiReader(strings.NewReader(framedRefusalID+"\x20\x01"),
			bytes.NewReader(make([]byte, 8192)), strings.NewReader("x\x00\x00")),
	} {
		t.Run(name, func(t *testing.T) {
			frame := newRefusalFrameReader(input)
			if n, err := io.Copy(io.Discard, frame); err == nil || frame.finish() == nil {
				t.Fatal("malformed stream ended cleanly")
			} else if name == "oversized-frame" && n > 8 {
				t.Fatal("oversized frame leaked payload before rejection")
			}
		})
	}
}

func TestStandaloneRefusalFramesRequirePhysicalEOF(t *testing.T) {
	const input = framedRefusalID + "\x00\x01x\x00\x00"
	frame := newRefusalFrameReader(strings.NewReader(input))
	var body [9]byte
	if _, err := io.ReadFull(frame, body[:]); err != nil || string(body[:]) != "SSH-2.0-x" {
		t.Fatal("minimum payload missing")
	}
	if frame.finish() == nil {
		t.Fatal("finish consumed an unread terminal")
	}
	for name, tail := range map[string]io.Reader{
		"eof":           strings.NewReader(""),
		"one-byte":      strings.NewReader("\x00"),
		"duplicate-end": strings.NewReader("\x00\x00"),
		"another-frame": strings.NewReader("\x00\x01z\x00\x00"),
		"reset":         iotest.ErrReader(syscall.ECONNRESET),
		"timeout":       iotest.ErrReader(os.ErrDeadlineExceeded),
	} {
		t.Run(name, func(t *testing.T) {
			frame := newRefusalFrameReader(io.MultiReader(strings.NewReader(input), tail))
			if n, err := io.Copy(io.Discard, frame); err != nil || n != 9 {
				t.Fatal("logical EOF did not stop at the terminal frame")
			}
			if (frame.finish() == nil) != (name == "eof") {
				t.Fatal("physical close result did not match the tail")
			}
			if frame.finish() == nil {
				t.Fatal("a second finish succeeded")
			}
		})
	}
}
