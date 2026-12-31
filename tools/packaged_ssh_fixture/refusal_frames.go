package main

import (
	"encoding/binary"
	"io"
	"net"
)

// Only the standalone negative exchange frames the guest's upload. The
// terminal record follows real EOF from the local SSH client. This keeps
// the guest's runner socket writable until the server FIN reaches Android.
// The ordinary exchange, the download and the TUN peer remain raw SSH.
type refusalFrames struct {
	net.Conn
	payload                 [8192]byte
	pending                 []byte
	total                   int
	ended, failed, finished bool
}

// Reject physical EOF (even between frames), short or non-progress reads
// and resets. The TCP connection already has a single absolute deadline.
func (f *refusalFrames) exact(p []byte) bool {
	for len(p) > 0 {
		n, err := f.Conn.Read(p)
		if n <= 0 || err != nil {
			return false
		}
		p = p[n:]
	}
	return true
}

func (f *refusalFrames) Read(p []byte) (int, error) {
	if f.failed || f.finished {
		return 0, errProtocol
	}
	if f.ended {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(f.pending) == 0 {
		f.failed = true
		var header [2]byte
		if !f.exact(header[:]) {
			return 0, errProtocol
		}
		size := int(binary.BigEndian.Uint16(header[:]))
		const prefix = "SSH-2.0-"
		if size == 0 {
			if f.total <= len(prefix) {
				return 0, errProtocol
			}
			f.ended, f.failed = true, false
			return 0, io.EOF
		}
		if size > len(f.payload) || f.total+size > refusalLimit || (f.total == 0 && size != len(prefix)) {
			return 0, errProtocol
		}
		data := f.payload[:size]
		if !f.exact(data) || (f.total == 0 && string(data) != prefix) {
			return 0, errProtocol
		}
		f.total += size
		f.pending = data
		f.failed = false
	}
	n := copy(p, f.pending)
	f.pending = f.pending[n:]
	return n, nil
}

// After the server sends FIN, Android must explicitly half-close the real
// upload. No extra data, timeout or reset is a valid acknowledgement.
func (f *refusalFrames) finish() error {
	if f.finished {
		return errProtocol
	}
	f.finished = true
	if f.failed || !f.ended {
		return errProtocol
	}
	var extra [1]byte
	if n, err := f.Conn.Read(extra[:]); n != 0 || err != io.EOF {
		return errProtocol
	}
	return nil
}
