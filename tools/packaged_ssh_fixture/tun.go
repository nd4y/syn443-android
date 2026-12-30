package main

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// Every connection is accepted on the same loopback listener via adb reverse.
// DNS1 is the return link to the test APK's own TLS server. Its port assertion
// identifies a different, deliberately idle listener that catches direct dials.
// Neither the port assertion nor any SSH argument is ever dialled by this peer.
func serveTun(listener *net.TCPListener, host ssh.Signer, pin string) {
	back, err := listener.AcceptTCP()
	if err != nil {
		fail("tun_accept")
	}
	defer back.Close()
	end := time.Now().Add(75 * time.Second)
	var header [6]byte
	if listener.SetDeadline(end) != nil || back.SetDeadline(end) != nil {
		fail("tun_deadline")
	}
	if _, err := io.ReadFull(back, header[:]); err != nil || string(header[:4]) != "DNS1" {
		fail("tun_header")
	}
	target := uint32(binary.BigEndian.Uint16(header[4:]))
	if target < 1024 {
		fail("tun_target")
	}
	ack(back)

	valid := acceptTun(listener, end)
	defer valid.Close()
	server, channels, requests := authenticate(valid, host, pin, true, end)
	defer server.Close()
	limit := time.NewTimer(time.Until(end))
	defer limit.Stop()
	channel, channelRequests, _ := openForward(channels, requests, limit, target)

	var workers sync.WaitGroup
	var upload, download atomic.Bool
	workers.Go(func() { drain(channels, requests, channelRequests, limit) })
	workers.Go(func() { relayTun(back, channel, &upload) })
	workers.Go(func() { relayTun(channel, back, &download) })

	// Only the matching pin can open a channel. Gate the invalid trial on
	// receipt of a correct answer in the AVD and TLS bytes in both directions.
	barrier := acceptTun(listener, end)
	expectMarker(barrier, "PIN2")
	if !upload.Load() || !download.Load() {
		fail("tun_missing_tls")
	}
	ack(barrier)
	barrier.Close()

	// A repeated attempt cannot authenticate either. The barrier is only
	// acknowledged after at least one signed exchange failed before auth.
	denials := 0
	confirmed := false
	var stop *net.TCPConn
	for stop == nil {
		c := acceptTun(listener, end)
		input := bufio.NewReader(c)
		prefix, err := input.Peek(4)
		if err != nil {
			fail("tun_prefix")
		}
		switch string(prefix) {
		case "BAD2":
			if confirmed || denials == 0 {
				fail("tun_missing_denial")
			}
			expectMarker(input, "BAD2")
			ack(c)
			c.Close()
			confirmed = true
		case "STOP":
			if !confirmed {
				fail("tun_early_stop")
			}
			expectMarker(input, "STOP")
			stop = c
		case "SSH-":
			// A UDP timeout in the test app can precede the resolver's last
			// retry. Even after BAD2 every trial must stop before authentication.
			if denials >= 4 {
				fail("tun_excess_dials")
			}
			deadline := time.Now().Add(attemptLimit)
			if deadline.After(end) {
				deadline = end
			}
			if c.SetDeadline(deadline) != nil {
				fail("tun_wrong_deadline")
			}
			authenticate(&peekConn{Conn: c, input: input}, host, pin, false, deadline)
			c.Close()
			denials++
		default:
			fail("tun_unexpected_dial")
		}
	}
	// The guest sends STOP after retiring the VPN. The outer listener
	// additionally rejects any connection queued after this point.
	defer stop.Close()
	server.Close()
	back.Close()
	workers.Wait()
	if !time.Now().Before(end) {
		fail("tun_timeout")
	}
	ack(stop)
}

type peekConn struct {
	net.Conn
	input *bufio.Reader
}

func (c *peekConn) Read(p []byte) (int, error) { return c.input.Read(p) }

func acceptTun(listener *net.TCPListener, end time.Time) *net.TCPConn {
	c, err := listener.AcceptTCP()
	if err != nil || c.SetDeadline(end) != nil {
		fail("tun_connection")
	}
	return c
}

func ack(c net.Conn) {
	if n, err := c.Write([]byte{1}); n != 1 || err != nil {
		fail("tun_ack")
	}
}

func expectMarker(r io.Reader, marker string) {
	var raw [4]byte
	if _, err := io.ReadFull(r, raw[:]); err != nil || string(raw[:]) != marker {
		fail("tun_marker")
	}
}

func relayTun(dst io.Writer, src io.Reader, observed *atomic.Bool) {
	buffer := make([]byte, 8192)
	total := 0
	for {
		n, err := src.Read(buffer)
		if n > 0 {
			total += n
			if total > 256*1024 {
				fail("tun_oversize")
			}
			if written, writeErr := dst.Write(buffer[:n]); written != n || writeErr != nil {
				// Closing either side can interrupt an idle TLS shutdown. Only
				// the guest's exact DNS answer and both barriers establish success.
				return
			}
			observed.Store(true)
		}
		if err != nil {
			return
		}
	}
}
