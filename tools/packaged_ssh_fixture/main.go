// Command packaged_ssh_fixture is a loopback-only CI peer. The destination
// carried in direct-tcpip is an assertion, never an address to connect to.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	lifetime     = 65 * time.Second
	attemptLimit = 12 * time.Second
	quiet        = 300 * time.Millisecond
	banner       = "SSH-2.0-SYN443-Fixture\r\n"
)

var errProtocol = errors.New("fixture_protocol")

func fail(code string) {
	fmt.Fprintln(os.Stderr, code)
	os.Exit(1)
}

func main() {
	tun := len(os.Args) == 2 && os.Args[1] == "tun"
	if !tun && len(os.Args) != 1 {
		fail("mode")
	}
	limit := lifetime
	if tun {
		// The single test may be anywhere in the 600-second lifecycle phase.
		limit = 620 * time.Second
	}
	watchdog := time.AfterFunc(limit, func() { fail("deadline") })
	defer watchdog.Stop()
	defer func() {
		if recover() != nil {
			fail("fixture_failure")
		}
	}()
	if runtime.GOOS != "linux" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("SYN443_CI_AVD") != "syn443-ci" {
		fail("environment")
	}
	_, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fail("key")
	}
	host, err := ssh.NewSignerFromKey(secret)
	if err != nil {
		fail("signer")
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fail("other_key")
	}
	wrong, err := ssh.NewPublicKey(other)
	if err != nil {
		fail("public_key")
	}
	pin := base64.StdEncoding.EncodeToString(host.PublicKey().Marshal())
	wrongPin := base64.StdEncoding.EncodeToString(wrong.Marshal())
	if pin == wrongPin {
		fail("duplicate_pin")
	}

	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		fail("listen")
	}
	defer listener.Close()
	if _, err := fmt.Printf("READY %d %s %s\n", listener.Addr().(*net.TCPAddr).Port, pin, wrongPin); err != nil {
		fail("ready")
	}
	var port uint32
	if tun {
		serveTun(listener, host, pin)
	} else {
		port = attempt(listener, host, pin, "SYN1")
		attempt(listener, host, pin, "SYN2")
	}
	if listener.SetDeadline(time.Now().Add(quiet)) != nil {
		fail("quiet_deadline")
	}
	extra, err := listener.AcceptTCP()
	if err == nil {
		extra.Close()
		fail("extra_connection")
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		fail("quiet_accept")
	}
	if tun {
		_, err = fmt.Println("PASS TUN")
	} else {
		_, err = fmt.Printf("PASS %d\n", port)
	}
	if err != nil {
		fail("pass")
	}
}

// Check the original client prefix without reading ahead of the server's
// version exchange. Signing alone does not mean the reply left the server.
type observedWire struct {
	net.Conn
	prefix                     string
	signed, sent, disconnected atomic.Bool
}

func (w *observedWire) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) {
		w.disconnected.Store(true)
	}
	if len(w.prefix) > 0 {
		k := min(len(w.prefix), n)
		if string(p[:k]) != w.prefix[:k] {
			return 0, errProtocol
		}
		w.prefix = w.prefix[k:]
	}
	return n, err
}

func (w *observedWire) Write(p []byte) (int, error) {
	signed := w.signed.Load()
	n, err := w.Conn.Write(p)
	if errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
		w.disconnected.Store(true)
	}
	if signed && n > 0 && n == len(p) && err == nil {
		w.sent.Store(true)
	}
	return n, err
}

type observedSigner struct {
	ssh.Signer
	signed *atomic.Bool
}

func (s observedSigner) Sign(random io.Reader, data []byte) (*ssh.Signature, error) {
	sig, err := s.Signer.Sign(random, data)
	if err == nil {
		s.signed.Store(true)
	}
	return sig, err
}

func attempt(listener *net.TCPListener, host ssh.Signer, pin, marker string) uint32 {
	c, err := listener.AcceptTCP()
	if err != nil {
		fail("accept")
	}
	defer c.Close()
	end := time.Now().Add(attemptLimit)
	if c.SetDeadline(end) != nil {
		fail("connection_deadline")
	}
	var preamble [4]byte
	if _, err := io.ReadFull(c, preamble[:]); err != nil || string(preamble[:]) != marker {
		fail("preamble")
	}

	first := marker == "SYN1"
	server, channels, requests := authenticate(c, host, pin, first, end)
	if !first {
		return 0
	}
	defer server.Close()
	limit := time.NewTimer(time.Until(end))
	defer limit.Stop()
	channel, channelRequests, port := openForward(channels, requests, limit, 0)
	if n, err := io.WriteString(channel, banner); err != nil || n != len(banner) {
		fail("banner")
	}
	_ = channel.Close()

	// The client can cache a transport after the channel closes. Bound its
	// lifetime, then drain the mux so buffered extra opens cannot pass.
	stop := time.AfterFunc(quiet, func() { _ = server.Close() })
	defer stop.Stop()
	drain(channels, requests, channelRequests, limit)
	if !time.Now().Before(end) {
		fail("connection_timeout")
	}
	return port
}

func authenticate(c net.Conn, host ssh.Signer, pin string, allow bool, end time.Time) (*ssh.ServerConn, <-chan ssh.NewChannel, <-chan *ssh.Request) {
	var authenticated, authAttempted bool
	config := &ssh.ServerConfig{
		MaxAuthTries: 1,
		AuthLogCallback: func(ssh.ConnMetadata, string, error) {
			authAttempted = true
		},
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			authAttempted = true
			if !allow || authenticated || meta.User() != "fixture" || !bytes.Equal(password, []byte(pin)) {
				return nil, errProtocol
			}
			authenticated = true
			return nil, nil
		},
	}
	wire := &observedWire{Conn: c, prefix: "SSH-2.0-"}
	config.AddHostKey(observedSigner{host, &wire.signed})
	server, channels, requests, err := ssh.NewServerConn(wire, config)
	if !allow {
		var timeout net.Error
		if err == nil || server != nil || authAttempted || !wire.sent.Load() || !wire.disconnected.Load() ||
			!time.Now().Before(end) || errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
			fail("wrong_pin")
		}
		return nil, nil, nil
	}
	if err != nil || !authenticated || !wire.sent.Load() {
		fail("handshake")
	}
	return server, channels, requests
}

func openForward(channels <-chan ssh.NewChannel, requests <-chan *ssh.Request, limit *time.Timer, expected uint32) (ssh.Channel, <-chan *ssh.Request, uint32) {
	var open ssh.NewChannel
	select {
	case open = <-channels:
	case <-requests:
		fail("global_request")
	case <-limit.C:
		fail("channel_timeout")
	}
	var target struct {
		Host       string
		Port       uint32
		Origin     string
		OriginPort uint32
	}
	if open == nil || open.ChannelType() != "direct-tcpip" || ssh.Unmarshal(open.ExtraData(), &target) != nil ||
		target.Host != "127.0.0.1" || target.Port < 1024 || target.Port > 65535 ||
		(expected != 0 && target.Port != expected) {
		fail("channel")
	}
	channel, channelRequests, err := open.Accept()
	if err != nil {
		fail("open")
	}
	return channel, channelRequests, target.Port
}

func drain(channels <-chan ssh.NewChannel, requests, channelRequests <-chan *ssh.Request, limit *time.Timer) {
	for channels != nil || requests != nil || channelRequests != nil {
		select {
		case _, ok := <-channels:
			if ok {
				fail("extra_channel")
			}
			channels = nil
		case _, ok := <-requests:
			if ok {
				fail("global_request")
			}
			requests = nil
		case _, ok := <-channelRequests:
			if ok {
				fail("channel_request")
			}
			channelRequests = nil
		case <-limit.C:
			fail("channel_timeout")
		}
	}
}
