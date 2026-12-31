// Command packaged_ssh_fixture is a loopback-only CI peer. The destination
// carried in direct-tcpip is an assertion, never an address to connect to.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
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
		checkQuiet(listener)
	} else {
		port = attempt(listener, host, pin, "SYN1")
		attempt(listener, host, pin, "SYN2")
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

func checkQuiet(listener *net.TCPListener) {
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
	return w.write(p, w.signed.Load())
}

func (w *observedWire) write(p []byte, signed bool) (int, error) {
	n, err := w.Conn.Write(p)
	if errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
		w.disconnected.Store(true)
	}
	if signed && n > 0 && n == len(p) && err == nil {
		w.sent.Store(true)
	}
	return n, err
}

// On SYN2 the SSH implementation may close its connection after receiving
// SSH_MSG_DISCONNECT, before it reads the client's FIN. The attempt owns TCP.
// Close only fences new SSH calls. finish joins in-flight I/O under the same
// socket deadline before taking over the single reader and sending our FIN.
type refusalWire struct {
	*observedWire
	readMu, writeMu sync.Mutex
	closed, failed  atomic.Bool
	firstReply      atomic.Pointer[refusalReply]
	done, eof       bool
	received        int
	tail            []byte
}

// The peer may consume the reply and close before the first signed Write
// returns. Publish its start separately from proof of a complete write.
type refusalReply struct {
	done chan struct{}
}

func (w *refusalWire) waitForFirstReply() {
	// No I/O locks held here. The original TCP deadline bounds the write.
	if first := w.firstReply.Load(); first != nil {
		<-first.done
	}
}

const refusalLimit = len("SSH-2.0-") + 256*1024

func (w *refusalWire) Close() error {
	w.closed.Store(true)
	return nil
}

func (w *refusalWire) Read(p []byte) (int, error) {
	w.readMu.Lock()
	defer w.readMu.Unlock()
	if w.closed.Load() {
		return 0, net.ErrClosed
	}
	return w.read(p)
}

func (w *refusalWire) read(p []byte) (int, error) {
	if w.failed.Load() {
		return 0, errProtocol
	}
	if w.eof {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	// One byte beyond the limit distinguishes an exact fit from overflow.
	n, err := w.observedWire.Read(p[:min(len(p), refusalLimit-w.received+1)])
	// Record a provisional EOF or disconnect while the write is in flight.
	// finish still requires a full signed write and no transport failures.
	replyStarted := w.firstReply.Load() != nil
	w.received += n
	if w.received > refusalLimit || (n == 0 && err == nil) || (err != nil && (err != io.EOF || !replyStarted)) {
		w.failed.Store(true)
		return 0, errProtocol
	}
	if replyStarted && n > 0 {
		w.tail = append(w.tail, p[:n]...)
	}
	w.eof = err == io.EOF
	return n, err
}

func (w *refusalWire) Write(p []byte) (int, error) {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.closed.Load() {
		return 0, net.ErrClosed
	}
	signed := w.signed.Load()
	if signed && len(p) > 0 && w.firstReply.Load() == nil {
		first := &refusalReply{done: make(chan struct{})}
		w.firstReply.Store(first)
		defer close(first.done)
	}
	n, err := w.observedWire.write(p, signed)
	if err != nil || n != len(p) {
		w.failed.Store(true)
	}
	return n, err
}

// The rejected host key precedes the client's NEWKEYS. After the server
// reply the only optional client data is one complete disconnect packet.
func refusalTail(p []byte) bool {
	if len(p) == 0 {
		return true
	}
	if len(p) < 16 || len(p)%8 != 0 || binary.BigEndian.Uint32(p) != uint32(len(p)-4) {
		return false
	}
	padding := int(p[4])
	if padding < 4 || 6+padding > len(p) || p[5] != 1 {
		return false
	}
	var message struct {
		Reason      uint32
		Description string
		Language    string
	}
	return ssh.Unmarshal(p[6:len(p)-padding], &message) == nil
}

func (w *refusalWire) finish(closeWrite func() error, end time.Time) bool {
	w.closed.Store(true)
	w.readMu.Lock()
	defer w.readMu.Unlock()
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.done || w.failed.Load() || !w.sent.Load() || w.prefix != "" || w.received <= len("SSH-2.0-") {
		return false
	}
	w.done = true
	defer func() { clear(w.tail); w.tail = nil }()
	var buffer [4096]byte
	for !w.eof {
		if !time.Now().Before(end) {
			return false
		}
		if _, err := w.read(buffer[:]); err != nil && err != io.EOF {
			return false
		}
	}
	return refusalTail(w.tail) && time.Now().Before(end) && closeWrite() == nil && time.Now().Before(end)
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

	if marker == "SYN2" {
		upload := &refusalFrames{Conn: c}
		authenticatePeer(upload, host, pin, false, end, c.CloseWrite)
		if upload.finish() != nil || !time.Now().Before(end) {
			fail("wrong_pin_eof")
		}
		checkQuiet(listener)
		return 0
	}
	server, channels, requests := authenticate(c, host, pin, true, end)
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
	return authenticatePeer(c, host, pin, allow, end, nil)
}

func authenticatePeer(c net.Conn, host ssh.Signer, pin string, allow bool, end time.Time, closeWrite func() error) (*ssh.ServerConn, <-chan ssh.NewChannel, <-chan *ssh.Request) {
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
	var transport net.Conn = wire
	var refusal *refusalWire
	if !allow && closeWrite != nil {
		refusal = &refusalWire{observedWire: wire}
		transport = refusal
	}
	server, channels, requests, err := ssh.NewServerConn(transport, config)
	if !allow {
		if refusal != nil {
			refusal.waitForFirstReply()
		}
		var timeout net.Error
		if err == nil || server != nil || authAttempted || !wire.sent.Load() ||
			!time.Now().Before(end) || errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
			fail("wrong_pin")
		}
		if refusal != nil {
			if !refusal.finish(closeWrite, end) {
				fail("wrong_pin_eof")
			}
		} else if !wire.disconnected.Load() {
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
