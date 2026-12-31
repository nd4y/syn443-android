// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/netbirdio/netbird/client/embed"
	combined "github.com/netbirdio/netbird/combined/cmd"
	management "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	netbird "io.syn443/engine-netbird"
)

const (
	hostedFixtureEnv = "SYN443_HOSTED_NETBIRD_FIXTURE"
	hostedRoleEnv    = "SYN443_HOSTED_NETBIRD_ROLE"
	hostedServerAddr = "127.0.0.1:17001"
	hostedServerURL  = "https://" + hostedServerAddr
)

func TestHostedNetBirdEmergencyRelay(t *testing.T) {
	requireHostedNetBirdIsolation(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	t.Cleanup(cancel)
	root := t.TempDir()
	ca, firstKey, secondKey := prepareHostedNetBird(t, ctx, root)
	t.Setenv("SSL_CERT_FILE", filepath.Join(root, "server.crt"))
	t.Setenv("XDG_CONFIG_HOME", root)
	t.Setenv("XDG_STATE_HOME", root)
	t.Setenv("XDG_CACHE_HOME", root)

	hostedNetBirdChild(t, ctx, root, "server")
	// Both peers also prove setup-key login on the actual management
	// protocol. A listener alone receives no named test result.
	hostedUntil(t, ctx, "local management did not return a server key over TLS", func() bool {
		return hostedManagementLive(ctx, ca)
	})
	writeHostedPrivate(t, filepath.Join(root, "peer.key"), []byte(secondKey))
	hostedNetBirdChild(t, ctx, root, "managed-router-peer")
	var ready hostedPeerReady
	hostedUntil(t, ctx, "second SDK peer did not publish both userspace listeners", func() bool {
		raw, err := os.ReadFile(filepath.Join(root, "peer.ready"))
		if err != nil || len(raw) > 256 || json.Unmarshal(raw, &ready) != nil {
			return false
		}
		endpoints := ready.Endpoints
		return endpoints[0].Addr().Is4() && endpoints[0].Addr() == endpoints[1].Addr() &&
			!endpoints[0].Addr().IsLoopback() && endpoints[0].Port() != 0 && endpoints[1].Port() != 0 &&
			endpoints[0].Port() != endpoints[1].Port()
	})
	endpoints := ready.Endpoints
	peerDNS := newHostedPeerDNS(t, ready.Name)

	entry, _ := vlessWire(t, "tls")
	// Observe real encrypted bytes at the loopback entrance to the registered
	// VLESS server. No application payload or identity is written to logs.
	vlessPort, ok := entry["server_port"].(int)
	if !ok {
		t.Fatal("invalid VLESS server fixture")
	}
	ingress := newHostedIngress(t, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(vlessPort)))
	entry["server_port"] = ingress.listener.Addr().(*net.TCPAddr).Port
	owner := sha256.Sum256([]byte("syn443-hosted-managed-peer-a"))
	namespace := "managed-netbird/" + base64.RawURLEncoding.EncodeToString(owner[:])
	directory := filepath.Join(root, namespace)
	t.Log("SYN443_HOSTED_EMERGENCY start")
	started := time.Now()
	outcome := "failed"
	var measured time.Duration
	finished := false
	defer func() {
		if !finished {
			if ctx.Err() == context.DeadlineExceeded {
				outcome = "timeout"
			}
			measured = time.Since(started)
		}
		t.Logf("SYN443_HOSTED_EMERGENCY %s %d", outcome, (measured+time.Millisecond-1)/time.Millisecond)
	}()
	overlay := map[string]any{
		"type": "netbird", "tag": "mesh", "connection_mode": "vless", "detour": "exit",
		"management_url": hostedServerURL, "setup_key": firstKey,
		"hostname": "hosted-peer-a", "state_directory": directory, "managed_namespace": namespace,
	}
	box, boxCtx := wireNetworkBoxWithResolver(t, nil, []map[string]any{
		entry, overlay,
		{"type": "selector", "tag": "inner", "outbounds": []string{"mesh"}},
		{"type": "selector", "tag": "outer", "outbounds": []string{"inner"}},
	}, hostedManagedNetwork(t, peerDNS, endpoints[0].Addr(), root), dnsProtector{exchange: peerDNS.physical})
	mesh, ok := box.Outbound().Outbound("mesh")
	if !ok {
		t.Fatal("registered NetBird outbound missing")
	}
	routed := trackHostedManagedRoute(t, box.Router(), mesh, endpoints[0].Addr(), peerDNS.name)
	if !waitHosted(ctx, func() bool {
		return hostedRelayPeer(endpoints[0].Addr())
	}) {
		outcome = "timeout"
		t.Fatal("management, signal and the same relayed SDK peer were not observed")
	}

	before := ingress.forwarded.Load()
	t.Run("first_overlay_endpoint", func(t *testing.T) {
		defer func() {
			if outcome != "measured" {
				measured = time.Since(started)
			}
			finished = true
		}()
		probeCtx, cancelProbe := context.WithTimeout(ctx, 5*time.Second)
		defer cancelProbe()
		if !hostedProbe(probeCtx, mesh, endpoints[0], 1) {
			if probeCtx.Err() == context.DeadlineExceeded {
				outcome = "timeout"
			}
			t.Fatal("first nonce was not returned through the overlay")
		}
		received := time.Since(started)
		if hostedDeliveryCount(root, 1) != 1 {
			t.Fatal("first SDK listener did not receive exactly one nonce")
		}
		if !hostedRelayPeer(endpoints[0].Addr()) || ingress.forwarded.Load() <= before {
			t.Fatal("first nonce lacks relay and VLESS ingress evidence")
		}
		outcome, measured = "measured", received
	})
	var sender netip.Addr
	t.Run("second_overlay_endpoint", func(t *testing.T) {
		if !hostedProbeFrom(ctx, mesh, endpoints[1], 2, &sender) {
			t.Fatal("second nonce was not returned through the overlay")
		}
		if hostedDeliveryCount(root, 2) != 1 {
			t.Fatal("second SDK listener did not receive exactly one nonce")
		}
	})
	if !hostedRelayPeer(endpoints[0].Addr()) || ingress.forwarded.Load() <= before {
		t.Fatal("successful endpoint probes lack corroborating relay and VLESS ingress evidence")
	}
	t.Run("managed_peer_dns", func(t *testing.T) {
		if !sender.Is4() || !sender.IsGlobalUnicast() || sender == endpoints[0].Addr() {
			t.Fatal("invalid managed peer route")
		}
		// Pin the authenticated TCP source once for all DNS and UDP checks.
		// Neither client-side name lookup nor a second dial may replace it.
		writeHostedPrivate(t, filepath.Join(root, "accepted"), []byte(sender.String()))
		routed.check(t, ctx, root, sender, endpoints[0].Addr(), peerDNS, ingress, hostedRouted)
		resolved := peerDNS.verify(t, ctx, boxCtx, endpoints[0].Addr())
		// Use the routed answer for an independent exchange on the second
		// listener. A matching record alone does not demonstrate delivery.
		target := netip.AddrPortFrom(resolved, endpoints[1].Port())
		start := ingress.forwarded.Load()
		var observed netip.Addr
		if hostedDeliveryCount(root, 1) != 1 || hostedDeliveryCount(root, 2) != 1 ||
			!hostedProbeFrom(ctx, mesh, target, 2, &observed) || observed != sender || hostedDeliveryCount(root, 2) != 2 ||
			hostedDeliveryCount(root, 1) != 1 || ingress.forwarded.Load() <= start ||
			!hostedPeerAssignment(resolved, "vless", "exit", true, peerDNS.name) {
			t.Fatal("routed peer DNS reply did not reach the assigned listener")
		}
		routed.check(t, ctx, root, sender, resolved, peerDNS, ingress, hostedNamed)
		routed.verifyNumericDNS(t, ctx, boxCtx, root, sender, peerDNS, ingress)
	})
	if t.Failed() {
		// A partial matrix cannot satisfy the post-cut delivery counts.
		return
	}
	// Capture live registration before cutting the control transport. The
	// emergency timing interval already ended with the first verified echo.
	evidence := hostedManagedEvidence(t, ctx, namespace)
	requireHostedSetupAttempt(t, directory, evidence)
	t.Run("closed_vless_no_direct_fallback", func(t *testing.T) {
		ingress.close()
		if !hostedManagementLive(ctx, ca) {
			t.Fatal("fixture management unexpectedly stopped with the VLESS entrance")
		}
		if hostedProbe(ctx, mesh, endpoints[0], 1) || hostedDeliveryCount(root, 1) != 1 {
			t.Fatal("a fresh overlay nonce crossed after closing the only VLESS entrance")
		}
		peerDNS.verifyAfterCut(t, ctx, boxCtx, endpoints[0].Addr())
		routed.requireNumericCut(t, ctx, boxCtx, root, peerDNS)
		if !routed.counts(root, hostedRouteCount) || !hostedResolutionComplete(root) ||
			hostedDeliveryCount(root, 1) != 1 || hostedDeliveryCount(root, 2) != 2 {
			t.Fatal("managed route changed after VLESS closed")
		}
	})
	if t.Failed() {
		return
	}
	t.Run("managed_identity_restart_without_key", func(t *testing.T) {
		// Record only closed milestones. Raw SDK reports remain in the
		// isolated fixture, even if a keyless restart never becomes ready.
		seen := make(map[string]bool)
		stage := func(value string) {
			if !seen[value] {
				seen[value] = true
				t.Log("managed restart:", value)
			}
		}
		requireStoppedOverlay(t, box.Close)
		stage("owner-stopped")
		peerDNS.requireAssignment(t, endpoints[0].Addr(), "", false)
		if netbird.ManagedRegistrationProof() != "{}" {
			t.Fatal("stopped managed owner retained a live registration")
		}
		hostedUntil(t, ctx, "closed VLESS entrance did not drain", func() bool {
			ingress.mu.Lock()
			defer ingress.mu.Unlock()
			return ingress.closed && len(ingress.active) == 0
		})
		drained := ingress.forwarded.Load()
		stage("entrance-drained")

		// The only interface is loopback. Direct here means the SDK can
		// reach the local control and relay services without a VLESS hop.
		// The bridge resolves numeric literals itself. Deny all DNS queries.
		previousResolver := netbird.PhysicalResolver
		t.Cleanup(func() { netbird.PhysicalResolver = previousResolver })
		installOverlayPlatform(dnsProtector{exchange: func([]byte) ([]byte, error) {
			return nil, net.ErrClosed
		}})
		restored := wireBox(t, map[string]any{
			"type": "netbird", "tag": "mesh", "connection_mode": "direct",
			"management_url": hostedServerURL, "hostname": "hosted-peer-a",
			"state_directory": directory, "managed_namespace": namespace, "recover_existing": true,
		})
		direct, ok := restored.Outbound().Outbound("mesh")
		if !ok {
			t.Fatal("missing restored managed outbound")
		}
		stage("outbound-ready")
		ready := func() bool {
			observeCycleSender(stage, endpoints[0].Addr(), "direct", "")
			var status struct {
				Reason string `json:"reason"`
			}
			if json.Unmarshal([]byte(netbird.DeferredStatus()), &status) == nil {
				switch status.Reason {
				case "identity_unavailable", "retry_checkpoint_invalid", "capability_invalid":
					stage("reason-" + status.Reason)
				}
			}
			// A relay service can remain connected while the peer uses P2P.
			// Require this specific peer to use the preferred path before
			// and after the echo. The VLESS phase above still requires relay.
			return hostedPeerTransport(endpoints[0].Addr(), "direct", "", false)
		}
		hostedUntil(t, ctx, "managed peer did not reconnect over P2P without VLESS", ready)
		requireHostedSetupAttempt(t, directory, evidence)
		if hostedManagedEvidence(t, ctx, namespace) != evidence {
			t.Fatal("managed peer identity changed across transport restart")
		}
		stage("identity-confirmed")
		// No retry: a late delivery from the denied probe or a duplicate
		// during recovery must not count as a successful restart.
		if hostedDeliveryCount(root, 1) != 1 || hostedDeliveryCount(root, 2) != 2 ||
			!hostedProbe(ctx, direct, endpoints[0], 1) ||
			hostedDeliveryCount(root, 1) != 2 || hostedDeliveryCount(root, 2) != 2 ||
			!ready() || ingress.forwarded.Load() != drained || !routed.counts(root, hostedRouteCount) || !hostedResolutionComplete(root) ||
			peerDNS.controls.Load() != 1 || peerDNS.unexpected.Load() != 0 {
			t.Fatal("managed restart did not prove one fresh delivery with VLESS closed")
		}
	})
}

// Read the SDK recorder on a disposable worker, as the controller does.
// Only compare the receipt in memory. Never print it, even on failure.
func hostedManagedEvidence(t *testing.T, parent context.Context, namespace string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	result := make(chan string, 1)
	go func() { result <- netbird.ManagedRegistrationProof() }()
	var proof map[string]string
	select {
	case raw := <-result:
		if json.Unmarshal([]byte(raw), &proof) != nil || len(proof) != 2 || proof["namespace"] != namespace {
			t.Fatal("missing or unbound managed registration")
		}
	case <-ctx.Done():
		t.Fatal("managed registration read timed out")
	}
	evidence := proof["identityEvidence"]
	digest, err := base64.RawURLEncoding.DecodeString(evidence)
	if err != nil || len(digest) != sha256.Size || base64.RawURLEncoding.EncodeToString(digest) != evidence {
		t.Fatal("invalid managed identity evidence")
	}
	return evidence
}

// Each embedded SDK is owned by a distinct process because its underlay and
// environment are process-global. The combined server is the pinned upstream
// binary entry point, with its real management, signal and authenticated relay.
func TestHostedNetBirdChild(t *testing.T) {
	requireHostedNetBirdIsolation(t)
	switch role := os.Getenv(hostedRoleEnv); role {
	case "server":
		combined.RootCmd().SetArgs([]string{"--config", "combined.json"})
		if err := combined.Execute(); err != nil {
			t.Fatal("combined server exited unsuccessfully")
		}
	case "peer", "local-peer", "managed-router-peer":
		runHostedReceiver(t, role)
	default:
		t.Fatal("unknown fixture child role")
	}
}

func requireHostedNetBirdIsolation(t *testing.T) {
	t.Helper()
	if os.Getenv(hostedFixtureEnv) != "1" {
		t.Fatal("run this fixture only in the dedicated hosted test")
	}
	interfaces, err := net.Interfaces()
	if err != nil || os.Geteuid() == 0 || len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("fixture requires a non-root process with only loopback available")
	}
}

func hostedNetBirdChild(t *testing.T, ctx context.Context, dir, role string) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("cannot locate the test executable")
	}
	command := exec.CommandContext(ctx, binary, "-test.run=^TestHostedNetBirdChild$", "-test.timeout=110s")
	command.Dir = dir
	command.Env = append(os.Environ(), hostedRoleEnv+"="+role)
	// Upstream verbose logs may include ephemeral bootstrap material.
	command.Stdout, command.Stderr = io.Discard, io.Discard
	if err := command.Start(); err != nil {
		t.Fatal("cannot start fixture child")
	}
	exited := make(chan error, 1)
	go func() { exited <- command.Wait() }()
	t.Cleanup(func() {
		select {
		case <-exited:
			t.Errorf("fixture child %s exited before teardown", role)
			return
		default:
		}
		_ = command.Process.Signal(os.Interrupt)
		select {
		case <-exited:
		case <-time.After(3 * time.Second):
			_ = command.Process.Kill()
			<-exited
		}
	})
}

func runHostedReceiver(t *testing.T, role string) {
	key, err := os.ReadFile("peer.key")
	if err != nil || len(key) != 36 {
		t.Fatal("invalid disposable receiver registration")
	}
	if err := os.Remove("peer.key"); err != nil {
		t.Fatal("cannot retire disposable receiver registration file")
	}
	port := 0
	lazy := false
	peer, err := embed.New(embed.Options{
		DeviceName: "hosted-peer-b", SetupKey: string(key), ManagementURL: hostedServerURL,
		WireguardPort: &port, LazyConnectionEnabled: &lazy, DisableIPv6: true, LogOutput: io.Discard,
	})
	if err != nil {
		t.Fatal("cannot construct second SDK peer")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	if err := peer.Start(ctx); err != nil {
		t.Fatal("second SDK peer did not start")
	}
	status, err := peer.Status()
	if err != nil {
		t.Fatal("second SDK peer did not report an overlay address")
	}
	ip, _, _ := strings.Cut(status.LocalPeerState.IP, "/")
	overlayAddress, err := netip.ParseAddr(ip)
	if err != nil || !overlayAddress.Is4() || overlayAddress.IsLoopback() {
		t.Fatal("second SDK peer did not report a valid overlay IPv4 address")
	}
	var ready hostedPeerReady
	for index, address := range []string{":18101", ":18102"} {
		listener, err := peer.ListenTCP(address)
		if err != nil {
			t.Fatal("cannot open userspace overlay listener")
		}
		defer listener.Close()
		_, port, err := net.SplitHostPort(listener.Addr().String())
		if err != nil {
			t.Fatal("second SDK listener did not report its port")
		}
		listeningPort, err := strconv.ParseUint(port, 10, 16)
		if err != nil || listeningPort == 0 {
			t.Fatal("second SDK listener did not report a valid port")
		}
		ready.Endpoints[index] = netip.AddrPortFrom(overlayAddress, uint16(listeningPort))
		go hostedEcho(listener, byte(index+1))
	}
	if role == "local-peer" {
		packet, err := peer.ListenUDP(":" + strconv.Itoa(hostedUDPPort))
		if err != nil {
			t.Fatal("cannot open userspace overlay UDP listener")
		}
		defer packet.Close()
		addr, ok := packet.LocalAddr().(*net.UDPAddr)
		if !ok || addr == nil || addr.Port != hostedUDPPort || !overlayAddress.IsGlobalUnicast() {
			t.Fatal("invalid userspace overlay UDP listener")
		}
		ready.UDP = netip.AddrPortFrom(overlayAddress, hostedUDPPort)
		go hostedUDPEcho(packet, overlayAddress, 3)
	}
	var pairs []hostedRoutedPair
	if role == "local-peer" || role == "managed-router-peer" {
		pairs = append(pairs, hostedRouted)
	}
	if role == "managed-router-peer" {
		pairs = append(pairs, hostedNamed)
		for i := range hostedResolvers {
			pairs = append(pairs, hostedNumericPair(i))
		}
	}
	for _, pair := range pairs {
		// Independent endpoints on the same assigned SDK peer. Publish ready
		// only after they can receive the routed challenges as well.
		stream, err := peer.ListenTCP(":" + strconv.Itoa(pair.tcpPort))
		if err != nil {
			t.Fatal("cannot open userspace overlay listener")
		}
		defer stream.Close()
		_, port, err := net.SplitHostPort(stream.Addr().String())
		if err != nil || port != strconv.Itoa(pair.tcpPort) {
			t.Fatal("second SDK listener did not report a valid port")
		}
		routed, err := peer.ListenUDP(":" + strconv.Itoa(pair.udpPort))
		if err != nil {
			t.Fatal("cannot open userspace overlay UDP listener")
		}
		defer routed.Close()
		addr, ok := routed.LocalAddr().(*net.UDPAddr)
		if !ok || addr == nil || addr.Port != pair.udpPort {
			t.Fatal("invalid userspace overlay UDP listener")
		}
		go hostedEcho(stream, pair.tcpID)
		go hostedUDPEcho(routed, overlayAddress, pair.udpID)
	}
	// Publish only an assignment from the receiver's own SDK recorder.
	// The sender independently checks the matching live peer in its roster.
	ready.Name = hostedDNSName(status.LocalPeerState.FQDN)
	if ready.Name == "" {
		waitHosted(ctx, func() bool {
			current, err := peer.Status()
			if err != nil || current.LocalPeerState.IP != status.LocalPeerState.IP {
				return false
			}
			ready.Name = hostedDNSName(current.LocalPeerState.FQDN)
			return ready.Name != ""
		})
	}
	if role == "managed-router-peer" {
		if ready.Name == "" {
			t.Fatal("invalid managed peer route")
		}
		cert, _, identity := wireTLS(t)
		// Only the synthetic certificate crosses the process boundary.
		writeHostedPrivate(t, "resolver.crt", []byte(cert))
		for i, protocol := range hostedResolvers {
			port := hostedResolverPort(i)
			reply := hostedResolverReply(i, ready.Name, overlayAddress)
			switch protocol {
			case "tcp", "tls", "https":
				listener, err := peer.ListenTCP(":" + strconv.Itoa(port))
				if err != nil {
					t.Fatal("cannot open userspace overlay listener")
				}
				defer listener.Close()
				_, bound, err := net.SplitHostPort(listener.Addr().String())
				if err != nil || bound != strconv.Itoa(port) {
					t.Fatal("invalid managed peer route")
				}
				if protocol == "tcp" {
					go serveHostedNumericTCP(listener, reply)
				} else {
					startHostedEncryptedTCP(t, protocol, listener, identity, reply)
				}
			case "udp", "quic", "h3":
				socket, err := peer.ListenUDP(":" + strconv.Itoa(port))
				if err != nil {
					t.Fatal("cannot open userspace overlay UDP listener")
				}
				defer socket.Close()
				bound, ok := socket.LocalAddr().(*net.UDPAddr)
				if !ok || bound == nil || bound.Port != port {
					t.Fatal("invalid userspace overlay UDP listener")
				}
				if protocol == "udp" {
					go serveHostedNumericUDP(socket, reply)
				} else {
					startHostedEncryptedUDP(t, protocol, socket, identity, reply)
				}
			default:
				t.Fatal("invalid managed peer route")
			}
		}
	}
	raw, err := json.Marshal(ready)
	if err != nil {
		t.Fatal("cannot encode deterministic test endpoints")
	}
	writeHostedPrivate(t, "peer.ready", raw)
	// The parent owns cancellation for both child processes.
	<-time.After(105 * time.Second)
}

func hostedEcho(listener net.Listener, label byte) {
	deliveries := 0
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		var nonce [24]byte
		if _, err := io.ReadFull(conn, nonce[:]); err == nil {
			deliveries++
			path := "endpoint." + strconv.Itoa(int(label)) + ".deliveries"
			if os.WriteFile(path, []byte(strconv.Itoa(deliveries)), 0o600) == nil &&
				(label < hostedNumericPair(0).tcpID || hostedNumericSender(conn.RemoteAddr())) {
				_, _ = conn.Write(append([]byte{label}, nonce[:]...))
			}
		}
		_ = conn.Close()
	}
}

func hostedDeliveryCount(root string, label int) int {
	raw, err := os.ReadFile(filepath.Join(root, "endpoint."+strconv.Itoa(label)+".deliveries"))
	if err != nil || len(raw) > 2 {
		return -1
	}
	deliveries, err := strconv.Atoi(string(raw))
	if err != nil {
		return -1
	}
	return deliveries
}

func hostedProbe(parent context.Context, mesh adapter.Outbound, endpoint netip.AddrPort, want byte) bool {
	return hostedProbeFrom(parent, mesh, endpoint, want, nil)
}

func hostedProbeFrom(parent context.Context, mesh adapter.Outbound, endpoint netip.AddrPort, want byte, sender *netip.Addr) bool {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	conn, err := mesh.DialContext(ctx, "tcp", M.ParseSocksaddr(endpoint.String()))
	if err != nil {
		return false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return false
	}
	if written, err := conn.Write(nonce[:]); err != nil || written != len(nonce) {
		return false
	}
	var reply [25]byte
	_, err = io.ReadFull(conn, reply[:])
	if err != nil || reply[0] != want || !bytes.Equal(reply[1:], nonce[:]) {
		return false
	}
	if sender != nil {
		// This is the established SDK stream, not the physical VLESS socket.
		local, ok := conn.LocalAddr().(*net.TCPAddr)
		if !ok || local == nil || local.Zone != "" || local.Port <= 0 || local.Port > 65535 {
			return false
		}
		*sender = local.AddrPort().Addr().Unmap()
	}
	return true
}

func hostedUntil(t *testing.T, parent context.Context, failure string, check func() bool) {
	t.Helper()
	if !waitHosted(parent, check) {
		t.Fatal(failure)
	}
}

func waitHosted(parent context.Context, check func() bool) bool {
	ctx, cancel := context.WithTimeout(parent, 35*time.Second)
	defer cancel()
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for !check() {
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
	}
	return true
}

func hostedManagementLive(parent context.Context, ca *x509.CertPool) bool {
	return hostedManagementAt(parent, ca, hostedServerAddr)
}

func hostedManagementAt(parent context.Context, ca *x509.CertPool, address string) bool {
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	transport := credentials.NewTLS(&tls.Config{RootCAs: ca, MinVersion: tls.VersionTLS12})
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(transport), grpc.WithNoProxy())
	if err != nil {
		return false
	}
	defer conn.Close()
	key, err := management.NewManagementServiceClient(conn).GetServerKey(ctx, &management.Empty{})
	return err == nil && key.GetKey() != ""
}

func hostedRelayPeer(address netip.Addr) bool {
	return hostedPeerTransport(address, "vless", "exit", true)
}

func hostedPeerTransport(address netip.Addr, mode, proxy string, relayed bool) bool {
	return hostedPeerAssignment(address, mode, proxy, relayed, "")
}

func hostedPeerAssignment(address netip.Addr, mode, proxy string, relayed bool, name string) bool {
	return hostedPeerOnPath(address, mode, proxy, relayed, name, "", time.Time{})
}

func hostedPeerOnPath(address netip.Addr, mode, proxy string, relayed bool, name, group string, after time.Time) bool {
	var status struct {
		Phase     string `json:"phase"`
		PeerState struct {
			Mode          string    `json:"mode"`
			Management    bool      `json:"management_connected"`
			Signal        bool      `json:"signal_connected"`
			SelectedProxy string    `json:"selected_proxy"`
			ProxyGroup    string    `json:"proxy_group"`
			Sampled       time.Time `json:"sampled_at"`
			Active        bool      `json:"active"`
			Tag           string    `json:"tag"`
			TCPPath       *struct {
				State string `json:"state"`
				Count int    `json:"count"`
				Proxy string `json:"proxy"`
			} `json:"tcp_path"`
			Peers []struct {
				IP            string `json:"ip"`
				IPValid       bool   `json:"ip_valid"`
				FQDN          string `json:"fqdn"`
				FQDNTruncated *bool  `json:"fqdn_truncated"`
				State         string `json:"state"`
				Relayed       *bool  `json:"relayed"`
			} `json:"peers"`
		} `json:"peer_state"`
	}
	if json.Unmarshal([]byte(netbird.DeferredStatus()), &status) != nil {
		return false
	}
	peerState := status.PeerState
	if status.Phase != "Started" || peerState.Mode != mode || peerState.SelectedProxy != proxy || !peerState.Management || !peerState.Signal {
		return false
	}
	// Bind freshness and the selected transport to the very same SDK view.
	if !after.IsZero() && (!peerState.Active || !peerState.Sampled.After(after)) {
		return false
	}
	if group != "" && (!peerState.Active || peerState.Tag != "mesh" || peerState.ProxyGroup != group || !peerState.Sampled.After(after)) {
		return false
	}
	// A group selection alone cannot certify an open TCP underlay.
	if mode == "vless" {
		path := peerState.TCPPath
		if path == nil || path.State != "single" || path.Count < 1 || path.Proxy != proxy {
			return false
		}
	} else if peerState.TCPPath != nil || peerState.ProxyGroup != "" {
		return false
	}
	for _, peer := range peerState.Peers {
		ip, _, _ := strings.Cut(peer.IP, "/")
		if ip == address.String() && peer.State == "connected" && peer.Relayed != nil && *peer.Relayed == relayed {
			return name == "" || len(peerState.Peers) == 1 && peer.IPValid && peer.FQDNTruncated != nil &&
				!*peer.FQDNTruncated && hostedDNSName(peer.FQDN) == name
		}
	}
	return false
}

type hostedIngress struct {
	listener  net.Listener
	forwarded atomic.Int64
	nextProbe *atomic.Int64 // protected by mu, consumed by a single loopback URLTest dial
	mu        sync.Mutex
	closed    bool
	active    map[net.Conn]struct{}
}

func newHostedIngress(t *testing.T, target netip.AddrPort) *hostedIngress {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("cannot start isolated VLESS entrance")
	}
	ingress := &hostedIngress{listener: listener, active: make(map[net.Conn]struct{})}
	t.Cleanup(ingress.close)
	go ingress.serve(target.String())
	return ingress
}

func (i *hostedIngress) serve(target string) {
	for {
		client, err := i.listener.Accept()
		if err != nil {
			return
		}
		i.mu.Lock()
		if i.closed {
			i.mu.Unlock()
			_ = client.Close()
			return
		}
		i.active[client] = struct{}{}
		counter := &i.forwarded
		if i.nextProbe != nil {
			counter, i.nextProbe = i.nextProbe, nil
		}
		i.mu.Unlock()
		go i.forward(client, target, counter)
	}
}

func (i *hostedIngress) forward(client net.Conn, target string, counter *atomic.Int64) {
	defer func() {
		_ = client.Close()
		i.mu.Lock()
		delete(i.active, client)
		i.mu.Unlock()
	}()
	backend, err := net.DialTimeout("tcp", target, time.Second)
	if err != nil {
		return
	}
	defer backend.Close()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(client, backend)
		_ = client.Close()
		close(done)
	}()
	_, _ = io.Copy(hostedCountWriter{backend, counter}, client)
	_ = backend.Close()
	<-done
}

func (i *hostedIngress) close() {
	_ = i.listener.Close()
	i.mu.Lock()
	defer i.mu.Unlock()
	i.closed = true
	for conn := range i.active {
		_ = conn.Close()
	}
}

type hostedCountWriter struct {
	io.Writer
	bytes *atomic.Int64
}

func (w hostedCountWriter) Write(data []byte) (int, error) {
	n, err := w.Writer.Write(data)
	w.bytes.Add(int64(n))
	return n, err
}
