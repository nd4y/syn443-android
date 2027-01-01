// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/netbirdio/netbird/client/embed"
	"github.com/netbirdio/netbird/client/iface"
	combined "github.com/netbirdio/netbird/combined/cmd"
	"github.com/pion/stun/v3"
	"github.com/sagernet/sing-box/protocol/group"
	M "github.com/sagernet/sing/common/metadata"
	netbird "io.syn443/engine-netbird"
)

const (
	directFixtureRole     = "SYN443_NETBIRD_DIRECT_ROLE"
	directControlHost     = "syn443-fixture-control"
	directControlIPA      = "192.0.2.2"
	directControlAddress  = directControlHost + ":17001"
	directControlURL      = "https://" + directControlAddress
	directFixtureState    = "/fixture/state"
	directProfileDir      = directFixtureState + "/sdk"
	directFixtureExchange = "/fixture/exchange"
	directCanaryPort      = 17901
	directSTUNAddress     = "127.0.0.1:3478"
)

var directFixtureSubnet = netip.MustParsePrefix("203.0.113.0/28")

type directSide struct {
	name, controlIP, peerControlIP, directIP, peerDirectIP string
}

var directA = directSide{"a", "192.0.2.3", "198.51.100.3", "203.0.113.2", "203.0.113.3"}
var directB = directSide{"b", "198.51.100.3", "192.0.2.3", "203.0.113.3", "203.0.113.2"}

func TestHostedNetBirdDirectNode(t *testing.T) {
	if os.Getenv(hostedFixtureEnv) != "1" || os.Geteuid() == 0 || os.Getenv("NB_ICE_FORCE_RELAY_CONN") != "" {
		t.Fatal("direct fixture requires an unprivileged isolated runner without forced relay")
	}
	schedule, defaults := os.LookupEnv("SYN443_NETBIRD_DEFAULT_SCHEDULE")
	if defaults && schedule != "1" {
		t.Fatal("invalid fixture schedule")
	}
	budget := 240 * time.Second
	if defaults {
		budget = 23 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	role := os.Getenv(directFixtureRole)
	if role == "a" || role == "b" {
		requireDirectSchedule(t, role, defaults)
	}
	if role == "server" || role == "a" || role == "b" {
		waitDirect(t, ctx, "runner did not verify the initial owned bridges", func() bool { return hasDirectMarker("topology.ready") })
	}
	switch role {
	case "prepare":
		requireHostedNetBirdIsolation(t)
		t.Run("owned_direct_candidates", verifyDirectFixtureCandidates)
		prepareDirectFixture(t, ctx)
	case "server":
		requireDirectAddresses(t, directControlIPA, "198.51.100.2")
		forward, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
		if err != nil || strings.TrimSpace(string(forward)) != "0" {
			t.Fatal("combined server must not forward IP between control networks")
		}
		t.Setenv("SSL_CERT_FILE", filepath.Join(directFixtureState, "server.crt"))
		combined.RootCmd().SetArgs([]string{"--config", filepath.Join(directFixtureState, "combined.json")})
		if err := combined.Execute(); err != nil {
			t.Fatal("combined direct fixture server failed")
		}
	case "a":
		runDirectFixturePeer(t, ctx, directA, defaults)
	case "b":
		runDirectFixturePeer(t, ctx, directB, defaults)
	default:
		t.Fatal("invalid isolated fixture role")
	}
}

// The long run must use the SDK defaults, including its initial detector
// settings. The fast run must keep the original overrides on the right peer.
func requireDirectSchedule(t *testing.T, role string, defaults bool) {
	t.Helper()
	monitor := ""
	if role == "b" {
		monitor = "2"
	}
	for name, fast := range map[string]string{
		"NB_ICE_KEEP_ALIVE_INTERVAL_SEC":  "1",
		"NB_ICE_DISCONNECTED_TIMEOUT_SEC": "5",
		"NB_ICE_FAILED_TIMEOUT_SEC":       "10",
		"NB_ICE_MONITOR_PERIOD":           monitor,
	} {
		value, present := os.LookupEnv(name)
		if defaults || fast == "" {
			if present {
				t.Fatal("unexpected SDK scheduling override", name)
			}
		} else if !present || value != fast {
			t.Fatal("missing or changed quick fixture setting", name)
		}
	}
	if defaults {
		writeDirectMarker(t, role+".defaults")
	}
}

func prepareDirectFixture(t *testing.T, ctx context.Context) {
	t.Helper()
	server := filepath.Join(directFixtureState, "server")
	// The pinned combined server defaults an empty port list to 3478 on
	// both control links. That lets STUN reflect a control address even
	// though host discovery already excludes the control interface. Give
	// peers an explicit loopback-only STUN target in their own namespaces.
	// Only the default-schedule run answers this address inside each peer.
	stuns := []map[string]string{{"uri": "stun:" + directSTUNAddress}}
	_, keyA, keyB := prepareHostedNetBirdOn(t, ctx, server, directFixtureState, "0.0.0.0:17001", directControlURL, directControlHost, stuns)
	var selected struct {
		Server struct {
			Stuns     []struct{ URI string }
			StunPorts []int
		}
	}
	config, err := os.ReadFile(filepath.Join(server, "combined.json"))
	if err != nil || json.Unmarshal(config, &selected) != nil || len(selected.Server.StunPorts) != 0 ||
		len(selected.Server.Stuns) != 1 || selected.Server.Stuns[0].URI != "stun:"+directSTUNAddress {
		t.Fatal("unexpected direct fixture STUN configuration")
	}
	ca, err := os.ReadFile(filepath.Join(server, "server.crt"))
	if err != nil {
		t.Fatal("cannot stage trust for isolated peers")
	}
	for _, peer := range []struct{ name, key string }{{"a", keyA}, {"b", keyB}} {
		root := filepath.Join(directFixtureState, peer.name)
		writeHostedPrivate(t, filepath.Join(root, "setup.key"), []byte(peer.key))
		writeHostedPrivate(t, filepath.Join(root, "local-ca.crt"), ca)
	}
}

func runDirectFixturePeer(t *testing.T, ctx context.Context, side directSide, defaults bool) {
	t.Helper()
	interfaces := requireDirectAddresses(t, side.controlIP, side.directIP)
	controlInterface := interfaces[side.controlIP]
	if strings.HasPrefix(interfaces[side.directIP], controlInterface) {
		t.Fatal("fixture control exclusion would also match the direct interface")
	}
	if side.name == "b" {
		writeDirectFixtureProfile(t, controlInterface)
	}
	t.Setenv("SSL_CERT_FILE", filepath.Join(directFixtureState, "local-ca.crt"))
	root, err := os.ReadFile(filepath.Join(directFixtureState, "local-ca.crt"))
	ca := x509.NewCertPool()
	if err != nil || !ca.AppendCertsFromPEM(root) {
		t.Fatal("isolated peer CA is invalid")
	}
	keyPath := filepath.Join(directFixtureState, "setup.key")
	key, err := os.ReadFile(keyPath)
	if err != nil || len(key) != 36 || os.Remove(keyPath) != nil {
		t.Fatal("cannot consume disposable peer setup input")
	}
	canary, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.IPv4Unspecified(), directCanaryPort)))
	if err != nil {
		t.Fatal("cannot listen for owned UDP topology probes")
	}
	defer canary.Close()
	go directCanaryResponder(canary)
	other := "a"
	if side.name == "a" {
		other = "b"
	}
	writeDirectMarker(t, side.name+".canary")
	waitDirect(t, ctx, "other UDP topology responder did not start", func() bool { return hasDirectMarker(other + ".canary") })
	if !directUDPProbe(side.peerDirectIP) || directUDPProbe(side.peerControlIP) {
		t.Fatal("expected direct bridge reachability and isolated control addresses")
	}
	writeDirectMarker(t, side.name+".before-isolation")
	waitDirect(t, ctx, "combined fixture management did not answer", func() bool {
		return hostedManagementAt(ctx, ca, directControlAddress)
	})
	writeDirectMarker(t, side.name+".diag-mgmt-rpc")

	if side.name == "a" {
		directFixtureSYN443(t, ctx, side, ca, string(key), defaults)
		return
	}
	directFixtureReceiver(t, ctx, side, ca, string(key), defaults)
}

// A silent STUN server consumes the same five seconds that the pinned SDK
// gives its entire candidate monitor. Answer locally so the monitor can
// compare the actual host addresses without changing any ICE timers.
func startDirectLoopbackSTUN(t *testing.T, side directSide, defaults bool) func() {
	t.Helper()
	if !defaults {
		return func() {}
	}
	local := netip.MustParseAddrPort(directSTUNAddress)
	if !local.Addr().Is4() || !local.Addr().IsLoopback() || local.Port() == 0 {
		t.Fatal("STUN requires an isolated IPv4 loopback endpoint")
	}
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(local))
	if err != nil {
		t.Fatal("cannot start isolated loopback STUN")
	}
	first := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- serveDirectLoopbackSTUN(conn, local.Addr(), first) }()
	t.Cleanup(func() {
		_ = conn.Close()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Error("isolated loopback STUN stopped unexpectedly")
		}
	})
	return func() {
		t.Helper()
		select {
		case <-first:
			writeDirectMarker(t, side.name+".loopback-stun")
		case <-time.After(5 * time.Second):
			t.Fatal("no local SDK binding request answered before direct link loss")
		}
	}
}

func serveDirectLoopbackSTUN(conn *net.UDPConn, local netip.Addr, first chan<- struct{}) error {
	// The SDK's UDP mux sends a bare Binding Request. The extra byte
	// rejects truncated longer datagrams and ICE connectivity checks.
	const bareRequest = 20
	var packet [bareRequest + 1]byte
	for {
		n, from, err := conn.ReadFromUDPAddrPort(packet[:])
		if err != nil {
			return err
		}
		if from.Addr() != local || !from.Addr().IsLoopback() || from.Port() == 0 || n != bareRequest {
			continue
		}
		request := stun.Message{Raw: packet[:n]}
		// The message decoder masks the two reserved high bits of the type.
		if packet[0]&0xc0 != 0 || request.Decode() != nil || request.Type != stun.BindingRequest || request.Length != 0 {
			continue
		}
		response, err := stun.Build(stun.BindingSuccess, stun.NewTransactionIDSetter(request.TransactionID),
			stun.XORMappedAddress{IP: from.Addr().AsSlice(), Port: int(from.Port())})
		if err != nil {
			return err
		}
		if _, err := conn.WriteToUDPAddrPort(response.Raw, from); err != nil {
			return err
		}
		if first != nil {
			close(first)
			first = nil
		}
	}
}

func directFixtureSYN443(t *testing.T, ctx context.Context, side directSide, ca *x509.CertPool, key string, defaults bool) {
	t.Helper()
	confirmSTUN := startDirectLoopbackSTUN(t, side, defaults)
	previousResolver := netbird.PhysicalResolver
	t.Cleanup(func() { netbird.PhysicalResolver = previousResolver })
	// Run the same resolver adapter as the app. Docker's /etc/hosts entry serves
	// the raw SDK receiver and management control probe, not the physical DNS callback.
	installOverlayPlatform(dnsProtector{exchange: directFixtureDNS})
	owner := newDirectLocalOwner(t, side)
	box := wireBox(t, map[string]any{
		"type": "netbird", "tag": "mesh", "connection_mode": "direct",
		"management_url": directControlURL, "setup_key": key,
		"hostname": "direct-fixture-a", "state_directory": owner.directory, "local_namespace": owner.namespace,
	})
	mesh, ok := box.Outbound().Outbound("mesh")
	if !ok {
		t.Fatal("registered SYN443 direct outbound is missing")
	}
	writeDirectMarker(t, "a.diag-outbound-ready")
	var endpoint netip.AddrPort
	waitDirect(t, ctx, "receiver overlay endpoint did not start", func() bool {
		observeSYN443Fixture(t)
		raw, err := os.ReadFile(filepath.Join(directFixtureExchange, "b.overlay"))
		if err != nil || len(raw) > 64 {
			return false
		}
		endpoint, err = netip.ParseAddrPort(string(raw))
		return err == nil && endpoint.Addr().Is4() && endpoint.Port() != 0
	})
	writeDirectMarker(t, "a.diag-overlay-target")
	waitDirect(t, ctx, "SYN443 did not deliver a nonce over P2P", func() bool {
		observeSYN443Fixture(t)
		if !hostedPeerTransport(endpoint.Addr(), "direct", "", false) {
			return false
		}
		recordDirectDiagnostic(t, "a.diag-first-probe")
		if !hostedProbe(ctx, mesh, endpoint, 1) {
			recordDirectDiagnostic(t, "a.diag-first-probe-no-nonce")
			return false
		}
		recordDirectDiagnostic(t, "a.diag-first-nonce")
		return true
	})
	if owner.discovery.Load() == 0 {
		t.Fatal("first direct owner did not discover the physical link")
	}
	writeDirectMarker(t, "a.diag-local-interface")
	owner.confirm(t, ctx, false)
	writeDirectMarker(t, "a.diag-local-registered")
	confirmSTUN()
	writeDirectMarker(t, "a.p2p")
	requireDirectLoss(t, ctx, side, ca)
	waitDirect(t, ctx, "same direct mode did not deliver a fresh nonce through relay", func() bool {
		return hostedPeerTransport(endpoint.Addr(), "direct", "", true) && hostedProbe(ctx, mesh, endpoint, 1)
	})
	owner.confirm(t, ctx, false)
	writeDirectMarker(t, "a.relay")
	waitDirect(t, ctx, "receiver did not verify unchanged identity and new delivery", func() bool {
		return hasDirectMarker("b.relay")
	})
	if defaults {
		requireDirectHold(t, ctx, side, ca)
		waitDirect(t, ctx, "receiver did not confirm the held relay", func() bool {
			return hasDirectMarker("b.relay-held-ready")
		})
		requireFreshHeldRelay(t, ctx, endpoint.Addr())
		// Never repeat an ambiguous delivery. Only the status samples may wait.
		if !hostedProbe(ctx, mesh, endpoint, 1) {
			t.Fatal("single held relay delivery failed")
		}
		requireFreshHeldRelay(t, ctx, endpoint.Addr())
		owner.confirm(t, ctx, false)
		writeDirectMarker(t, "a.relay-held")
		waitDirect(t, ctx, "receiver did not verify the third delivery over relay", func() bool {
			return hasDirectMarker("b.relay-held")
		})
	}
	requireDirectRestoration(t, ctx, side, ca)
	waitDirect(t, ctx, "restored host ICE did not become the active transport on both peers", func() bool {
		return hasDirectMarker("b.returned-ready") && hostedPeerTransport(endpoint.Addr(), "direct", "", false)
	})
	// Send only once. Retrying after ambiguous delivery could make the
	// receiver's exact count inconsistent with which path carried the probe.
	if !hostedProbe(ctx, mesh, endpoint, 1) || !hostedPeerTransport(endpoint.Addr(), "direct", "", false) {
		t.Fatal("fresh nonce did not complete with the restored direct transport active")
	}
	owner.confirm(t, ctx, false)
	writeDirectMarker(t, "a.returned")
	if defaults {
		waitDirect(t, ctx, "runner did not verify the restored peers", func() bool { return hasDirectMarker("runner.done") })
		requireStoppedOverlay(t, box.Close)
		owner.retired(t)
		return
	}
	waitDirect(t, ctx, "runner did not confirm restored P2P", func() bool { return hasDirectMarker("cycle.start") })
	recordDirectDiagnostic(t, "a.diag-cycle-start")
	requireStoppedOverlay(t, box.Close)
	owner.retired(t)
	recordDirectDiagnostic(t, "a.diag-cycle-direct-stopped")
	cycleDirectSender(t, ctx, side, ca, endpoint, owner)
	waitDirect(t, ctx, "runner did not verify that the peers stayed live", func() bool { return hasDirectMarker("runner.done") })
}

func requireStoppedOverlay(t *testing.T, closeBox func() error) {
	t.Helper()
	// wireBox also registers a best-effort cleanup. Only the first, explicit
	// close can establish that this SDK released its owner before replacement.
	if closeBox() != nil || netbird.DeferredStatus() != `{"active":false,"phase":"Off"}` {
		t.Fatal("previous NetBird SDK shutdown was not confirmed")
	}
}

func cycleDirectSender(t *testing.T, ctx context.Context, side directSide, ca *x509.CertPool,
	endpoint netip.AddrPort, owner *directLocalOwner) {
	t.Helper()
	// /etc/hosts only verifies the independent management control probe.
	// The VLESS server must resolve the original name through its own adapter.
	stage := cycleStages(t, "a.diag-cycle-vless-")
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", directControlHost)
	if err != nil || len(addresses) != 1 || addresses[0].Unmap().String() != directControlIPA {
		t.Fatal("VLESS fixture control name did not resolve to A's owned control endpoint")
	}
	stage("hosts-ready")
	mobile := cycleURLTest{
		a: newCycleURLExit(t, ctx, ca, "exit", 1, stage),
		b: newCycleURLExit(t, ctx, ca, "reserve", 2, stage),
	}
	unavailable, poolNode := mobile.nodes(t)
	// A's existing SDK profile is the only available credential in either
	// replacement. Do not recreate the profile or supply another setup key.
	discoveries := owner.discovery.Load()
	emergency := wireBox(t, mobile.a.entry, mobile.b.entry, unavailable, poolNode, map[string]any{
		"type": "netbird", "tag": "mesh", "connection_mode": "vless", "detour": cycleURLGroup,
		"management_url": directControlURL, "hostname": "direct-fixture-a", "state_directory": owner.directory,
		"local_namespace": owner.namespace, "local_identity_evidence": owner.evidence,
		"local_peer_service": netip.AddrPortFrom(endpoint.Addr(), cycleServicePort).String(),
	})
	candidate, exists := emergency.Outbound().Outbound(cycleURLGroup)
	pool, isURLTest := candidate.(*group.URLTest)
	if !exists || !isURLTest || pool == nil {
		t.Fatal("mobile URLTest group is missing")
	}
	mesh, ok := emergency.Outbound().Outbound("mesh")
	if !ok {
		t.Fatal("VLESS-backed NetBird outbound is missing")
	}
	stage("outbound-ready")
	// Either healthy member may win the initial concurrent probes.
	var first, spare *cycleURLExit
	waitDirect(t, ctx, "same peer did not connect through the VLESS relay", func() bool {
		switch pool.NowTCP() {
		case mobile.a.tag:
			first, spare = mobile.a, mobile.b
		case mobile.b.tag:
			first, spare = mobile.b, mobile.a
		default:
			return false
		}
		if first.ingress.forwarded.Load() > first.baseline {
			stage("sdk-ingress")
		}
		observeCycleSender(stage, endpoint.Addr(), "vless", first.tag)
		ready := mobile.ready(pool, endpoint.Addr(), first, time.Time{})
		if ready {
			stage("sender-ready")
		}
		return hasDirectMarker("b.cycle-vless-ready") && ready
	})
	before := first.ingress.forwarded.Load()
	if before <= first.baseline || !hostedProbe(ctx, mesh, endpoint, 1) || first.ingress.forwarded.Load() <= before ||
		!mobile.ready(pool, endpoint.Addr(), first, time.Time{}) {
		t.Fatal("fourth delivery lacks a fresh nonce, VLESS ingress or relay evidence")
	}
	delivered := time.Now()
	owner.confirm(t, ctx, true)
	writeDirectMarker(t, "a.diag-local-vless")
	diagnostics := requireCycleDiagnostics(t, ctx, endpoint.Addr(), first)
	// DeferredStatus caches SDK reports. Require a later observation on this
	// same owner without retrying the nonce or the diagnostic job.
	waitDirect(t, ctx, "no fresh mobile URLTest path after delivery", func() bool {
		return mobile.ready(pool, endpoint.Addr(), first, delivered)
	})
	writeDirectMarker(t, "a.cycle-urltest")
	writeDirectMarker(t, "a.cycle-vless")
	waitDirect(t, ctx, "receiver did not confirm the fourth delivery", func() bool { return hasDirectMarker("b.cycle-vless") })

	// Cut only the live entrance. Keep the same SDK, group, registered
	// profile and mesh outbound. No synthetic scan or history update.
	if spare.ingress.forwarded.Load() != spare.baseline {
		t.Fatal("standby carried SDK traffic before the first path was cut")
	}
	drained := first.disconnect(t, ctx)
	cut := time.Now()
	failover := cycleStages(t, "a.diag-cycle-failover-")
	waitDirect(t, ctx, "same peer did not reconnect through the standby VLESS relay", func() bool {
		observeCycleSender(failover, endpoint.Addr(), "vless", spare.tag)
		if spare.ingress.forwarded.Load() <= spare.baseline {
			return false
		}
		failover("sdk-ingress")
		return mobile.ready(pool, endpoint.Addr(), spare, cut)
	})
	// Management and signal can recover before the relay can carry data.
	// Retry only a TCP handshake to the actual overlay listener. hostedEcho
	// counts a delivery only after reading all 24 bytes, never on this EOF.
	waitDirect(t, ctx, "standby control recovered without an overlay connection", func() bool {
		if !mobile.ready(pool, endpoint.Addr(), spare, cut) {
			return false
		}
		dial, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		before := spare.ingress.forwarded.Load()
		conn, err := mesh.DialContext(dial, "tcp", M.ParseSocksaddr(endpoint.String()))
		if err != nil {
			return false
		}
		_ = conn.Close()
		return spare.ingress.forwarded.Load() > before
	})
	overlayReady := time.Now()
	failover("overlay-ready")
	// Do not release B on the cached report that preceded the handshake.
	waitDirect(t, ctx, "no fresh standby relay after the overlay handshake", func() bool {
		return mobile.ready(pool, endpoint.Addr(), spare, overlayReady)
	})
	failover("sender-ready")
	writeDirectMarker(t, "a.cycle-failover-start")
	waitDirect(t, ctx, "receiver did not see the original relayed peer after failover", func() bool {
		return hasDirectMarker("b.cycle-failover-ready") && mobile.ready(pool, endpoint.Addr(), spare, overlayReady)
	})
	before = spare.ingress.forwarded.Load()
	if !hostedProbe(ctx, mesh, endpoint, 1) || spare.ingress.forwarded.Load() <= before ||
		first.ingress.forwarded.Load() != drained || !mobile.ready(pool, endpoint.Addr(), spare, overlayReady) {
		t.Fatal("fifth delivery lacks a fresh nonce, standby ingress or relay evidence")
	}
	delivered = time.Now()
	owner.confirm(t, ctx, true)
	waitDirect(t, ctx, "no fresh standby TCP path after delivery", func() bool {
		return mobile.ready(pool, endpoint.Addr(), spare, delivered)
	})
	requireSameCycleDiagnostics(t, diagnostics)
	writeDirectMarker(t, "a.cycle-failover")
	waitDirect(t, ctx, "receiver did not confirm the fifth delivery", func() bool { return hasDirectMarker("b.cycle-failover") })

	// The P2P bridge and upstream management must still work when neither
	// VLESS exit is reachable. The SDK must not deliver over a direct path.
	spareDrained := spare.disconnect(t, ctx)
	if !directUDPProbe(side.peerDirectIP) || !hostedManagementAt(ctx, ca, directControlAddress) {
		t.Fatal("control or direct bridge became unavailable during VLESS isolation")
	}
	if hostedProbe(ctx, mesh, endpoint, 1) || ctx.Err() != nil ||
		first.ingress.forwarded.Load() != drained || spare.ingress.forwarded.Load() != spareDrained {
		t.Fatal("closed VLESS entrances did not prevent a new overlay delivery")
	}
	writeDirectMarker(t, "a.cycle-blocked")
	waitDirect(t, ctx, "receiver did not confirm VLESS isolation", func() bool { return hasDirectMarker("b.cycle-blocked") })
	requireStoppedOverlay(t, emergency.Close)
	if !mobile.observed() {
		t.Fatal("unexpected mobile probe traffic during the VLESS cycle")
	}
	owner.retired(t)
	requireUnusedCycleDiagnostics(t, "")
	if owner.discovery.Load() != discoveries {
		t.Fatal("VLESS owner consulted physical ICE candidates")
	}
	stage("stopped")
	for _, exit := range []*cycleURLExit{first, spare} {
		if exit.server.Close() != nil {
			t.Fatal("local VLESS server did not stop")
		}
	}

	restored := wireBox(t, map[string]any{
		"type": "netbird", "tag": "mesh", "connection_mode": "direct",
		"management_url": directControlURL, "hostname": "direct-fixture-a", "state_directory": owner.directory,
		"local_namespace": owner.namespace, "local_identity_evidence": owner.evidence,
	})
	direct, ok := restored.Outbound().Outbound("mesh")
	if !ok {
		t.Fatal("restored direct NetBird outbound is missing")
	}
	directStage := cycleStages(t, "a.diag-cycle-direct-")
	directStage("outbound-ready")
	waitDirect(t, ctx, "original peer did not return to P2P after VLESS shutdown", func() bool {
		observeCycleSender(directStage, endpoint.Addr(), "direct", "")
		ready := hostedPeerTransport(endpoint.Addr(), "direct", "", false)
		if ready {
			directStage("sender-ready")
		}
		return hasDirectMarker("b.cycle-direct-ready") && ready
	})
	if !hostedProbe(ctx, direct, endpoint, 1) || !hostedPeerTransport(endpoint.Addr(), "direct", "", false) ||
		first.ingress.forwarded.Load() != drained || spare.ingress.forwarded.Load() != spareDrained {
		t.Fatal("sixth delivery did not complete over direct P2P with both VLESS exits closed")
	}
	if owner.discovery.Load() <= discoveries {
		t.Fatal("replacement owner did not discover the physical link")
	}
	owner.confirm(t, ctx, true)
	requireUnusedCycleDiagnostics(t, "")
	writeDirectMarker(t, "a.diag-local-restored")
	writeDirectMarker(t, "a.cycle-direct")
}

func newCycleURLExit(t *testing.T, ctx context.Context, ca *x509.CertPool, tag string, lastOctet byte, stage func(string)) *cycleURLExit {
	t.Helper()
	var answers atomic.Uint32
	exit := &cycleURLExit{tag: tag, probeIP: net.IPv4(127, 0, 0, lastOctet).To4()}
	entry, server := vlessWireWithResolver(t, dnsProtector{exchange: func(raw []byte) ([]byte, error) {
		response, err := exit.serverDNS(raw)
		var message mdns.Msg
		if err == nil && message.Unpack(response) == nil && message.Response && message.Rcode == mdns.RcodeSuccess &&
			len(message.Question) == 1 && message.Question[0].Name == mdns.Fqdn(directControlHost) &&
			message.Question[0].Qtype == mdns.TypeA && len(message.Answer) == 1 {
			if a, ok := message.Answer[0].(*mdns.A); ok && a.A.String() == directControlIPA {
				answers.Add(1)
			}
		}
		return response, err
	}})
	port, ok := entry["server_port"].(int)
	if !ok || port <= 0 || port > 65535 || entry["server"] != "127.0.0.1" || entry["tag"] != "exit" {
		t.Fatal("invalid local VLESS server fixture")
	}
	ingress := newHostedIngress(t, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)))
	entry["server_port"] = ingress.listener.Addr().(*net.TCPAddr).Port
	stage("ingress-ready")
	exit.baseline = verifyCycleControl(t, ctx, ca, entry, ingress, &answers, stage)
	entry["tag"] = tag
	exit.entry, exit.ingress, exit.server = entry, ingress, server
	return exit
}

// Check the exact VLESS entry before launching the replacement SDK. Close the
// probe and drain the relay so none of its bytes can satisfy SDK evidence.
func verifyCycleControl(t *testing.T, parent context.Context, ca *x509.CertPool, entry map[string]any,
	ingress *hostedIngress, answers *atomic.Uint32, stage func(string)) int64 {
	t.Helper()
	probe := wireBox(t, entry)
	exit, ok := probe.Outbound().Outbound("exit")
	if !ok {
		t.Fatal("VLESS control probe has no outbound")
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	conn, err := exit.DialContext(ctx, "tcp", M.ParseSocksaddr(directControlAddress))
	if err != nil {
		stage("dial-failed")
		stage(cycleControlFailure(err))
		t.Fatal("VLESS control dial failed")
	}
	stage("dial-ready")
	control := tls.Client(conn, &tls.Config{
		RootCAs: ca, ServerName: directControlHost, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"},
	})
	err = control.HandshakeContext(ctx)
	_ = conn.Close()
	if ingress.forwarded.Load() > 0 {
		stage("probe-ingress")
	}
	if answers.Load() > 0 {
		stage("server-dns")
	}
	if err != nil {
		stage("tls-failed")
		stage(cycleControlFailure(err))
		t.Fatal("VLESS control TLS failed")
	}
	stage("tls-ready")
	if control.ConnectionState().NegotiatedProtocol != "h2" || answers.Load() == 0 {
		t.Fatal("VLESS control requires h2 and a confirmed server-side DNS answer")
	}
	stage("control-h2")
	if probe.Close() != nil {
		t.Fatal("VLESS control probe did not stop")
	}
	waitDirect(t, ctx, "VLESS control probe did not drain", func() bool {
		ingress.mu.Lock()
		defer ingress.mu.Unlock()
		return !ingress.closed && len(ingress.active) == 0
	})
	baseline := ingress.forwarded.Load()
	if baseline == 0 {
		t.Fatal("VLESS control probe bypassed the observed entrance")
	}
	stage("probe-drained")
	return baseline
}

func cycleControlFailure(err error) string {
	var certificate *tls.CertificateVerificationError
	var dns *net.DNSError
	var transport net.Error
	switch {
	case errors.As(err, &certificate):
		return "probe-certificate"
	case errors.As(err, &dns):
		return "probe-dns"
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &transport) && transport.Timeout():
		return "probe-timeout"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "probe-eof"
	default:
		return "probe-other"
	}
}

// Record only closed categories. No SDK error text, addresses or peer keys
// cross the fixture boundary. Observations never admit a payload probe.
func observeCycleSender(stage func(string), target netip.Addr, mode, proxy string) {
	var report struct {
		Phase   string   `json:"phase"`
		Reason  string   `json:"reason"`
		Startup []string `json:"startup_codes"`
		Peer    struct {
			Mode       string `json:"mode"`
			Proxy      string `json:"selected_proxy"`
			Management bool   `json:"management_connected"`
			Signal     bool   `json:"signal_connected"`
			Relays     int    `json:"relay_connected"`
			Peers      []struct {
				IP      string `json:"ip"`
				State   string `json:"state"`
				Relayed bool   `json:"relayed"`
			} `json:"peers"`
		} `json:"peer_state"`
	}
	if json.Unmarshal([]byte(netbird.DeferredStatus()), &report) != nil {
		stage("status-unavailable")
		return
	}
	switch report.Phase {
	case "Configured", "Starting", "Started", "Recovering", "NeedsAction":
		stage("sdk-" + report.Phase)
	default:
		stage("sdk-unknown")
	}
	switch report.Reason {
	case "retry_scheduled", "overlay_unavailable", "enrollment_rejected", "enrollment_required",
		"identity_metadata_unavailable", "state_unavailable", "cleanup_unconfirmed":
		stage("reason-" + report.Reason)
	}
	for _, code := range report.Startup {
		switch code {
		case "tls_certificate_expired", "tls_certificate_time", "tls_unknown_authority", "tls_hostname_mismatch", "tls_handshake_timeout":
			stage("startup-tls")
		case "dns_name_unavailable", "dns_resolution_failed":
			stage("startup-dns")
		case "operation_deadline", "transport_timeout", "grpc_deadline_exceeded":
			stage("startup-timeout")
		case "connection_refused", "network_unreachable", "transport_eof", "connection_reset":
			stage("startup-transport")
		case "grpc_permission_denied", "grpc_unauthenticated", "setup_key_invalid", "management_login_failed", "management_registration_failed":
			stage("startup-authorization")
		case "management_connection_not_ready", "management_connect_failed", "management_server_key_failed", "grpc_unavailable":
			stage("startup-management")
		default:
			stage("startup-other")
		}
	}
	if report.Peer.Mode == mode && report.Peer.Proxy == proxy {
		stage("selected-route")
	}
	if report.Peer.Management {
		stage("management-connected")
	}
	if report.Peer.Signal {
		stage("signal-connected")
	}
	if report.Peer.Relays > 0 {
		stage("relay-connected")
	}
	for _, peer := range report.Peer.Peers {
		address, _, _ := strings.Cut(peer.IP, "/")
		if address == target.String() {
			stage("target-observed")
			if peer.State == "connected" {
				stage("transport-" + directTransportKind(peer.Relayed))
			} else {
				stage("target-not-connected")
			}
		} else {
			stage("other-peer")
		}
	}
}

func directFixtureDNS(raw []byte) ([]byte, error) {
	var query mdns.Msg
	if err := query.Unpack(raw); err != nil {
		return nil, err
	}
	if len(query.Question) != 1 {
		return nil, errors.New("expected one isolated DNS question")
	}
	question := query.Question[0]
	reply := new(mdns.Msg).SetReply(&query)
	if question.Name != mdns.Fqdn(directControlHost) || question.Qclass != mdns.ClassINET {
		reply.Rcode = mdns.RcodeNameError
	} else if question.Qtype == mdns.TypeA {
		reply.Answer = []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
			A:   net.ParseIP(directControlIPA).To4(),
		}}
	}
	return reply.Pack()
}

type directIdentity struct {
	localKey, remoteKey, localIP, remoteIP string
}

func directFixtureReceiver(t *testing.T, ctx context.Context, side directSide, ca *x509.CertPool, key string, defaults bool) {
	t.Helper()
	confirmSTUN := startDirectLoopbackSTUN(t, side, defaults)
	wgPort, lazy := 0, false
	client, err := embed.New(embed.Options{
		DeviceName: "direct-fixture-b", SetupKey: key, ManagementURL: directControlURL,
		WireguardPort: &wgPort, LazyConnectionEnabled: &lazy, DisableIPv6: true,
		ConfigPath: filepath.Join(directProfileDir, "config.json"),
		StatePath:  filepath.Join(directFixtureState, "sdk.json"),
	})
	if err != nil {
		t.Fatal("receiver SDK could not be constructed")
	}
	writeDirectMarker(t, "b.diag-sdk-constructed")
	if client.Start(ctx) != nil {
		t.Fatal("receiver SDK did not start")
	}
	writeDirectMarker(t, "b.diag-sdk-started")
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if err := client.Stop(stop); defaults && err != nil {
			t.Error("receiver SDK shutdown was not confirmed")
		}
	}()
	listener, err := client.ListenTCP(":18101")
	if err != nil {
		t.Fatal("receiver did not open its overlay listener")
	}
	defer listener.Close()
	status, err := client.Status()
	if err != nil {
		t.Fatal("receiver did not report its assigned overlay address")
	}
	ip, _, _ := strings.Cut(status.LocalPeerState.IP, "/")
	address, err := netip.ParseAddr(ip)
	if err != nil || !address.Is4() || address.IsUnspecified() || address.IsLoopback() {
		t.Fatal("receiver listener did not return an overlay IPv4 address")
	}
	endpoint := netip.AddrPortFrom(address, 18101)
	go hostedEcho(listener, 1)
	writeHostedPrivate(t, filepath.Join(directFixtureExchange, "b.overlay"), []byte(endpoint.String()))
	writeDirectMarker(t, "b.diag-overlay-listening")
	var original directIdentity
	var nextObservation time.Time
	p2pStage := directProofStages(t, "p2p")
	waitDirect(t, ctx, "receiver did not see P2P on the owned bridge with a handshake and payload", func() bool {
		if now := time.Now(); now.After(nextObservation) {
			nextObservation = now.Add(2 * time.Second)
			observeDirectReceiver(t, client)
		}
		id, ok := directReceiverProof(client, side, "p2p", 1, false, p2pStage)
		if ok {
			original = id
		}
		return ok
	})
	confirmSTUN()
	writeDirectMarker(t, "b.p2p")
	requireDirectLoss(t, ctx, side, ca)
	relayStage := directProofStages(t, "relay")
	waitDirect(t, ctx, "receiver did not observe relay and exactly two deliveries with immutable identity", func() bool {
		id, ok := directReceiverProof(client, side, "relay", 2, true, relayStage)
		if !ok || id != original {
			return false
		}
		relayStage("identity-unchanged")
		return true
	})
	writeDirectMarker(t, "b.relay")
	beforeReturn := 2
	if defaults {
		requireDirectHold(t, ctx, side, ca)
		ready := directProofStages(t, "relay-held-ready")
		waitDirect(t, ctx, "receiver did not retain the original peer on relay", func() bool {
			id, ok := directReceiverTransport(client, side, true, ready)
			return ok && id == original && hostedDeliveryCount(directFixtureState, 1) == 2
		})
		writeDirectMarker(t, "b.relay-held-ready")
		held := directProofStages(t, "relay-held")
		waitDirect(t, ctx, "receiver did not verify three deliveries and unchanged identity on relay", func() bool {
			id, ok := directReceiverProof(client, side, "relay-held", 3, true, held)
			if !ok || id != original {
				return false
			}
			held("identity-unchanged")
			return true
		})
		writeDirectMarker(t, "b.relay-held")
		beforeReturn = 3
	}
	requireDirectRestoration(t, ctx, side, ca)
	// Readiness must precede the final P2P nonce on both schedules.
	returnReadyStage := directProofStages(t, "return-ready")
	waitDirect(t, ctx, "receiver did not switch to the original peer over restored host ICE", func() bool {
		id, ok := directReceiverTransport(client, side, false, returnReadyStage)
		return ok && id == original && hostedDeliveryCount(directFixtureState, 1) == beforeReturn
	})
	writeDirectMarker(t, "b.returned-ready")
	returnedStage := directProofStages(t, "returned")
	waitDirect(t, ctx, "receiver did not verify the final delivery and unchanged identity over P2P", func() bool {
		id, ok := directReceiverProof(client, side, "returned", beforeReturn+1, false, returnedStage)
		if !ok || id != original {
			return false
		}
		returnedStage("identity-unchanged")
		return true
	})
	writeDirectMarker(t, "b.returned")
	if defaults {
		waitDirect(t, ctx, "runner did not verify the restored peers", func() bool { return hasDirectMarker("runner.done") })
		return
	}
	waitDirect(t, ctx, "runner did not confirm restored P2P", func() bool { return hasDirectMarker("cycle.start") })
	service := openCycleService(t, client, original)
	defer service.close(t)
	requireCycleDelivery(t, ctx, client, side, original, "cycle-vless", 4, true, service)
	waitDirect(t, ctx, "sender did not close the active VLESS entrance", func() bool { return hasDirectMarker("a.cycle-failover-start") })
	requireCycleDelivery(t, ctx, client, side, original, "cycle-failover", 5, true, nil)
	waitDirect(t, ctx, "sender did not check both closed VLESS entrances", func() bool { return hasDirectMarker("a.cycle-blocked") })
	if !directUDPProbe(side.peerDirectIP) || !hostedManagementAt(ctx, ca, directControlAddress) ||
		hostedDeliveryCount(directFixtureState, 1) != 5 {
		t.Fatal("closed VLESS entrances changed reachability or allowed an extra delivery")
	}
	writeDirectMarker(t, "b.cycle-blocked")
	requireCycleDelivery(t, ctx, client, side, original, "cycle-direct", 6, false, nil)
	waitDirect(t, ctx, "runner did not verify that the peers stayed live", func() bool { return hasDirectMarker("runner.done") })
}

type cycleWireGuardBytes struct {
	rx, tx int64
}

// ConnectionSnapshot explicitly refreshes WireGuard statistics in the live
// embedded SDK. The receiver separately checks both peer keys and the owned
// relay endpoint via Status. A missing sample cannot establish progress.
func cycleRelayBytes(client *embed.Client, original directIdentity) (cycleWireGuardBytes, bool) {
	snapshot := client.ConnectionSnapshot()
	if snapshot.StatsUnavailable || !snapshot.ManagementConnected || !snapshot.SignalConnected ||
		snapshot.IP != original.localIP || len(snapshot.Peers) != 1 {
		return cycleWireGuardBytes{}, false
	}
	p := snapshot.Peers[0]
	if p.IP != original.remoteIP || p.State != "connected" || !p.Relayed ||
		p.LastHandshake.IsZero() || p.BytesRx < 0 || p.BytesTx < 0 {
		return cycleWireGuardBytes{}, false
	}
	return cycleWireGuardBytes{p.BytesRx, p.BytesTx}, true
}

func requireCycleDelivery(t *testing.T, ctx context.Context, client *embed.Client, side directSide, original directIdentity,
	phase string, deliveries int, relayed bool, service *cycleServiceListener) {
	t.Helper()
	// A newly restarted sender may not have sent its first WireGuard payload
	// yet. Require both connected peers before allowing the single nonce, then
	// require the handshake, counters and owned endpoints in the full proof.
	failover := phase == "cycle-failover"
	var baseline, previous cycleWireGuardBytes
	observe := cycleStages(t, "b.diag-"+phase+"-")
	observe("waiting")
	waitDirect(t, ctx, "receiver did not see the original peer on the selected transport", func() bool {
		status, err := client.Status()
		if err != nil {
			observe("status-unavailable")
			return false
		}
		if status.ManagementState.Connected {
			observe("management-connected")
		}
		if status.SignalState.Connected {
			observe("signal-connected")
		}
		if len(status.Peers) != 1 {
			observe("roster-not-single")
			return false
		}
		observe("single-peer")
		peer := status.Peers[0]
		id := directIdentity{status.LocalPeerState.PubKey, peer.PubKey, status.LocalPeerState.IP, peer.IP}
		if id == original {
			observe("identity-unchanged")
		} else {
			observe("identity-mismatch")
		}
		if peer.ConnStatus == embed.PeerStatusConnected {
			observe("transport-" + directTransportKind(peer.Relayed))
		} else {
			observe("peer-not-connected")
		}
		countOK := hostedDeliveryCount(directFixtureState, 1) == deliveries-1
		if !countOK {
			observe("count-mismatch")
		}
		ready := status.ManagementState.Connected && status.SignalState.Connected && id == original &&
			peer.ConnStatus == embed.PeerStatusConnected && peer.Relayed == relayed && countOK
		if !ready || !failover {
			return ready
		}
		relay, err := url.Parse(peer.RelayServerAddress)
		if err != nil || relay.Scheme != "rels" || relay.Host != directControlAddress {
			return false
		}
		// Take the baseline after reconnect and the empty TCP handshake.
		// Counters from the previous relay session need not be comparable.
		now, valid := cycleRelayBytes(client, original)
		if !valid || now.rx == 0 || now.tx == 0 {
			return false
		}
		baseline, previous = now, now
		return true
	})
	if service != nil && service.accepted.Load() != 0 {
		t.Fatal("diagnostic service received a connection before the sender was released")
	}
	writeDirectMarker(t, "b."+phase+"-ready")
	stage := directProofStages(t, phase)
	waitDirect(t, ctx, "receiver did not verify the next delivery with unchanged identity", func() bool {
		if failover {
			now, valid := cycleRelayBytes(client, original)
			if !valid {
				return false
			}
			if now.rx < previous.rx || now.tx < previous.tx {
				t.Fatal("WireGuard counters reset during the standby delivery")
			}
			previous = now
		}
		id, ok := directReceiverProof(client, side, phase, deliveries, relayed, stage)
		if !ok || id != original {
			return false
		}
		if failover {
			// Wait for accounting to catch up with the exact request and
			// labelled echo. Never issue another application nonce.
			if previous.rx-baseline.rx < 24 || previous.tx-baseline.tx < 25 {
				return false
			}
			stage("wireguard-progress")
		}
		return true
	})
	stage("identity-unchanged")
	if service != nil {
		service.confirm(t, ctx)
	}
	writeDirectMarker(t, "b."+phase)
}

func recordDirectDiagnostic(t *testing.T, marker string) {
	t.Helper()
	if !hasDirectMarker(marker) {
		writeDirectMarker(t, marker)
	}
}

func observeSYN443Fixture(t *testing.T) {
	t.Helper()
	var observation struct {
		Phase     string `json:"phase"`
		PeerState struct {
			Management bool `json:"management_connected"`
			Signal     bool `json:"signal_connected"`
			Peers      []struct {
				State   string `json:"state"`
				Relayed bool   `json:"relayed"`
			} `json:"peers"`
		} `json:"peer_state"`
	}
	if json.Unmarshal([]byte(netbird.DeferredStatus()), &observation) != nil {
		recordDirectDiagnostic(t, "a.diag-status-unavailable")
		return
	}
	if observation.Phase == "Started" {
		recordDirectDiagnostic(t, "a.diag-sdk-started")
	}
	if observation.PeerState.Management {
		recordDirectDiagnostic(t, "a.diag-management-connected")
	}
	if observation.PeerState.Signal {
		recordDirectDiagnostic(t, "a.diag-signal-connected")
	}
	for _, peer := range observation.PeerState.Peers {
		recordDirectDiagnostic(t, "a.diag-peer-observed")
		if peer.State == "connected" {
			recordDirectDiagnostic(t, "a.diag-transport-"+directTransportKind(peer.Relayed))
		}
	}
}

func observeDirectReceiver(t *testing.T, client *embed.Client) {
	t.Helper()
	status, err := client.Status()
	if err != nil {
		recordDirectDiagnostic(t, "b.diag-status-unavailable")
		return
	}
	if status.ManagementState.Connected {
		recordDirectDiagnostic(t, "b.diag-management-connected")
	}
	if status.SignalState.Connected {
		recordDirectDiagnostic(t, "b.diag-signal-connected")
	}
	for _, peer := range status.Peers {
		recordDirectDiagnostic(t, "b.diag-peer-observed")
		recordDirectDiagnostic(t, "b.diag-local-candidate-"+directCandidateKind(peer.LocalIceCandidateType))
		recordDirectDiagnostic(t, "b.diag-remote-candidate-"+directCandidateKind(peer.RemoteIceCandidateType))
		if peer.ConnStatus == embed.PeerStatusConnected {
			recordDirectDiagnostic(t, "b.diag-transport-"+directTransportKind(peer.Relayed))
		}
	}
}

func directCandidateKind(kind string) string {
	switch kind {
	case "host", "srflx", "prflx", "relay":
		return kind
	case "":
		return "unavailable"
	default:
		return "other"
	}
}

func directTransportKind(relayed bool) string {
	if relayed {
		return "relayed"
	}
	return "p2p"
}

// Record each completed step once per phase. Subsequent step markers require
// all earlier checks in the same poll. Classification markers report only
// fixed categories from the poll that reached the relevant check.
func directProofStages(t *testing.T, phase string) func(string) {
	return cycleStages(t, "b.diag-proof-"+phase+"-")
}

func cycleStages(t *testing.T, prefix string) func(string) {
	seen := make(map[string]bool)
	return func(stage string) {
		t.Helper()
		if seen[stage] {
			return
		}
		writeDirectMarker(t, prefix+stage)
		seen[stage] = true
	}
}

func directReceiverProof(client *embed.Client, side directSide, phase string, deliveries int, relayed bool, stage func(string)) (directIdentity, bool) {
	if !hasDirectMarker("a." + phase) {
		return directIdentity{}, false
	}
	stage("sender-ready")
	if hostedDeliveryCount(directFixtureState, 1) != deliveries {
		return directIdentity{}, false
	}
	stage("exact-deliveries")
	return directReceiverTransport(client, side, relayed, stage)
}

func directReceiverTransport(client *embed.Client, side directSide, relayed bool, stage func(string)) (directIdentity, bool) {
	status, err := client.Status()
	if err != nil {
		return directIdentity{}, false
	}
	stage("status")
	if !status.ManagementState.Connected || !status.SignalState.Connected {
		return directIdentity{}, false
	}
	stage("control-connected")
	if len(status.Peers) != 1 {
		return directIdentity{}, false
	}
	stage("single-peer")
	peer := status.Peers[0]
	if peer.ConnStatus != embed.PeerStatusConnected || peer.Relayed != relayed {
		return directIdentity{}, false
	}
	stage("transport")
	if peer.LastWireguardHandshake.IsZero() {
		return directIdentity{}, false
	}
	stage("handshake")
	if peer.BytesRx <= 0 || peer.BytesTx <= 0 {
		return directIdentity{}, false
	}
	stage("bidirectional-bytes")
	if relayed {
		relay, err := url.Parse(peer.RelayServerAddress)
		if err != nil || relay.Scheme != "rels" || relay.Host != directControlAddress {
			return directIdentity{}, false
		}
	} else {
		local, localErr := netip.ParseAddrPort(peer.LocalIceCandidateEndpoint)
		remote, remoteErr := netip.ParseAddrPort(peer.RemoteIceCandidateEndpoint)
		stage("local-candidate-" + directCandidateKind(peer.LocalIceCandidateType))
		stage("remote-candidate-" + directCandidateKind(peer.RemoteIceCandidateType))
		stage("local-endpoint-" + directEndpointKind(local, localErr))
		stage("remote-endpoint-" + directEndpointKind(remote, remoteErr))
		if peer.LocalIceCandidateType == "srflx" && directEndpointKind(local, localErr) == "control-bridge" {
			stage("local-control-srflx")
		}
		if localErr != nil || remoteErr != nil ||
			!directFixtureSubnet.Contains(local.Addr()) || !directFixtureSubnet.Contains(remote.Addr()) {
			return directIdentity{}, false
		}
		stage("shared-bridge-endpoints")
		if !ownedDirectCandidates(side, peer.LocalIceCandidateType, peer.RemoteIceCandidateType, local, remote) {
			return directIdentity{}, false
		}
	}
	stage("owned-endpoints")
	id := directIdentity{status.LocalPeerState.PubKey, peer.PubKey, status.LocalPeerState.IP, peer.IP}
	if id.localKey == "" || id.remoteKey == "" || id.localKey == id.remoteKey || id.localIP == "" || id.remoteIP == "" {
		return directIdentity{}, false
	}
	stage("identity-valid")
	return id, true
}

func ownedDirectCandidates(side directSide, localType, remoteType string, local, remote netip.AddrPort) bool {
	// An authenticated ICE check may arrive before signaling delivers the
	// candidate. ICE then records the actual sender as peer-reflexive.
	return localType == "host" && (remoteType == "host" || remoteType == "prflx") &&
		local.Port() != 0 && remote.Port() != 0 &&
		local.Addr() == netip.MustParseAddr(side.directIP) && remote.Addr() == netip.MustParseAddr(side.peerDirectIP)
}

func verifyDirectFixtureCandidates(t *testing.T) {
	local := netip.MustParseAddrPort("203.0.113.3:32701")
	control := netip.MustParseAddrPort("198.51.100.3:32701")
	remote := netip.MustParseAddrPort("203.0.113.2:32702")
	if ownedDirectCandidates(directB, "srflx", "host", control, remote) ||
		ownedDirectCandidates(directB, "host", "host", control, remote) ||
		ownedDirectCandidates(directB, "srflx", "host", local, remote) {
		t.Fatal("control interface or reflexive local endpoint accepted as direct")
	}
	for _, test := range []struct {
		name, localType, remoteType, remote string
		want                                bool
	}{
		{"host", "host", "host", "203.0.113.2:32702", true},
		{"authenticated peer-reflexive", "host", "prflx", "203.0.113.2:32702", true},
		{"server-reflexive", "host", "srflx", "203.0.113.2:32702", false},
		{"relay", "host", "relay", "203.0.113.2:32702", false},
		{"unexpected local type", "prflx", "host", "203.0.113.2:32702", false},
		{"other shared bridge endpoint", "host", "prflx", "203.0.113.4:32702", false},
		{"control bridge", "host", "prflx", "192.0.2.3:32702", false},
		{"mapped IPv4", "host", "prflx", "[::ffff:203.0.113.2]:32702", false},
		{"zero port", "host", "prflx", "203.0.113.2:0", false},
	} {
		if got := ownedDirectCandidates(directB, test.localType, test.remoteType, local, netip.MustParseAddrPort(test.remote)); got != test.want {
			t.Errorf("wrong acceptance for %s", test.name)
		}
	}
}

func directEndpointKind(endpoint netip.AddrPort, parseErr error) string {
	addr := endpoint.Addr()
	switch {
	case parseErr != nil:
		return "unparseable"
	case directFixtureSubnet.Contains(addr):
		return "shared-bridge"
	case directFixtureSubnet.Contains(addr.Unmap()):
		return "mapped-shared-bridge"
	case addr.String() == directA.controlIP || addr.String() == directB.controlIP:
		return "control-bridge"
	default:
		return "outside-owned-bridges"
	}
}

func requireDirectLoss(t *testing.T, ctx context.Context, side directSide, ca *x509.CertPool) {
	t.Helper()
	waitDirect(t, ctx, "runner did not remove exactly the shared direct bridge from B", func() bool {
		return hasDirectMarker("direct.detached")
	})
	requireDetachedTopology(t, ctx, side, ca)
	writeDirectMarker(t, side.name+".after-isolation")
}

func requireDirectHold(t *testing.T, ctx context.Context, side directSide, ca *x509.CertPool) {
	t.Helper()
	waitDirect(t, ctx, "runner did not release the default-schedule hold", func() bool {
		return hasDirectMarker("direct.hold")
	})
	requireDetachedTopology(t, ctx, side, ca)
}

func requireDetachedTopology(t *testing.T, ctx context.Context, side directSide, ca *x509.CertPool) {
	t.Helper()
	if side.name == "a" {
		requireDirectAddresses(t, side.controlIP, side.directIP)
	} else {
		requireDirectAddresses(t, side.controlIP)
	}
	if directUDPProbe(side.peerDirectIP) || directUDPProbe(side.peerControlIP) || !hostedManagementAt(ctx, ca, directControlAddress) {
		t.Fatal("controlled P2P loss changed the wrong path or still permits direct UDP")
	}
}

// DeferredStatus publishes periodic snapshots. A report saved before the hold
// or before the reply cannot confirm the relay on the other side of that event.
func requireFreshHeldRelay(t *testing.T, ctx context.Context, endpoint netip.Addr) {
	t.Helper()
	after := time.Now()
	waitDirect(t, ctx, "sender did not report a fresh relay path", func() bool {
		return hostedPeerOnPath(endpoint, "direct", "", true, "", "", after)
	})
}

func requireDirectRestoration(t *testing.T, ctx context.Context, side directSide, ca *x509.CertPool) {
	t.Helper()
	waitDirect(t, ctx, "runner did not restore B's original direct bridge address", func() bool {
		return hasDirectMarker("direct.restored")
	})
	requireDirectAddresses(t, side.controlIP, side.directIP)
	waitDirect(t, ctx, "restored private direct address did not answer UDP", func() bool {
		return directUDPProbe(side.peerDirectIP)
	})
	if directUDPProbe(side.peerControlIP) || !hostedManagementAt(ctx, ca, directControlAddress) {
		t.Fatal("direct restoration changed control path isolation or management")
	}
	writeDirectMarker(t, side.name+".after-restoration")
}

func requireDirectAddresses(t *testing.T, expected ...string) map[string]string {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal("cannot read isolated network interfaces")
	}
	found := make(map[string]string, len(expected))
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			t.Fatal("cannot read fixture interface addresses")
		}
		for _, addr := range addresses {
			ip, err := netip.ParsePrefix(addr.String())
			if err != nil || !ip.Addr().Is4() {
				t.Fatal("unexpected non-IPv4 address on fixture bridge")
			}
			address := ip.Addr().String()
			if _, duplicate := found[address]; duplicate {
				t.Fatal("fixture has an ambiguous network path")
			}
			found[address] = iface.Name
		}
	}
	if len(found) != len(expected) {
		t.Fatal("fixture has an unexpected additional network path")
	}
	for _, address := range expected {
		if _, present := found[address]; !present {
			t.Fatal("fixture bridge address does not match its owned topology")
		}
	}
	return found
}

func writeDirectFixtureProfile(t *testing.T, controlInterface string) {
	t.Helper()
	// Only the raw receiver is preconfigured. The local sender supplies
	// the shared bridge through its physical interface callback. The
	// control link still carries management, signal and relay sockets.
	// Include the new-profile defaults that differ when an existing JSON
	// profile is read. In particular, the legacy SSH default is enabled.
	profile, err := json.Marshal(struct {
		IFaceBlackList    []string
		WgPort            int
		ServerSSHAllowed  bool
		RemoteJobsAllowed bool
	}{
		IFaceBlackList: []string{"lo", controlInterface},
		WgPort:         iface.DefaultWgPort,
	})
	if err != nil || os.MkdirAll(directProfileDir, 0700) != nil {
		t.Fatal("cannot initialize isolated peer profile")
	}
	writeHostedPrivate(t, filepath.Join(directProfileDir, "config.json"), profile)
}

func directCanaryResponder(conn *net.UDPConn) {
	var payload [24]byte
	for {
		n, addr, err := conn.ReadFromUDPAddrPort(payload[:])
		if err != nil {
			return
		}
		if n == len(payload) {
			_, _ = conn.WriteToUDPAddrPort(payload[:], addr)
		}
	}
}

func directUDPProbe(address string) bool {
	endpoint := netip.AddrPortFrom(netip.MustParseAddr(address), directCanaryPort)
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(endpoint))
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(900 * time.Millisecond))
	var nonce, reply [24]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		panic("cannot generate isolated canary nonce")
	}
	if n, err := conn.Write(nonce[:]); err != nil || n != len(nonce) {
		return false
	}
	n, err := conn.Read(reply[:])
	if err != nil {
		return false
	}
	if n != len(reply) || reply != nonce {
		panic("unexpected raw UDP response in isolated fixture")
	}
	return true
}

func waitDirect(t *testing.T, ctx context.Context, failure string, ready func() bool) {
	t.Helper()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if ready() {
			return
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	t.Fatal(failure)
}

func writeDirectMarker(t *testing.T, filename string) {
	t.Helper()
	path := filepath.Join(directFixtureExchange, filename)
	writeHostedPrivate(t, path+".new", []byte("ok"))
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal("cannot record the isolated phase marker")
	}
}

func hasDirectMarker(filename string) bool {
	raw, err := os.ReadFile(filepath.Join(directFixtureExchange, filename))
	return err == nil && string(raw) == "ok"
}
