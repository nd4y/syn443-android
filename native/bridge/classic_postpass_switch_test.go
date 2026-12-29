package bridge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

var classicPostPassChild = flag.Bool("syn443-classic-postpass-child", false, "run the isolated classic URLTest fixture")

func TestClassicURLTestSecondScanSwitchesAfterHTTPSPassWithoutNetworkChange(t *testing.T) {
	if *classicPostPassChild {
		classicSecondScanAfterHTTPSPass(t)
		return
	}
	if runtime.GOOS != "linux" {
		t.Skip("isolated standard Linux trust-store fixture")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("synthetic TLS key generation failed")
	}
	now := time.Now()
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic local fixture"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal("synthetic TLS certificate creation failed")
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal("synthetic TLS key encoding failed")
	}
	directory := t.TempDir()
	certificateFile, keyFile := filepath.Join(directory, "root.pem"), filepath.Join(directory, "key.pem")
	if os.WriteFile(certificateFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600) != nil ||
		os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey}), 0600) != nil {
		t.Fatal("synthetic TLS fixture write failed")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestClassicURLTestSecondScanSwitchesAfterHTTPSPassWithoutNetworkChange$", "-test.v", "-test.timeout=30s", "-syn443-classic-postpass-child")
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, "SYN443_CLASSIC_POSTPASS_") && !strings.HasPrefix(variable, "SSL_CERT_FILE=") && !strings.HasPrefix(variable, "SSL_CERT_DIR=") {
			command.Env = append(command.Env, variable)
		}
	}
	command.Env = append(command.Env, "SYN443_CLASSIC_POSTPASS_KEY="+keyFile, "SSL_CERT_FILE="+certificateFile, "SSL_CERT_DIR="+directory)
	output, err := command.CombinedOutput()
	if err != nil || bytes.Count(output, []byte("SYN443_CLASSIC_STAGE=complete\n")) != 1 {
		stage := "unobserved"
		for _, line := range bytes.Split(output, []byte{'\n'}) {
			candidate := strings.TrimPrefix(strings.TrimSpace(string(line)), "SYN443_CLASSIC_STAGE=")
			for _, allowed := range []string{"trust", "initial", "second_scan", "post_pass", "control", "complete"} {
				if candidate == allowed {
					stage = allowed
				}
			}
		}
		// Keep child helper errors and local target data outside public CI output.
		t.Fatalf("isolated classic URLTest fixture failed at closed stage %s", stage)
	}
}

// This is a configured-target availability variant. A's configured HTTP target
// becomes unavailable only in scan two, while its distinct mandatory HTTPS stays
// healthy. It makes no all-healthy latency-ranking or physical-device claim.
func classicSecondScanAfterHTTPSPass(t *testing.T) {
	stage := func(value string) { fmt.Println("SYN443_CLASSIC_STAGE=" + value) }
	stage("trust")
	certificate, err := tls.LoadX509KeyPair(os.Getenv("SSL_CERT_FILE"), os.Getenv("SYN443_CLASSIC_POSTPASS_KEY"))
	if err != nil {
		t.Fatal("synthetic child TLS identity unavailable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var healthRequests, mandatoryRequests, rejectedHellos atomic.Int32
	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodHead || request.URL.Path != "/health" {
			t.Error("configured target received an unexpected request")
			return
		}
		healthRequests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(health.Close)
	mandatory := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.URL.Path != "/generate_204" {
			t.Error("mandatory target received an unexpected request")
			return
		}
		mandatoryRequests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	mandatory.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	mandatory.Config.ErrorLog = log.New(io.Discard, "", 0)
	mandatory.StartTLS()
	t.Cleanup(mandatory.Close)
	healthAddress, mandatoryAddress := health.Listener.Addr().String(), mandatory.Listener.Addr().String()
	aUnavailable, bPending, bRelease := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	releaseB := func() { releaseOnce.Do(func() { close(bRelease) }) }
	defer releaseB()
	var aHealth, bHealth, aMandatory, bMandatory atomic.Int32
	proxy := func(isA bool) *wireFixture {
		return listenWire(t, func(conn net.Conn) {
			reader := bufio.NewReader(conn)
			request, err := http.ReadRequest(reader)
			if err != nil || request.Method != http.MethodConnect || request.Host != healthAddress && request.Host != mandatoryAddress {
				t.Error("synthetic proxy received an unassigned CONNECT")
				return
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			if request.Host == healthAddress {
				inner, err := http.ReadRequest(reader)
				if err != nil || inner.Method != http.MethodHead || inner.Host != healthAddress || inner.URL.Path != "/health" {
					t.Error("configured probe did not send its actual HEAD request")
					return
				}
				counter := &bHealth
				if isA {
					counter = &aHealth
				}
				round := counter.Add(1)
				if round < 1 || round > 2 {
					t.Error("configured probe started an extra scan")
					return
				}
				if isA && round == 2 {
					close(aUnavailable)
					return // Only A's configured target fails in scan two.
				}
				if !isA && round == 1 {
					return // Initial scan can verify only A.
				}
				if !isA {
					close(bPending)
					select {
					case <-bRelease:
					case <-ctx.Done():
						return
					}
				}
				var forwarded bytes.Buffer
				if inner.Write(&forwarded) != nil {
					t.Error("configured HEAD request could not be forwarded")
					return
				}
				relayWire(conn, io.MultiReader(&forwarded, reader), healthAddress)
				return
			}
			if isA {
				aMandatory.Add(1)
				relayWire(conn, reader, mandatoryAddress)
				return
			}
			bMandatory.Add(1)
			// Same real successful CONNECT + ClientHello-close boundary as #358.
			var header [5]byte
			if _, err := io.ReadFull(reader, header[:]); err != nil || header[0] != 22 || header[1] != 3 {
				t.Error("accepted B path did not carry a TLS handshake record")
				return
			}
			size := int(header[3])<<8 | int(header[4])
			if size < 4 || size > 18432 {
				t.Error("synthetic ClientHello record exceeded its bound")
				return
			}
			hello := make([]byte, size)
			if _, err := io.ReadFull(reader, hello); err != nil || hello[0] != 1 {
				t.Error("accepted B path did not carry a complete ClientHello record")
				return
			}
			rejectedHellos.Add(1)
		})
	}
	a, b := proxy(true), proxy(false)
	instance, _ := wireNetworkBox(t, nil, []map[string]any{a.node("http", "a"), b.node("http", "b"),
		{"type": "urltest", "tag": "group", "outbounds": []string{"a", "b"}, "url": health.URL + "/health", "interval": "1m", "interrupt_exist_connections": false},
	}, map[string]any{"route": map[string]any{"final": "group"}})
	groupNode, ok := instance.Outbound().Outbound("group")
	if !ok {
		t.Fatal("actual URLTest group unavailable")
	}
	selected := groupNode.(interface{ Now() string })
	tester := groupNode.(interface{ CheckOutbounds() })
	lookup := func(tag string) (adapter.Outbound, bool) { return instance.Outbound().Outbound(tag) }
	runner := newRouteRunner(ctx, lookup)
	defer runner.stop()
	runner.nodes = map[string]routeNode{"a": {ID: "route-a", Kind: "http"}, "b": {ID: "route-b", Kind: "http"}, "group": {ID: "route-group", Kind: "urltest"}}
	ownerEpoch := runner.ownerEpoch.Load()
	check := routeCheck{Method: "https_204", Target: mandatory.URL + "/generate_204"}
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	// Snapshot polling is only a readiness barrier. Each HTTPS result below
	// independently requires the native per-dial actual-member witness.
	for selected.Now() != "a" {
		select {
		case <-ctx.Done():
			t.Fatal("initial configured scan did not verify A")
		case <-ticker.C:
		}
	}
	stage("initial")
	first := runner.runPlan(ctx, routePlan{ID: "route-group", Outbound: "group", Checks: []routeCheck{check}})
	if !first.OK || !first.Complete || first.Code != "ok" || first.selectionProof ||
		len(first.Path) != 2 || first.Path[0] != "route-group" || first.Path[1] != "route-a" || mandatoryRequests.Load() != 1 {
		t.Fatal("strict initial HTTPS lost its actual A dispatch")
	}
	finished, retired := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(retired)
		for {
			if ctx.Err() != nil {
				finished <- ctx.Err()
				return
			}
			// The outer API calls group.CheckOutbounds(true). URLTest(ctx)
			// instead retains fresh history and cannot establish this second scan.
			tester.CheckOutbounds()
			if aHealth.Load() >= 2 && bHealth.Load() >= 2 {
				finished <- nil
				return
			}
			// An initial scan can still be retiring. A coalesced call starts
			// no work. Exact counters below reject a duplicate new batch.
			select {
			case <-ctx.Done():
				finished <- ctx.Err()
				return
			case <-ticker.C:
			}
		}
	}()
	defer func() {
		cancel()
		releaseB()
		select {
		case <-retired:
		case <-time.After(5 * time.Second):
			t.Error("owned configured scan did not retire")
		}
	}()
	stage("second_scan")
	for _, ready := range []<-chan struct{}{aUnavailable, bPending} {
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal("second configured scan did not reach its barriers")
		}
	}
	if mandatoryRequests.Load() != 1 || selected.Now() != "a" {
		t.Fatal("held configured scan changed the passed mandatory observation")
	}
	releaseB()
	var scanErr error
	select {
	case scanErr = <-finished:
	case <-ctx.Done():
		t.Fatal("second configured scan did not complete")
	}
	if scanErr != nil || selected.Now() != "b" || aHealth.Load() != 2 || bHealth.Load() != 2 || healthRequests.Load() != 2 {
		t.Fatal("configured target availability did not select B exactly once")
	}
	stage("post_pass")
	failed := runner.runPlan(ctx, routePlan{ID: "route-group", Outbound: "group", Checks: []routeCheck{check}})
	if failed.OK || !failed.Complete || failed.Code != "tls_failed" || failed.selectionProof ||
		len(failed.Path) != 2 || failed.Path[0] != "route-group" || failed.Path[1] != "route-b" || rejectedHellos.Load() != 1 {
		t.Fatal("post-pass TLS failure lost its actual B dispatch")
	}
	stage("control")
	control := runner.runPlan(ctx, routePlan{ID: "route-a", Outbound: "a", Checks: []routeCheck{check}})
	currentGroup, stillPresent := lookup("group")
	if !control.OK || !control.Complete || control.Code != "ok" || len(control.Path) != 1 || control.Path[0] != "route-a" ||
		mandatoryRequests.Load() != 2 || aMandatory.Load() != 2 || bMandatory.Load() != 1 || healthRequests.Load() != 2 ||
		runner.ownerEpoch.Load() != ownerEpoch || ctx.Err() != nil || !stillPresent || currentGroup != groupNode || selected.Now() != "b" {
		t.Fatal("distinct A HTTPS health, exact path counts or unchanged owner epoch were lost")
	}
	// Both scans and all HTTPS checks use the same actual box and route-owner
	// epoch. No InterfaceUpdated, ResetNetwork, manual selection or score write.
	stage("complete")
}
