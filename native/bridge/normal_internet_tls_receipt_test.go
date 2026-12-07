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
	"encoding/json"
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
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

var normalInternetTLSChild = flag.Bool("syn443-normal-internet-tls-child", false, "run the isolated synthetic TLS receipt fixture")

// The native boundary starts after signature/configuration verification. The
// companion signed-policy fixture covers the same 23-choice public graph shape;
// neither layer claims JWS-to-TUN or physical Wi-Fi/cellular acceptance.
func TestNormalInternetMandatoryTLSNeedsFreshGroupReceiptOnBothModes(t *testing.T) {
	if *normalInternetTLSChild {
		for _, mode := range []string{"WIFI", "CELLULAR"} {
			t.Run(mode, func(t *testing.T) { normalInternetTLSReceipt(t, mode) })
		}
		return
	}
	if runtime.GOOS != "linux" {
		t.Skip("isolated standard Linux trust-store fixture")
	}
	// A fresh process reads an ephemeral standard system-root file. No shared
	// test process or production trust configuration receives a new root hook.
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
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNormalInternetMandatoryTLSNeedsFreshGroupReceiptOnBothModes$", "-test.v", "-test.timeout=40s", "-syn443-normal-internet-tls-child")
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, "SYN443_NORMAL_INTERNET_TLS_") && !strings.HasPrefix(variable, "SSL_CERT_FILE=") && !strings.HasPrefix(variable, "SSL_CERT_DIR=") {
			command.Env = append(command.Env, variable)
		}
	}
	command.Env = append(command.Env, "SYN443_NORMAL_INTERNET_TLS_KEY="+keyFile,
		"SSL_CERT_FILE="+certificateFile, "SSL_CERT_DIR="+directory)
	output, err := command.CombinedOutput()
	if err != nil || bytes.Count(output, []byte("SYN443_LOCAL_STAGE=complete\n")) != 2 {
		// Child helper errors can contain local addresses. Keep only a closed
		// observation stage; never copy subprocess output into public CI logs.
		stage := "unobserved"
		for _, line := range bytes.Split(output, []byte{'\n'}) {
			if value := strings.TrimSpace(string(line)); strings.HasPrefix(value, "SYN443_LOCAL_STAGE=") {
				candidate := strings.TrimPrefix(value, "SYN443_LOCAL_STAGE=")
				for _, allowed := range []string{"trust", "graph", "initial", "tls_failure", "replacement", "drain", "fences", "complete"} {
					if candidate == allowed {
						stage = allowed
					}
				}
			}
		}
		t.Fatalf("isolated mandatory TLS/receipt fixture failed at closed stage %s", stage)
	}
}

type normalInternetProxy struct {
	wire                            *wireFixture
	country, mandatory, echo, hello atomic.Int32
	breakMandatory                  atomic.Bool
}

func normalInternetTLSReceipt(t *testing.T, mode string) {
	stage := func(value string) { fmt.Println("SYN443_LOCAL_STAGE=" + value) }
	stage("trust")
	certificate, err := tls.LoadX509KeyPair(os.Getenv("SSL_CERT_FILE"), os.Getenv("SYN443_NORMAL_INTERNET_TLS_KEY"))
	if err != nil {
		t.Fatal("synthetic child TLS identity unavailable")
	}
	var countryRequests, mandatoryRequests atomic.Int32
	server := func(country bool) *httptest.Server {
		result := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			if country && request.URL.Path == "/" {
				countryRequests.Add(1)
				body := `{"ip":"192.0.2.1","country":"DE"}`
				w.Header().Set("Content-Length", fmt.Sprint(len(body)))
				_, _ = io.WriteString(w, body)
			} else if !country && request.URL.Path == "/generate_204" {
				mandatoryRequests.Add(1)
				w.WriteHeader(http.StatusNoContent)
			} else {
				t.Error("synthetic TLS endpoint received an unassigned request")
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		result.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
		result.Config.ErrorLog = log.New(io.Discard, "", 0)
		result.StartTLS()
		t.Cleanup(result.Close)
		return result
	}
	country, mandatory := server(true), server(false)
	mandatoryAddress := mandatory.Listener.Addr().String()
	dialPinned := func(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, mandatoryAddress)
	}
	check := routeCheck{Method: "https_204", Target: mandatory.URL + "/generate_204"}
	if code, complete := probeRoute(t.Context(), dialPinned, check); code != "ok" || !complete || mandatoryRequests.Load() != 1 {
		t.Fatal("ordinary strict system-root TLS control did not pass")
	}
	wrongName := check
	wrongName.Target = strings.Replace(check.Target, "127.0.0.1", "127.0.0.2", 1)
	var cause string
	if code, complete := probeRouteWithDetail(t.Context(), dialPinned, wrongName, nil, bootMillis, &cause); code != "tls_failed" || !complete ||
		cause != "certificate_name_mismatch" || mandatoryRequests.Load() != 1 {
		t.Fatal("strict mismatched-name control did not reject before HTTP")
	}
	echo := listenWire(t, func(conn net.Conn) { _, _ = io.Copy(conn, conn) })
	addresses := []string{country.Listener.Addr().String(), mandatoryAddress, echo.listener.Addr().String()}
	nodes, paths := map[string]map[string]any{}, [][]string{}
	proxies := make([]*normalInternetProxy, 23)
	for i := range proxies {
		proxy := &normalInternetProxy{}
		proxy.wire = listenWire(t, func(conn net.Conn) {
			reader := bufio.NewReader(conn)
			request, err := http.ReadRequest(reader)
			if err != nil || request.Method != http.MethodConnect {
				t.Error("synthetic proxy did not receive CONNECT")
				return
			}
			allowed := false
			for _, address := range addresses {
				allowed = allowed || request.Host == address
			}
			if !allowed {
				t.Error("synthetic proxy rejected an unassigned destination")
				return
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			switch request.Host {
			case addresses[0]:
				proxy.country.Add(1)
			case addresses[1]:
				proxy.mandatory.Add(1)
				if proxy.breakMandatory.Load() {
					var header [5]byte
					if _, err := io.ReadFull(reader, header[:]); err != nil || header[0] != 22 || header[1] != 3 {
						t.Error("accepted CONNECT did not carry a TLS handshake record")
						return
					}
					size := int(header[3])<<8 | int(header[4])
					if size < 4 || size > 18432 {
						t.Error("synthetic ClientHello record exceeded its bound")
						return
					}
					hello := make([]byte, size)
					if _, err := io.ReadFull(reader, hello); err != nil || hello[0] != 1 {
						t.Error("synthetic proxy did not observe a complete ClientHello record")
						return
					}
					proxy.hello.Add(1)
					return // Successful CONNECT, actual TLS failure, no target dial.
				}
			case addresses[2]:
				proxy.echo.Add(1)
			}
			relayWire(conn, reader, request.Host)
		})
		id := fmt.Sprintf("p%02d", i)
		nodes[id], paths = proxy.wire.node("http", id), append(paths, []string{id})
		proxies[i] = proxy
	}
	stage("graph")
	r, instance := privateAdaptiveOutboundFixture(t, map[string]string{"managed": "internet"}, []map[string]any{
		{"type": privateAdaptiveOutboundType, "tag": "managed", "group": "internet"}, {"type": "direct", "tag": "existing"},
	})
	catalogue := privateAdaptiveOutboundCatalogue(t, r.ctx, instance.Router(), nodes)
	var metadata map[string]any
	if json.Unmarshal(privateAdaptiveMetadata(t, paths, "NON_RU", []string{"TCP", "IPV4"}), &metadata) != nil {
		t.Fatal("synthetic graph could not be decoded")
	}
	metadata["groups"].([]any)[0].(map[string]any)["id"] = "internet"
	for _, hop := range metadata["hops"].([]any) {
		hop.(map[string]any)["entryModes"] = []string{"WIFI", "CELLULAR"}
	}
	now := &atomic.Int64{}
	now.Store(bootMillis())
	lease := &leaseGuard{clock: now.Load}
	if lease.set(now.Load()+1_000_000) != nil {
		t.Fatal("synthetic bounded lease rejected")
	}
	plans := map[string][]routeCheck{"internet": {
		{Method: "https_exit_country", Target: country.URL + "/", ExpectedExitClass: "NON_RU"}, check,
	}}
	hub, err := newPrivateAdaptiveHub(catalogue, privateAdaptiveMarshal(t, metadata), plans, strings.Repeat("a", 64), mode, 128, lease)
	if err != nil || !r.initialize(hub) {
		t.Fatal("normal Internet graph/mandatory program could not initialize")
	}
	cleanupPrivatePool(t, hub.pool)
	t.Cleanup(hub.Close)
	owner, err := newPrivateAdaptiveOwner(r, strings.Repeat("b", 64), mode, strings.Repeat("c", 64), nil)
	if err != nil {
		t.Fatal("normal Internet native owner rejected")
	}
	t.Cleanup(owner.Close)
	if instance.Start() != nil {
		t.Fatal("actual managed adapter could not start")
	}
	runtime := &Runtime{adaptive: owner, platform: &platform{lease: lease}}
	managed := privateAdaptiveOutboundNode(t, instance, "managed")
	start := func(request string, path []string) privateAdaptiveOwnerReport {
		t.Helper()
		epoch, scope, _ := owner.context()
		if !adaptiveRuntimeCommand(t, runtime, map[string]any{"command": "start", "nativeEpoch": epoch, "scope": scope,
			"request": request, "group": "internet", "hops": path}) {
			t.Fatal("current assigned group request denied")
		}
		return awaitPrivateAdaptiveOwner(t, owner)
	}
	commit := func(proof privateAdaptiveOwnerReport) bool {
		return adaptiveRuntimeCommand(t, runtime, map[string]any{"command": "commit", "nativeEpoch": proof.NativeEpoch,
			"scope": proof.Scope, "request": proof.Request, "receipt": proof.Receipt})
	}
	dial := func() net.Conn {
		t.Helper()
		conn, err := managed.DialContext(t.Context(), "tcp", M.ParseSocksaddr(addresses[2]))
		if err != nil {
			t.Fatal("selected data path dial failed")
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	stage("initial")
	proof := start("initial", paths[0])
	if proof.Code != "verified" || proof.Receipt == "" || proof.GroupSelected {
		t.Fatal("mandatory checks did not produce an uncommitted initial receipt")
	}
	if conn, err := managed.DialContext(t.Context(), "tcp", M.ParseSocksaddr(addresses[2])); conn != nil || err != errPrivatePath {
		t.Fatal("uncommitted group borrowed a default/direct path")
	}
	if !commit(proof) || commit(proof) {
		t.Fatal("initial actual receipt denied or replayed")
	}
	old := dial()
	privateAdaptiveEcho(t, old, "initial-owned-normal-internet")
	stage("tls_failure")
	proxies[0].breakMandatory.Store(true)
	failed := start("mandatory-failed", paths[0])
	if failed.Code != "check_failed" || failed.CheckCode != "tls_failed" || failed.Receipt != "" || !failed.GroupSelected ||
		failed.IngressFailure != nil || proxies[0].hello.Load() != 1 || proxies[0].country.Load() != 2 || commit(proof) {
		t.Fatal("actual post-dial mandatory TLS failure lost its evidence or gained selection authority")
	}
	privateAdaptiveEcho(t, old, "target-failure-keeps-owned-flow")
	stage("replacement")
	replacement := start("replacement", paths[1])
	if replacement.Code != "verified" || replacement.Receipt == "" || !replacement.GroupSelected ||
		proxies[1].country.Load() != 1 || proxies[1].mandatory.Load() != 1 || proxies[1].echo.Load() != 0 {
		t.Fatal("replacement did not prove both assigned checks without switching payload")
	}
	beforeCommit := dial()
	privateAdaptiveEcho(t, beforeCommit, "still-old-before-explicit-ack")
	_ = beforeCommit.Close()
	if proxies[0].echo.Load() != 2 || !commit(replacement) || commit(replacement) {
		t.Fatal("actual group ACK/replay or pre-commit data ownership failed")
	}
	hub.mu.Lock()
	hub.pool.mu.Lock()
	drainDeadline := hub.cache[paths[0][0]].entry.drainDeadline
	actualPoolNow := hub.pool.lease.clock()
	hub.pool.mu.Unlock()
	hub.mu.Unlock()
	if hub.pool.lease != lease || actualPoolNow != now.Load() || drainDeadline-actualPoolNow != 5_000 {
		t.Fatal("exported commit drain did not use the exact atomic pool/lease clock")
	}
	current := dial()
	privateAdaptiveEcho(t, current, "fresh-receipt-new-owned-path")
	privateAdaptiveEcho(t, old, "old-stream-does-not-migrate")
	if proxies[1].echo.Load() != 1 || proxies[0].echo.Load() != 2 || echo.calls.Load() != 3 ||
		countryRequests.Load() != 3 || mandatoryRequests.Load() != 3 {
		t.Fatal("actual path/target counts revealed fallback or a missing mandatory check")
	}
	for _, proxy := range proxies[2:] {
		if proxy.wire.calls.Load() != 0 {
			t.Fatal("23-choice declaration triggered an unrequested probe")
		}
	}
	stage("drain")
	// The exported normal commit fixes a five-second BOOTTIME drain. The
	// pool's separate 120-second cleanup fallback is not this RPC guarantee.
	now.Add(4_999)
	privateAdaptiveEcho(t, old, "old-owner-before-five-second-bound")
	now.Add(1)
	if n, err := old.Write([]byte("expired-old-path")); n != 0 || err != errPrivatePath {
		t.Fatal("ordinary commit extended its five-second drain")
	}
	privateAdaptiveEcho(t, current, "replacement-survives-old-drain")
	stage("fences")
	runtime.InvalidateAdaptiveContext()
	if commit(replacement) || readPrivateAdaptiveOwner(t, owner).Ready {
		t.Fatal("old receipt survived native network invalidation")
	}
	if n, err := current.Write([]byte("stale-current-path")); n != 0 || err != errPrivatePath {
		t.Fatal("epoch invalidation retained old payload authority")
	}
	if runtime.SetLeaseDeadline(1) != nil {
		t.Fatal("explicit authorization withdrawal failed")
	}
	if raw := runtime.AdaptiveStatus(); strings.Contains(raw, "127.0.0.") || strings.Contains(raw, country.URL) || strings.Contains(raw, mandatory.URL) {
		t.Fatal("closed adaptive status exposed a local target")
	}
	stage("complete")
}
