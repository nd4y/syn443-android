package bridge

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type trialWireService struct {
	runtime  *Runtime
	server   *httptest.Server
	roots    *x509.CertPool
	target   string
	body     string
	accepted atomic.Int32
	closed   atomic.Int32
	requests atomic.Int32
}

func newTrialWireService(t *testing.T, block func(*http.Request)) *trialWireService {
	t.Helper()
	return newTrialWirePeer(t, block, nil)
}

func newTrialWirePeer(t *testing.T, block func(*http.Request), atCertificate func()) *trialWireService {
	t.Helper()
	instance, parent := wireNetworkBox(t, nil, []map[string]any{{"type": "direct", "tag": "existing"}}, nil)
	e := &Runtime{box: instance, routes: newRouteRunner(parent, nil), platform: &platform{lease: privatePoolLease(t)}}
	e.routes.trialReady = true
	// A fresh opaque payload identifies this exchange. The Kotlin authority
	// checks signed descriptors separately.
	f := &trialWireService{runtime: e, roots: x509.NewCertPool(), body: "test." + strings.Repeat("x", 3072) + "." + wireUUID(t)}
	const path = "/.well-known/syn443/bootstrap/wire-test"
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.requests.Add(1) != 1 || r.Method != http.MethodGet || r.RequestURI != path ||
			r.TLS == nil || r.Header.Get("Accept") != "application/jose" || r.Header.Get("Cache-Control") != "no-store" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected or repeated descriptor request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/jose")
		if block != nil {
			w.Header().Set("Content-Length", strconv.Itoa(len(f.body)))
			_, _ = io.WriteString(w, f.body[:1])
			w.(http.Flusher).Flush()
			block(r)
			if r.Context().Err() == nil {
				_, _ = io.WriteString(w, f.body[1:])
			}
			return
		}
		// Exercise the real Go server's streaming response past its small-body buffer.
		_, _ = io.WriteString(w, f.body)
	}))
	f.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			f.accepted.Add(1)
		case http.StateClosed:
			f.closed.Add(1)
		}
	}
	if atCertificate != nil {
		// Loopback IPs do not send SNI. Return a configuration with no
		// static certificates so TLS must invoke GetCertificate even then.
		f.server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return &tls.Config{
				NextProtos: []string{"http/1.1"},
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
					atCertificate()
					return &f.server.TLS.Certificates[0], nil
				},
			}, nil
		}}
	}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	f.roots.AddCert(f.server.Certificate())
	f.target = f.server.URL + path
	return f
}

func trialWireCandidate(t *testing.T, exit, entry *wireFixture, final string) []byte {
	t.Helper()
	nodes := []map[string]any{{"type": "direct", "tag": "direct"}}
	proxy := exit.node("http", "exit")
	if entry != nil {
		nodes = append(nodes, entry.node("socks", "entry"))
		proxy["detour"] = "entry"
	}
	raw, err := json.Marshal(append(nodes, proxy))
	if err != nil {
		t.Fatal(err)
	}
	return trialRouteCandidate(string(raw[1:len(raw)-1]), final, trialServiceUDPDrop)
}

func (f *trialWireService) check(t *testing.T, raw []byte) *TrialServiceCheck {
	t.Helper()
	check := f.runtime.NewTrialServiceCheck(f.target, trialRouteDigest(raw), f.runtime.platform.lease.clock()+5000)
	if check == nil {
		t.Fatal("trial service admission failed")
	}
	t.Cleanup(check.Cancel)
	return check
}

func (f *trialWireService) retired(t *testing.T, check *TrialServiceCheck, raw []byte) {
	t.Helper()
	if !check.Retired() || f.runtime.routes.trial.Load() != nil {
		t.Fatal("trial returned before retiring its route ownership")
	}
	if len(check.exchange(raw, f.roots)) != 0 || !check.Retired() || f.runtime.routes.trial.Load() != nil {
		t.Fatal("one-use exchange could be replayed")
	}
	if f.runtime.box.Outbound().Default().Tag() != "existing" {
		t.Fatal("trial changed the baseline default outbound")
	}
}

func (f *trialWireService) traffic(t *testing.T, accepted, requests int32, proxies ...*wireFixture) {
	t.Helper()
	awaitPrivatePool(t, func() bool {
		for _, proxy := range proxies {
			proxy.mu.Lock()
			count := len(proxy.connections)
			proxy.mu.Unlock()
			if count != 0 {
				return false
			}
		}
		return f.accepted.Load() == f.closed.Load()
	})
	if f.accepted.Load() != accepted || f.requests.Load() != requests || f.closed.Load() != accepted {
		t.Fatal("unexpected service connection, request or retirement count")
	}
	for _, proxy := range proxies {
		if proxy.calls.Load() != 1 {
			t.Fatal("declared hop was bypassed or retried")
		}
	}
}

func TestTrialServiceWireConnectAndTwoHopRetireOnce(t *testing.T) {
	for _, mode := range []string{"http", "socks-http", "system-trust"} {
		t.Run(mode, func(t *testing.T) {
			f := newTrialWireService(t, nil)
			exit := httpWire(t, f.server.Listener.Addr().String(), "", "")
			var entry *wireFixture
			if mode == "socks-http" {
				entry = socksWire(t, exit.listener.Addr().String())
			}
			raw := trialWireCandidate(t, exit, entry, "exit")
			check := f.check(t, raw)
			if mode == "system-trust" {
				if len(check.Exchange(raw)) != 0 {
					t.Fatal("public exchange trusted a private test issuer")
				}
				f.retired(t, check, raw)
				f.traffic(t, 1, 0, exit)
				return
			}
			if string(check.exchange(raw, f.roots)) != f.body {
				t.Fatal("fresh service reply did not cross the complete candidate")
			}
			f.retired(t, check, raw)
			if entry == nil {
				f.traffic(t, 1, 1, exit)
			} else {
				f.traffic(t, 1, 1, entry, exit)
			}
		})
	}
}

func TestTrialServiceWireRefusalsNeverUseDirect(t *testing.T) {
	f := newTrialWireService(t, nil)
	var refused atomic.Int32
	proxy := listenWire(t, func(conn net.Conn) {
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil || req.Method != http.MethodConnect || req.Host != f.server.Listener.Addr().String() {
			t.Error("unexpected request to refusing proxy")
			return
		}
		refused.Add(1)
		_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	})
	raw := trialWireCandidate(t, proxy, nil, "exit")
	// Equivalent JSON but distinct bytes must not consume any socket.
	wrongHash := f.check(t, raw)
	if len(wrongHash.exchange(append([]byte(" "), raw...), f.roots)) != 0 {
		t.Fatal("unbound candidate accepted")
	}
	f.retired(t, wrongHash, raw)
	direct := trialWireCandidate(t, proxy, nil, "direct")
	invalid := f.check(t, direct)
	if len(invalid.exchange(direct, f.roots)) != 0 {
		t.Fatal("direct final accepted")
	}
	f.retired(t, invalid, direct)
	if proxy.calls.Load() != 0 || f.accepted.Load() != 0 {
		t.Fatal("invalid trial dialed before validation")
	}

	// The reachable HTTPS listener would succeed if the implementation
	// retried the failed CONNECT via the baseline direct outbound.
	check := f.check(t, raw)
	if len(check.exchange(raw, f.roots)) != 0 || refused.Load() != 1 {
		t.Fatal("proxy refusal was not terminal")
	}
	f.retired(t, check, raw)
	f.traffic(t, 0, 0, proxy)
}

func TestTrialServiceWireNetworkChangeCancelsBlockedReply(t *testing.T) {
	for _, reason := range []string{"network", "cancel"} {
		t.Run(reason, func(t *testing.T) {
			started, disconnected, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			defer close(release)
			f := newTrialWireService(t, func(r *http.Request) {
				close(started)
				select {
				case <-r.Context().Done():
					close(disconnected)
				case <-release:
				}
			})
			proxy := httpWire(t, f.server.Listener.Addr().String(), "", "")
			raw := trialWireCandidate(t, proxy, nil, "exit")
			check := f.check(t, raw)
			done := make(chan []byte, 1)
			begin := time.Now()
			go func() { done <- check.exchange(raw, f.roots) }()
			select {
			case <-started:
			case <-done:
				t.Fatal("exchange ended before the partial response")
			case <-time.After(5 * time.Second):
				t.Fatal("service never received the request")
			}
			if check.Retired() || f.runtime.routes.trial.Load() != check {
				t.Fatal("blocked exchange lost route ownership")
			}
			if other := f.runtime.NewTrialServiceCheck(f.target, trialRouteDigest(raw), f.runtime.platform.lease.clock()+5000); other != nil {
				other.Cancel()
				t.Fatal("a second trial was admitted while the first was blocked")
			}
			// relayWire has a three-second upstream deadline. Both the peer
			// disconnect and retirement must precede that independent timeout.
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			if reason == "network" {
				epoch := f.runtime.routes.ownerEpoch.Load()
				f.runtime.routes.networkChanged()
				if f.runtime.routes.ownerEpoch.Load() == epoch {
					t.Fatal("network change preserved the previous route epoch")
				}
			} else {
				check.Cancel()
			}
			select {
			case reply := <-done:
				if len(reply) != 0 {
					t.Fatal("cancelled trial returned response bytes")
				}
			case <-timer.C:
				t.Fatal("exchange did not stop on cancellation")
			}
			select {
			case <-disconnected:
			case <-timer.C:
				t.Fatal("service connection survived cancellation")
			}
			if time.Since(begin) >= 3*time.Second {
				t.Fatal("proxy deadline could have ended the exchange")
			}
			f.retired(t, check, raw)
			f.traffic(t, 1, 1, proxy)
		})
	}
}

func TestTrialServiceWireRejectsProbeOverlap(t *testing.T) {
	started, resume := make(chan struct{}), make(chan struct{})
	f := newTrialWireService(t, func(r *http.Request) {
		close(started)
		select {
		case <-resume:
		case <-r.Context().Done():
		}
	})
	r := f.runtime.routes
	r.lookup = f.runtime.box.Outbound().Outbound
	r.nodes = map[string]routeNode{"existing": {ID: "route-1", Kind: "direct"}}
	probe := listenWire(t, func(net.Conn) {})
	request, err := json.Marshal(routeRequest{Request: "ordinary", Routes: []routePlan{{
		ID: "route-1", Outbound: "existing", Checks: []routeCheck{{Method: "tcp", Target: probe.listener.Addr().String()}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	proxy := httpWire(t, f.server.Listener.Addr().String(), "", "")
	raw := trialWireCandidate(t, proxy, nil, "exit")
	check := f.check(t, raw)
	done := make(chan []byte, 1)
	go func() { done <- check.exchange(raw, f.roots) }()
	select {
	case <-started:
	case <-done:
		t.Fatal("trial ended before the partial response")
	case <-time.After(5 * time.Second):
		t.Fatal("trial did not reach the service")
	}
	epoch := r.ownerEpoch.Load()
	if f.runtime.StartRouteChecks(string(request)) {
		f.runtime.CancelRouteChecks()
		assignedDrain(t, r)
		t.Fatal("ordinary probe admitted during trial")
	}
	f.runtime.CancelRouteChecks()
	if r.ownerEpoch.Load() != epoch || r.trial.Load() != check || !check.current() || probe.calls.Load() != 0 {
		t.Fatal("ordinary probe or its cancellation interfered with the trial")
	}
	close(resume)
	select {
	case reply := <-done:
		if string(reply) != f.body {
			t.Fatal("ordinary cancellation revoked a valid trial")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("trial did not finish")
	}
	f.retired(t, check, raw)
	// The same probe must actually reach its listener after retirement.
	if !f.runtime.StartRouteChecks(string(request)) {
		t.Fatal("retirement did not release ordinary admission")
	}
	assignedDrain(t, r)
	awaitPrivatePool(t, func() bool { return probe.calls.Load() != 0 })
	f.traffic(t, 1, 1, proxy, probe)
}

func TestTrialServiceWireSuspendBeforeGet(t *testing.T) {
	for _, test := range []struct {
		name      string
		remaining int64
		requests  int32
	}{
		{"just-before", 1, 1},
		{"at-deadline", 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			var now atomic.Int64
			var certificates atomic.Int32
			f := newTrialWirePeer(t, nil, func() {
				certificates.Add(1)
				now.Add(5000 - test.remaining)
			})
			lease := f.runtime.platform.lease
			now.Store(lease.clock())
			lease.clock = now.Load
			proxy := httpWire(t, f.server.Listener.Addr().String(), "", "")
			raw := trialWireCandidate(t, proxy, nil, "exit")
			check := f.check(t, raw)
			reply := check.exchange(raw, f.roots)
			if certificates.Load() != 1 || now.Load() != check.deadline-test.remaining || !lease.allowed() {
				t.Fatal("TLS did not cross the intended BOOTTIME boundary under a valid lease")
			}
			if test.remaining == 0 && len(reply) != 0 || test.remaining > 0 && string(reply) != f.body {
				t.Fatal("unexpected exchange result at the trial deadline")
			}
			f.retired(t, check, raw)
			f.traffic(t, 1, test.requests, proxy)
		})
	}
}
