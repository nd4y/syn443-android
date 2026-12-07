package enrollment

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

// This file is copied only into a disposable checkout of the pinned public
// server. It checks the wire and proof at loopback, with no store or publish
// authority. SQL admission, bootstrap registry and MFA/ACL have their own tests.
func TestAndroidAC26WitnessWire(t *testing.T) {
	readyPath := os.Getenv("SYN443_AC26_READY")
	if readyPath == "" {
		t.Fatal("AC26 fixture requires a disposable host")
	}
	newValue := func() string {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			t.Fatal("AC26 fixture randomness unavailable")
		}
		return base64.RawURLEncoding.EncodeToString(raw[:])
	}
	const preparePath = "/ac26-fixture/prepare"
	adminToken, deviceToken, deviceNonce := newValue(), newValue(), newValue()
	var state struct {
		sync.Mutex
		device, deviceJKT, trialID, intentHash, baselineHash string
		bootstrap                                            localTrialInstalledBootstrap
		rejected, accepted, other                            int
	}
	var origin string
	done := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.Lock()
		defer state.Unlock()
		if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.Header.Get("Origin") != "" ||
			(r.URL.Path != preparePath && r.URL.Path != localTrialDeviceWitnessPath) {
			state.other++
			http.NotFound(w, r)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
		if err != nil {
			http.Error(w, "fixture request too large", http.StatusBadRequest)
			return
		}
		defer clear(raw)
		now := time.Now()
		proof := r.Header.Get("DPoP")
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == preparePath {
			var body struct {
				Origin, Actor, RequestID, TrialID, PreviewID, PreviewHash string
				Device, DeviceJKT, BaselineHash                           string
				Bootstrap                                                 localTrialInstalledBootstrap
			}
			admin, proofErr := identity.RequestProof(proof, identity.ProofContext{
				Method: r.Method, URI: origin + preparePath, Token: adminToken, BodyHash: identity.Hash(raw), Now: now,
			})
			if state.intentHash != "" || r.Header.Get("Authorization") != "DPoP "+adminToken || proofErr != nil ||
				identity.Decode(raw, &body, true) != nil || admin.Thumbprint == body.DeviceJKT ||
				!idPattern.MatchString(body.Device) || !overlayDigest(body.DeviceJKT) || !overlayDigest(body.BaselineHash) ||
				!body.Bootstrap.valid() {
				http.Error(w, "fixture preparation rejected", http.StatusForbidden)
				return
			}
			intent, hashErr := localtrial.AdmissionIntentHash(body.Origin, body.Actor, body.RequestID, localtrial.AdmissionRequest{
				SchemaVersion: 1, TrialID: body.TrialID, PreviewID: body.PreviewID, PreviewHash: body.PreviewHash,
			})
			if hashErr != nil {
				http.Error(w, "fixture intent rejected", http.StatusForbidden)
				return
			}
			state.device, state.deviceJKT, state.trialID = body.Device, body.DeviceJKT, body.TrialID
			state.intentHash, state.baselineHash, state.bootstrap = intent, body.BaselineHash, body.Bootstrap
			_ = json.NewEncoder(w).Encode(map[string]string{"access": deviceToken, "nonce": deviceNonce})
			return
		}

		witness, decodeErr := decodeLocalTrialDeviceWitness(raw)
		proofContext := identity.ProofContext{
			Method: r.Method, URI: origin + localTrialDeviceWitnessPath, Token: deviceToken, BodyHash: identity.Hash(raw), Now: now,
		}
		if state.intentHash == "" || state.accepted != 0 || r.Header.Get("Authorization") != "DPoP "+deviceToken ||
			decodeErr != nil || witness.SchemaVersion != 2 || witness.TargetDevice != state.device || witness.TrialID != state.trialID ||
			witness.AdminIntentHash != state.intentHash || witness.BaselineEnvelopeHash != state.baselineHash ||
			witness.BaselinePolicyRevision != 11 || witness.BaselineActivationGeneration != 4 ||
			witness.InstalledBootstrap == nil || *witness.InstalledBootstrap != state.bootstrap {
			state.other++
			http.Error(w, "fixture witness rejected", http.StatusForbidden)
			return
		}
		device, proofErr := identity.RequestProof(proof, proofContext)
		if proofErr != nil || device.Thumbprint != state.deviceJKT || device.Claims.Nonce != deviceNonce {
			// The single negative control uses the right key, lease and nonce,
			// but signs the hash of the same body with one trailing space.
			wrongBytes := append(append([]byte(nil), raw...), ' ')
			proofContext.BodyHash = identity.Hash(wrongBytes)
			clear(wrongBytes)
			wrong, wrongErr := identity.RequestProof(proof, proofContext)
			if proofErr != nil && wrongErr == nil && wrong.Thumbprint == state.deviceJKT && wrong.Claims.Nonce == deviceNonce {
				state.rejected++
			} else {
				state.other++
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"access_denied"}`))
			return
		}
		state.accepted++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"schemaVersion": 2, "witnessId": identity.Hash(raw), "expiresAtMs": now.Add(45 * time.Second).UnixMilli(),
		})
		close(done)
	})
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{newAC26LoopbackCertificate(t)}}
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.Config.ReadTimeout = 5 * time.Second
	server.Config.WriteTimeout = 5 * time.Second
	server.Config.MaxHeaderBytes = 32768
	origin = "https://" + server.Listener.Addr().String()
	server.StartTLS()
	defer server.Close()
	ready, err := json.Marshal(map[string]string{
		"origin": origin, "certificate": base64.StdEncoding.EncodeToString(server.Certificate().Raw), "challenge": adminToken,
	})
	if err != nil || os.WriteFile(readyPath+".tmp", ready, 0600) != nil || os.Rename(readyPath+".tmp", readyPath) != nil {
		t.Fatal("AC26 fixture could not notify the host")
	}
	defer os.Remove(readyPath)
	select {
	case <-done:
	case <-time.After(90 * time.Second):
		t.Fatal("AC26 fixture never accepted the witnessed Android request")
	}
	state.Lock()
	defer state.Unlock()
	if state.accepted != 1 || state.rejected != 1 || state.other != 0 {
		t.Fatal("AC26 fixture did not demonstrate one wire rejection and one acceptance")
	}
	t.Log("AC26 witness wire verified with the pinned server decoder and request-proof verifier")
}

func newAC26LoopbackCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("AC26 loopback certificate key unavailable")
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal("AC26 loopback certificate unavailable")
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
