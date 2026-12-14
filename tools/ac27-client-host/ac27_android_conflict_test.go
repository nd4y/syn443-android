//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

// The CI driver copies this file into the pinned Control Plane test package.
// The existing Postgres TestMain owns roles and a separate, disposable database.
const ac27NativeSubject = "synthetic-ac27-android"
const ac27MobileClient = "syn443-control-mobile"

type ac27Host struct {
	api                  *catalog.API
	publisher            *ConfigurationPublisher
	oidc                 *configurationAdminOIDCFixture
	controlOrigin        string
	code, challenge      string
	nativeKey, access    string
	preview              string
	reviewed, finished   bool
	publishes, histories int
	finishedCheck        chan error
	advanceWeb           func(context.Context) error
	mu                   sync.Mutex
}

func (f *ac27Host) json(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func (f *ac27Host) issueID(sub, nonce string, now time.Time) (string, error) {
	enc := base64.RawURLEncoding
	header := enc.EncodeToString([]byte(`{"alg":"RS256","kid":"synthetic-oidc-key","typ":"JWT"}`))
	claims, err := json.Marshal(map[string]any{"iss": f.oidc.adminIssuer, "sub": sub, "aud": ac27MobileClient, "azp": ac27MobileClient,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "auth_time": now.Unix(), "nonce": nonce})
	if err != nil {
		return "", err
	}
	input := header + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, f.oidc.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return input + "." + enc.EncodeToString(signature), nil
}

func (f *ac27Host) issueSession(t *testing.T, w http.ResponseWriter, r *http.Request, raw []byte) {
	now := time.Now()
	var envelope struct {
		Nonce string `json:"nonce"`
		Form  string `json:"form"`
	}
	if f.access != "" || r.Header.Get("Authorization") != "DPoP "+f.challenge || len(raw) > 16_384 ||
		identity.Decode(raw, &envelope, true) != nil || len(envelope.Nonce) != 43 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	form, err := url.ParseQuery(envelope.Form)
	if err != nil || len(form) != 5 || form.Get("grant_type") != "authorization_code" || form.Get("client_id") != ac27MobileClient ||
		form.Get("redirect_uri") != "syn443://admin/oauth/callback" || form.Get("code") != f.code || len(form.Get("code_verifier")) != 43 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	for _, value := range form {
		if len(value) != 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	proof, err := identity.VerifyProof(r.Header.Get("DPoP"), identity.ProofContext{Method: http.MethodPost,
		URI: f.oidc.adminIssuer + "/protocol/openid-connect/token", Now: now})
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	id, err := f.issueID(ac27NativeSubject, envelope.Nonce, now)
	if err != nil {
		f.fail(w, err)
		return
	}
	refresh, err := random()
	if err != nil {
		f.fail(w, err)
		return
	}
	f.nativeKey = proof.Thumbprint
	f.access = f.oidc.token(t, f.oidc.adminIssuer, ac27MobileClient, ac27NativeSubject, f.nativeKey, now)
	f.json(w, map[string]any{"token_type": "DPoP", "access_token": f.access, "id_token": id, "refresh_token": refresh,
		"expires_in": 300, "refresh_expires_in": 600, "scope": "openid syn443.control"})
}

func (f *ac27Host) fail(w http.ResponseWriter, err error) {
	select {
	case f.finishedCheck <- err:
	default:
	}
	w.WriteHeader(http.StatusServiceUnavailable)
}

func (f *ac27Host) receiveControl(w http.ResponseWriter, r *http.Request, raw []byte) {
	if f.access == "" || r.Header.Get("Authorization") != "DPoP "+f.access {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var request invitation.Envelope
	if identity.DecodeConfiguration(raw, &request) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if request.Action == "configuration.publish" {
		proof, err := identity.RequestProof(r.Header.Get("DPoP"), identity.ProofContext{Method: http.MethodPost,
			URI: f.controlOrigin + "/v1/control/action", Token: f.access, BodyHash: identity.Hash(raw), Now: time.Now()})
		var publish configurationPublishInput
		if err != nil || proof.Thumbprint != f.nativeKey || !f.reviewed || f.publishes != 0 ||
			identity.DecodeConfiguration(request.Payload, &publish) != nil || publish.PreviewID != f.preview {
			f.fail(w, errors.New("native publication did not bind the original authenticated review"))
			return
		}
		if err := f.advanceWeb(r.Context()); err != nil {
			f.fail(w, err)
			return
		}
		f.publishes++
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	response := httptest.NewRecorder()
	f.api.ServeHTTP(response, r)
	if response.Code != http.StatusOK {
		f.fail(w, errors.New("actual Control HTTP action denied the synthetic editor"))
		return
	}
	switch request.Action {
	case "configuration.preview.request", "configuration.publish":
		var result ConfigurationRequestView
		if json.Unmarshal(response.Body.Bytes(), &result) != nil || result.State != "queued" {
			f.fail(w, errors.New("actual Control HTTP action did not enqueue"))
			return
		}
		err := f.publisher.RunOnce(r.Context(), time.Now())
		if request.Action == "configuration.preview.request" && err == nil {
			f.preview = result.ID
		} else if request.Action != "configuration.publish" || !errors.Is(err, enrollment.ErrConflict) {
			f.fail(w, errors.New("actual publisher did not produce the expected preview or conflict"))
			return
		}
	case "configuration.request.get":
		var result ConfigurationRequestView
		if json.Unmarshal(response.Body.Bytes(), &result) == nil && result.ID == f.preview && result.State == "ready" {
			f.reviewed = true
		}
	case "configuration.history.get":
		f.histories++
	}
	for name, values := range response.Header() {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(response.Code)
	_, _ = w.Write(response.Body.Bytes())
}

func (f *ac27Host) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.TLS == nil || r.URL.RawQuery != "" || f.finished {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method == http.MethodGet {
		base := f.oidc.adminIssuer + "/protocol/openid-connect"
		switch r.URL.Path {
		case "/ac27-fixture/discovery":
			f.json(w, map[string]any{"issuer": f.oidc.adminIssuer, "authorization_endpoint": base + "/auth",
				"token_endpoint": base + "/token", "jwks_uri": base + "/certs", "id_token_signing_alg_values_supported": []string{"RS256"},
				"dpop_signing_alg_values_supported": []string{"ES256"}, "code_challenge_methods_supported": []string{"S256"}})
		case "/ac27-fixture/jwks":
			f.json(w, map[string]any{"keys": []any{map[string]string{"kid": "synthetic-oidc-key", "kty": "RSA", "use": "sig",
				"alg": "RS256", "n": base64.RawURLEncoding.EncodeToString(f.oidc.key.PublicKey.N.Bytes()), "e": "AQAB"}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 262_144))
	defer clear(raw)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch r.URL.Path {
	case "/ac27-fixture/session":
		f.issueSession(t, w, r, raw)
	case "/v1/control/action":
		f.receiveControl(w, r, raw)
	case "/ac27-fixture/finish":
		proof, err := identity.VerifyProof(r.Header.Get("DPoP"), identity.ProofContext{Method: http.MethodPost,
			URI: f.controlOrigin + r.URL.Path, Token: f.challenge, BodyHash: identity.Hash(raw), Now: time.Now()})
		if err != nil || r.Header.Get("Authorization") != "DPoP "+f.challenge || proof.Thumbprint != f.nativeKey ||
			!bytes.Equal(raw, []byte("{}")) || f.publishes != 1 || f.histories != 1 {
			f.fail(w, errors.New("Android did not read history and finish without a second publish"))
			return
		}
		f.finished = true
		w.WriteHeader(http.StatusNoContent)
		select {
		case f.finishedCheck <- nil:
		default:
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestAndroidAC27ConflictWire(t *testing.T) {
	path := os.Getenv("SYN443_AC27_READY")
	if path == "" {
		t.Skip("explicit disposable Android fixture required")
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" || !filepath.IsAbs(path) || filepath.Base(path) != "ready.json" {
		t.Fatal("AC27 fixture requires its hosted ready file")
	}
	n, control, initial, publisher := layerPublisherFixture(t)
	ctx := t.Context()
	var host *ac27Host
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { host.serve(t, w, r) }))
	defer server.Close()
	origin := "https://" + server.Listener.Addr().String()
	control.Origin, publisher.Origin = origin, origin
	// Put the same device field in all three snapshots so Android can compare
	// its captured value with concurrent edits to that field.
	deviceLayer := func(revision int64, strategy string) configuration.Layer {
		return configuration.Layer{ID: n.target.Device, Kind: "device", Revision: revision,
			Changes: []configuration.Change{{Path: "/network/dnsStrategy", Operation: "set", Value: json.RawMessage(`"` + strategy + `"`)}}}
	}
	parents := append([]configuration.Layer(nil), initial.Bundles[0].Layers...)
	initial.Bundles[0].Layers = append(append([]configuration.Layer(nil), parents...), deviceLayer(1, "prefer_ipv4"))
	seed := prepareLayerPreview(t, n, control, initial, publisher, "synthetic AC27 initial configuration")
	queueLayerPublish(t, n, control, seed, "synthetic AC27 initial publication")
	if err := publisher.RunOnce(ctx, n.f.now.Add(time.Second)); err != nil {
		t.Fatal("publish the original fixture base", err)
	}
	oidc := newConfigurationAdminOIDCFixture(t)
	runtime := runtimeConfiguration(t)
	runtime.Issuer, runtime.ControlOrigin = oidc.adminIssuer, origin
	admins, err := runtime.AdminVerifier(ctx, oidc.server.Client().Transport)
	if err != nil {
		t.Fatal("create the exact synthetic admin verifier", err)
	}
	control.Verifier, publisher.Verifier = admins, admins
	api, err := catalog.NewAPI(n.api, admins, origin, control.AssuranceACR, false)
	if err != nil {
		t.Fatal("set up the actual Control API", err)
	}
	api.Configurations, api.Clock = control.ControlAction, time.Now
	native := enrollment.Owner(oidc.adminIssuer, ac27NativeSubject)
	grant, err := fixtureOwner.ExecContext(ctx, `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
 SELECT $1,action,target_kind,target_id,expires FROM catalog_acl
 WHERE actor=$2 AND action='*' AND target_kind='*' AND target_id='*'`, native, n.actor.ID)
	if err != nil {
		t.Fatal("grant only the disposable native fixture's existing scope", err)
	}
	if count, err := grant.RowsAffected(); err != nil || count != 1 {
		t.Fatal("expected exactly the existing disposable fixture grant", err)
	}
	web := newConflictEditor(t, oidc, runtime.ClientIDs[0], "synthetic-ac27-competing-web", n.actor.ID, time.Now())
	callWeb := func(ctx context.Context, action, op string, payload any, review bool) (ConfigurationRequestView, error) {
		var result ConfigurationRequestView
		body, err := json.Marshal(payload)
		if err != nil {
			return result, err
		}
		raw, err := json.Marshal(invitation.Envelope{Version: 1, Action: action, RequestID: identity.Hash([]byte(op)), Payload: body})
		if err != nil {
			return result, err
		}
		endpoint := origin + "/v1/control/action"
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
		if err != nil {
			return result, err
		}
		r.RemoteAddr = "127.0.0.1:8000"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "DPoP "+web.token)
		r.Header.Set("DPoP", signed(t, web.key, endpoint, web.token, "", raw, time.Now()))
		if review {
			r.Header.Set(contracts.ConfigurationReviewHeader, "1")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, r)
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil {
			return result, errors.New("invalid competing editor result")
		}
		return result, nil
	}
	advanceWeb := func(ctx context.Context) error {
		proposal := initial
		proposal.DraftID = "synthetic-ac27-competing-web-draft"
		layers := append(append([]configuration.Layer(nil), parents...), deviceLayer(2, "prefer_ipv6"))
		proposal.Bundles = []LayerBundle{{Device: n.target.Device, BaseRevision: 1, BaseHash: seed.Preview.DraftHash, Layers: layers}}
		queued, err := callWeb(ctx, "configuration.preview.request", "synthetic AC27 competing preview", configurationPreviewInput{proposal}, false)
		if err != nil || queued.State != "queued" || publisher.RunOnce(ctx, time.Now()) != nil {
			return errors.New("actual competing editor preview failed")
		}
		view, err := callWeb(ctx, "configuration.request.get", "synthetic AC27 competing review", map[string]string{"id": queued.ID}, true)
		var review webConfigurationPreview
		if err != nil || view.State != "ready" || identity.DecodeConfiguration(view.Result, &review) != nil ||
			review.Review == nil || review.PreviewID != queued.ID || review.Preview.Actor != web.actor {
			return errors.New("actual competing editor preview unavailable")
		}
		queued, err = callWeb(ctx, "configuration.publish", "synthetic AC27 competing publication", configurationPublishInput{review.PreviewID, review.Ticket}, false)
		if err != nil || queued.State != "queued" || publisher.RunOnce(ctx, time.Now()) != nil {
			return errors.New("actual competing editor could not advance the head")
		}
		return nil
	}
	code, err := random()
	if err != nil {
		t.Fatal("generate disposable code", err)
	}
	challenge, err := random()
	if err != nil {
		t.Fatal("generate disposable challenge", err)
	}
	host = &ac27Host{api: api, publisher: publisher, oidc: oidc, controlOrigin: origin, code: code,
		challenge: challenge, finishedCheck: make(chan error, 1), advanceWeb: advanceWeb}
	server.StartTLS()
	ready, err := json.Marshal(map[string]string{"origin": origin, "issuer": oidc.adminIssuer, "device": n.target.Device,
		"certificate": base64.StdEncoding.EncodeToString(server.Certificate().Raw), "code": code, "challenge": challenge})
	if err != nil || len(ready) > 8192 {
		t.Fatal("encode disposable ready record", err)
	}
	if err := os.WriteFile(path+".new", ready, 0600); err != nil {
		t.Fatal("write disposable ready record", err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal("expose complete disposable ready record", err)
	}
	select {
	case err := <-host.finishedCheck:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(75 * time.Second):
		t.Fatal("Android did not reach the independent fixture evidence boundary")
	}
	var revision int64
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT revision FROM managed_configuration_heads WHERE device=$1`, n.target.Device).Scan(&revision); err != nil || revision != 2 {
		t.Fatal("the competing web head must be the only published successor", err)
	}
	var total, conflicts int
	err = fixtureOwner.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE state='rejected' AND error_code='configuration_conflict')
 FROM managed_configuration_requests WHERE actor=$1 AND action='configuration.publish'`, native).Scan(&total, &conflicts)
	if err != nil || total != 1 || conflicts != 1 {
		t.Fatal("the single native publication must retain its original terminal conflict", err)
	}
}
