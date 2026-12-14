//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

type ac26Plan struct {
	Origin      string `json:"origin"`
	Certificate string `json:"certificate"`
	ProxyPort   int    `json:"proxyPort"`
}

type ac26Canonical struct {
	t                    *testing.T
	api                  *enrollment.API
	config               *ConfigurationControl
	configurationWorker  *ConfigurationPublisher
	policyWorker         *enrollment.Publisher
	admin                *catalog.API
	adminToken           string
	adminKey, foreignKey *ecdsa.PrivateKey
	adminActor           string
	parentLayer          configuration.Layer
	owner, grant, origin string
	foreignDevice        string
	foreignBefore        string
	device, thumbprint   string
	headHash             string
	approvalUntil        int64
	bridge               string
	done                 chan error
	advanced             bool
	mu                   sync.Mutex
}

// The bridge changes only the private HTTP connection. Enrollment sees the
// original HTTP method, request target, body and Android proof. The configured
// public origin is the Android-facing TLS listener, not the private relay.
func ac26DeviceRequest(r *http.Request, raw []byte) *http.Request {
	copy := r.Clone(r.Context())
	copy.Header.Del("X-Syn443-Ac26-Bridge")
	copy.Body = http.NoBody
	if raw != nil {
		copy.Body = io.NopCloser(bytes.NewReader(raw))
	}
	return copy
}

func ac26ForeignState(ctx context.Context, device string) (string, error) {
	var value string
	err := fixtureOwner.QueryRowContext(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_build_array(owner,jkt,revision,publication,publication_source_revision,publication_source_hash) FROM identity_devices WHERE id=$1),
 (SELECT to_jsonb(h) FROM managed_configuration_heads h WHERE device=$1),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY position) FROM managed_configuration_assignments a WHERE device=$1),
 (SELECT to_jsonb(a) FROM identity_policy_activation a WHERE device=$1))::text`, device).Scan(&value)
	return value, err
}

func ac26Source(t *testing.T, n networkFixture, owner string, port int) configuration.Layer {
	t.Helper()
	ctx := t.Context()
	now := time.Now()
	s, err := n.api.PutSource(ctx, n.actor, catalog.Source{ID: "synthetic-ac26-source", Owner: owner,
		Name: "Synthetic AC26 source", Mode: "manual", Format: "uri", Enabled: true, ValidUntil: now.Unix() + 3600,
		RefreshSeconds: 1800, MaxStaleSeconds: 1800, NetworkModes: []string{"wifi"}}, catalog.SecretPatch{Operation: "keep"}, "synthetic-ac26-source", now)
	if err != nil {
		t.Fatal("create loopback source", err)
	}
	worker, err := catalog.NewStore(fixtureSourceWorker, bytes.Repeat([]byte{81}, 32))
	if err != nil {
		t.Fatal("open restricted source worker", err)
	}
	feed := []byte(fmt.Sprintf("http://127.0.0.1:%d", port))
	job, err := n.api.Queue(ctx, n.actor, s.ID, s.Revision, "synthetic-ac26-feed", feed, now)
	if err != nil {
		t.Fatal("queue local fixture source", err)
	}
	done, err := (&catalog.Worker{Store: worker, Clock: time.Now}).ProcessOne(ctx)
	if err != nil || done.ID != job.ID || done.Phase != "succeeded" {
		t.Fatal("index local fixture source", err)
	}
	current, err := n.api.GetSource(ctx, n.actor, s.ID, time.Now())
	if err != nil || current.ActiveSnapshot == "" {
		t.Fatal("open actual source snapshot", err)
	}
	snapshot, err := n.api.GetSnapshot(ctx, n.actor, s.ID, current.ActiveSnapshot, time.Now())
	if err != nil || len(snapshot.Profiles) != 1 {
		t.Fatal("expected one local fixture profile", err)
	}
	plan := configuration.NetworkPlan{SchemaVersion: 1,
		Graph: configuration.Graph{Profiles: map[string]configuration.ProfileReference{"proxy": {SourceID: s.ID, ProfileID: snapshot.Profiles[0].ID}},
			Chains: map[string]configuration.Chain{}, Balancers: map[string]configuration.Balancer{}, Final: "proxy"},
		Network:    configuration.NetworkSettings{SchemaVersion: 1, RequiredNetworks: []string{"tcp"}, DNSFinal: "system", DNSStrategy: "prefer_ipv4"},
		Activation: n.publisher.Grants[n.target.Owner].Template.Activation}
	raw, err := json.Marshal(plan)
	var parts map[string]json.RawMessage
	if err != nil || json.Unmarshal(raw, &parts) != nil {
		t.Fatal("encode prospective local policy", err)
	}
	var changes []configuration.Change
	for _, name := range []string{"schemaVersion", "graph", "network", "activation"} {
		changes = append(changes, configuration.Change{Path: "/" + name, Operation: "set", Value: parts[name]})
	}
	return configuration.Layer{ID: "synthetic-ac26-template", Kind: "template", Revision: 1, Changes: changes}
}

func (f *ac26Canonical) action(ctx context.Context, action, requestID string, payload any, result any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(invitation.Envelope{Version: 1, Action: action, RequestID: identity.Hash([]byte(requestID)), Payload: body})
	if err != nil {
		return err
	}
	endpoint := f.config.Origin + "/v1/control/action"
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	r.RemoteAddr = "127.0.0.1:8000"
	r.Header.Set("Authorization", "DPoP "+f.adminToken)
	r.Header.Set("DPoP", signed(f.t, f.adminKey, endpoint, f.adminToken, "", raw, time.Now()))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.admin.ServeHTTP(w, r)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), result) != nil {
		return fmt.Errorf("actual scoped Control action failed: %s (%d)", action, w.Code)
	}
	return nil
}

func (f *ac26Canonical) publish(ctx context.Context, previous int64, previousHash, strategy string) error {
	revision := previous + 1
	name := fmt.Sprintf("synthetic-ac26-%d", revision)
	device := configuration.Layer{ID: f.device, Kind: "device", Revision: revision,
		Changes: []configuration.Change{{Path: "/network/dnsStrategy", Operation: "set", Value: json.RawMessage(`"` + strategy + `"`)}}}
	proposal := LayerProposal{DraftID: name, DraftRevision: 1, TargetKind: "device", TargetID: f.device, Mode: "wifi",
		ApprovalUntilMs: f.approvalUntil, Bundles: []LayerBundle{{Device: f.device, BaseRevision: previous, BaseHash: previousHash,
			Layers: []configuration.Layer{f.parentLayer, device}}}}
	var view ConfigurationRequestView
	if err := f.action(ctx, "configuration.preview.request", name+" preview", configurationPreviewInput{proposal}, &view); err != nil || view.State != "queued" {
		return errors.Join(errors.New("approved head did not queue its review"), err)
	}
	previewID := view.ID
	if err := f.configurationWorker.RunOnce(ctx, time.Now()); err != nil {
		return fmt.Errorf("compile owned preview: %w", err)
	}
	if err := f.action(ctx, "configuration.request.get", name+" review", map[string]string{"id": previewID}, &view); err != nil || view.State != "ready" {
		return errors.Join(errors.New("exact owned preview could not be read"), err)
	}
	var review ConfigurationPreviewResult
	if identity.DecodeConfiguration(view.Result, &review) != nil || review.PreviewID != previewID || len(review.Preview.Recipients) != 1 ||
		review.Preview.Recipients[0].Device != f.device || review.Preview.Recipients[0].Thumbprint != f.thumbprint {
		return errors.New("review changed the enrolled recipient")
	}
	if err := f.action(ctx, "configuration.publish", name+" publish", configurationPublishInput{review.PreviewID, review.Ticket}, &view); err != nil || view.State != "queued" {
		return errors.Join(errors.New("explicit scoped publish did not queue"), err)
	}
	if err := f.configurationWorker.RunOnce(ctx, time.Now()); err != nil {
		return fmt.Errorf("publish approved desired head: %w", err)
	}
	if err := f.action(ctx, "configuration.request.get", name+" publication", map[string]string{"id": view.ID}, &view); err != nil || view.State != "published" {
		return errors.Join(errors.New("ordinary publisher did not record completion"), err)
	}
	fmt.Println("AC26 Go review published")
	if err := f.policyWorker.RunOnce(ctx, time.Now()); err != nil {
		return fmt.Errorf("issue actual device policy: %w", err)
	}
	var policyRevision, sourceRevision int64
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT revision,publication_source_revision,publication_source_hash FROM identity_devices WHERE id=$1`, f.device).
		Scan(&policyRevision, &sourceRevision, &f.headHash); err != nil || policyRevision != revision || sourceRevision != revision || f.headHash != review.Preview.DraftHash {
		return errors.Join(errors.New("signed policy did not originate from the approved desired head"), err)
	}
	fmt.Println("AC26 Go policy SQL witnessed")
	return nil
}

func (f *ac26Canonical) enrolled(ctx context.Context, response *httptest.ResponseRecorder) error {
	var session enrollment.Session
	if json.Unmarshal(response.Body.Bytes(), &session) != nil || f.device != "" || session.DeviceID == "" || session.DeviceID == f.foreignDevice {
		return errors.New("actual Enrollment did not create a new bound device session")
	}
	f.device = session.DeviceID
	var owner, grant string
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT d.owner,d.jkt,a.grant_hash FROM identity_devices d JOIN identity_accounts a USING(owner) WHERE d.id=$1`, f.device).
		Scan(&owner, &f.thumbprint, &grant); err != nil || owner != f.owner || grant != f.grant || f.thumbprint == "" {
		return errors.Join(errors.New("actual Enrollment device scope did not match the isolated grant"), err)
	}
	fmt.Println("AC26 Go session accepted")
	if err := f.policyWorker.RunOnce(ctx, time.Now()); err != nil {
		return fmt.Errorf("admit enrollment before any policy issuance: %w", err)
	}
	var approved bool
	var revision int64
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT approved,revision FROM identity_devices WHERE id=$1`, f.device).Scan(&approved, &revision); err != nil || !approved || revision != 0 {
		return errors.Join(errors.New("initial admission must not issue a substitute policy"), err)
	}
	// UNION resolves parameter types before assignment to the bigint expiry column.
	_, err := fixtureOwner.ExecContext(ctx, `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
 SELECT $1,a,'device',$2,$4::bigint FROM unnest(ARRAY['configuration.preview','configuration.publish','configuration.assignments.write',
 'configuration.layers.read','configuration.layers.create','configuration.requests.read','configuration.drafts.read']) AS a
 UNION ALL SELECT $1,a,'template',$3,$4::bigint FROM unnest(ARRAY['configuration.layers.read','configuration.layers.create']) AS a`,
		f.adminActor, f.device, f.parentLayer.ID, time.Now().Add(time.Hour).Unix())
	if err != nil {
		return fmt.Errorf("install explicit disposable admin permissions: %w", err)
	}
	return f.publish(ctx, 0, "", "prefer_ipv4")
}

func (f *ac26Canonical) acknowledge(r *http.Request, raw []byte, w *httptest.ResponseRecorder) error {
	var report enrollment.ActivationReport
	if identity.Decode(raw, &report, true) != nil || report.Outcome != "committed" {
		return errors.New("Android did not send a genuine committed activation report")
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "DPoP ")
	if !ok {
		return errors.New("Android report did not carry a device session")
	}
	proofTime := time.Now()
	verified, err := identity.RequestProof(r.Header.Get("DPoP"), identity.ProofContext{Method: r.Method,
		URI: f.origin + r.URL.Path, Token: token, BodyHash: identity.Hash(raw), Now: proofTime})
	if err != nil || verified.Thumbprint != f.thumbprint {
		return errors.New("report was not signed by the original enrolled Android key")
	}
	binding, err := f.api.Store.Lookup(r.Context(), token, false)
	if err != nil || binding.Jkt != verified.Thumbprint || binding.Nonce != verified.Claims.Nonce ||
		binding.Device != f.device || !binding.Active {
		return errors.New("report did not use the stored original Android session")
	}
	if !f.advanced && report.PolicyRevision == 1 {
		if err := f.publish(r.Context(), 1, f.headHash, "ipv4_only"); err != nil {
			return err
		}
		f.advanced = true
		// Forward the original, still-fresh Android request against the newly
		// issued revision. A genuine older report must now fail as stale.
		f.api.ServeHTTP(w, ac26DeviceRequest(r, raw))
		if w.Code != http.StatusConflict {
			return errors.New("actual Enrollment accepted the stale Android report")
		}
		return nil
	}
	if !f.advanced || report.PolicyRevision != 2 || report.ActivePolicyRevision != 2 {
		return errors.New("Android report did not activate the new assigned revision")
	}
	foreign := ac26DeviceRequest(r, raw)
	foreign.Header.Set("DPoP", signed(f.t, f.foreignKey, f.origin+r.URL.Path, token, verified.Claims.Nonce, raw, proofTime))
	foreignResult := httptest.NewRecorder()
	f.api.ServeHTTP(foreignResult, foreign)
	if foreignResult.Code != http.StatusForbidden {
		return errors.New("actual Enrollment accepted a wrong-device signature over the genuine report")
	}
	f.api.ServeHTTP(w, ac26DeviceRequest(r, raw))
	if w.Code != http.StatusNoContent {
		return errors.New("actual Enrollment did not accept the real current Android report")
	}
	var storedRevision, active, generation int64
	var storedHash, outcome string
	if err := fixtureOwner.QueryRowContext(r.Context(), `SELECT policy_revision,active_policy_revision,activation_generation,envelope_hash,outcome
 FROM identity_policy_activation WHERE device=$1`, f.device).Scan(&storedRevision, &active, &generation, &storedHash, &outcome); err != nil ||
		storedRevision != 2 || active != 2 || generation != report.ActivationGeneration || storedHash != report.EnvelopeHash || outcome != "committed" {
		return errors.Join(errors.New("receipt did not reach actual stored activation"), err)
	}
	var inventory ConfigurationInventory
	if err := f.action(r.Context(), "configuration.inventory.get", "synthetic-ac26-activation-readback", map[string]string{"id": f.device}, &inventory); err != nil ||
		inventory.Revision != 2 || inventory.Hash != f.headHash || inventory.PublicationSource != "matches_desired" || inventory.Activation == nil ||
		inventory.Activation.State != "reported" || inventory.Activation.PolicyRevision != 2 || inventory.Activation.Outcome != "committed" ||
		inventory.Activation.ActivePolicyRevision != 2 {
		return errors.Join(errors.New("Control readback did not link desired head to device activation"), err)
	}
	state, err := ac26ForeignState(r.Context(), f.foreignDevice)
	if err != nil || state != f.foreignBefore {
		return errors.Join(errors.New("unrelated device/assignment/head/policy was changed"), err)
	}
	select {
	case f.done <- nil:
	default:
	}
	return nil
}

func (f *ac26Canonical) serve(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || r.Host != strings.TrimPrefix(f.origin, "https://") || r.URL.RawQuery != "" ||
		r.Header.Get("X-Syn443-Ac26-Bridge") != f.bridge {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var raw []byte
	if r.Method == http.MethodPost {
		var err error
		raw, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 16_384))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer clear(raw)
	}
	response := httptest.NewRecorder()
	var err error
	if r.Method == http.MethodPost && r.URL.Path == "/v1/device/policy/status" {
		err = f.acknowledge(r, raw, response)
	} else {
		f.api.ServeHTTP(response, ac26DeviceRequest(r, raw))
		if r.URL.Path == "/v1/devices/enroll" && response.Code == http.StatusOK && f.device == "" {
			err = f.enrolled(r.Context(), response)
		} else if r.Method == http.MethodPost && r.URL.Path == "/v1/device/capabilities" && response.Code == http.StatusOK {
			// Preserve the queued reply and the already signed policy revision.
			err = f.policyWorker.ApproveCapabilitiesOnce(r.Context(), time.Now())
		}
	}
	if err != nil {
		select {
		case f.done <- err:
		default:
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	for name, values := range response.Header() {
		w.Header()[name] = values
	}
	w.WriteHeader(response.Code)
	_, _ = w.Write(response.Body.Bytes())
}

func TestAndroidAC26CanonicalActivationWire(t *testing.T) {
	path := os.Getenv("SYN443_AC26_CANONICAL_PLAN")
	if path == "" {
		t.Skip("explicit AC26 disposable emulator fixture required")
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" || !filepath.IsAbs(path) || filepath.Base(path) != "plan.json" {
		t.Fatal("explicit GitHub Actions fixture plan required")
	}
	input, err := os.Open(path)
	if err != nil {
		t.Fatal("open explicit disposable plan")
	}
	raw, err := io.ReadAll(io.LimitReader(input, 8193))
	input.Close()
	var plan ac26Plan
	if err != nil || len(raw) > 8192 || identity.Decode(raw, &plan, true) != nil || plan.ProxyPort < 1024 || plan.ProxyPort > 65535 {
		t.Fatal("invalid AC26 fixture plan")
	}
	publicOrigin, err := url.Parse(plan.Origin)
	if err != nil || publicOrigin.Scheme != "https" || publicOrigin.Hostname() != "127.0.0.1" || publicOrigin.Port() == "" ||
		publicOrigin.User != nil || publicOrigin.Path != "" || publicOrigin.RawQuery != "" || publicOrigin.Fragment != "" {
		t.Fatal("invalid AC26 external origin")
	}
	der, err := base64.StdEncoding.DecodeString(plan.Certificate)
	if err != nil {
		t.Fatal("invalid AC26 external certificate")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || cert.VerifyHostname("127.0.0.1") != nil {
		t.Fatal("external AC26 certificate does not bind loopback")
	}
	bridge := os.Getenv("SYN443_AC26_CANONICAL_BRIDGE")
	if len(bridge) != 43 {
		t.Fatal("ephemeral AC26 bridge challenge required")
	}
	ctx := t.Context()
	n := newNetworkFixture(t)
	if err := n.publisher.RunOnce(ctx, time.Now()); err != nil {
		t.Fatal("publish unrelated device baseline before capture", err)
	}
	store, err := enrollment.NewStore(fixtureControl, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal("open restricted Control store", err)
	}
	workStore, err := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal("open separate restricted approved layer store", err)
	}
	const controlOrigin = "https://control.example.invalid"
	const assurance = "urn:syn443:loa:2"
	keys := map[string]*ecdsa.PublicKey{"fixture-root": &n.f.key.PublicKey}
	foreignControl := &ConfigurationControl{Store: store, Origin: controlOrigin, Verifier: n.f.v, AssuranceACR: assurance}
	foreignPublisher := &ConfigurationPublisher{Store: workStore, Sources: n.authority.Sources, Verifier: n.f.v,
		Origin: controlOrigin, AssuranceACR: assurance, Key: n.f.key, KeyID: "fixture-root", Roots: keys}
	foreignProposal := LayerProposal{DraftID: "synthetic-ac26-unrelated", DraftRevision: 1, TargetKind: "device", TargetID: n.target.Device,
		Mode: "wifi", ApprovalUntilMs: n.f.now.Add(time.Hour).UnixMilli(), Bundles: []LayerBundle{{Device: n.target.Device, Layers: n.approved.Layers}}}
	foreignPreview := prepareLayerPreview(t, n, foreignControl, foreignProposal, foreignPublisher, "synthetic unrelated preview")
	queueLayerPublish(t, n, foreignControl, foreignPreview, "synthetic unrelated publication")
	if err := foreignPublisher.RunOnce(ctx, n.f.now.Add(time.Second)); err != nil {
		t.Fatal("establish unrelated head and assignments", err)
	}
	n.publisher.Configurations = &NetworkAuthority{Sources: n.authority.Sources, Layers: &SQLNetworkLayers{Store: workStore, ControlOrigin: controlOrigin, Roots: keys}}
	if err := n.publisher.RunOnce(ctx, n.f.now.Add(2*time.Second)); err != nil {
		t.Fatal("establish unrelated signed policy from its approved head", err)
	}
	var foreignIssued bool
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT revision=2 AND publication_source_revision=1 AND publication IS NOT NULL
 FROM identity_devices WHERE id=$1`, n.target.Device).Scan(&foreignIssued); err != nil || !foreignIssued {
		t.Fatal("unrelated device must already have its own approved head and signed policy", err)
	}
	foreignBefore, err := ac26ForeignState(ctx, n.target.Device)
	if err != nil {
		t.Fatal("capture unrelated device state", err)
	}
	const subject = "synthetic-owner"
	issuer := plan.Origin + "/realms/test"
	owner := enrollment.Owner(issuer, subject)
	grant := n.publisher.Grants[n.target.Owner]
	grant.Issuer, grant.Subject, grant.DeviceLimit = issuer, subject, 1
	grant.PolicyTiming = &enrollment.PolicyTiming{RefreshAfterSeconds: 30, OfflineLeaseSeconds: 300}
	if err := enrollment.Authorize(ctx, fixtureOwner, grant, time.Now()); err != nil {
		t.Fatal("authorize the disposable exact device account", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext}
	defer transport.CloseIdleConnections()
	deviceVerifier, err := identity.NewProvider(ctx, issuer, "syn443-api", "test", transport, false)
	if err != nil {
		t.Fatal("use actual Enrollment issuer verifier", err)
	}
	api, err := enrollment.NewAPI(n.deviceStore, deviceVerifier, plan.Origin, keys, false)
	if err != nil {
		t.Fatal("open the actual device API", err)
	}
	oidc := newConfigurationAdminOIDCFixture(t)
	runtime := runtimeConfiguration(t)
	runtime.Issuer, runtime.ControlOrigin = oidc.adminIssuer, controlOrigin
	admins, err := runtime.AdminVerifier(ctx, oidc.server.Client().Transport)
	if err != nil {
		t.Fatal("use actual administrative verifier", err)
	}
	admin, err := catalog.NewAPI(n.api, admins, runtime.ControlOrigin, assurance, false)
	if err != nil {
		t.Fatal("open actual Control action endpoint", err)
	}
	const adminSubject = "synthetic-ac26-admin"
	adminKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate disposable admin proof key", err)
	}
	adminThumb, err := identity.PublicJWK(&adminKey.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal("bind exact admin token", err)
	}
	control := &ConfigurationControl{Store: store, Origin: runtime.ControlOrigin, Verifier: admins, AssuranceACR: assurance}
	admin.Configurations = control.ControlAction
	parentLayer := ac26Source(t, n, owner, plan.ProxyPort)
	n.publisher.Origin, n.publisher.Verifier = plan.Origin, deviceVerifier
	n.publisher.Grants[owner] = grant
	f := &ac26Canonical{t: t, api: api, config: control, policyWorker: &n.publisher, admin: admin, adminKey: adminKey,
		adminToken: oidc.token(t, oidc.adminIssuer, runtime.ClientIDs[0], adminSubject, adminThumb, time.Now()),
		adminActor: enrollment.Owner(oidc.adminIssuer, adminSubject), foreignKey: n.f.phone,
		configurationWorker: &ConfigurationPublisher{Store: workStore, Sources: n.authority.Sources, Verifier: admins,
			Origin: control.Origin, AssuranceACR: control.AssuranceACR, Key: n.f.key, KeyID: "fixture-root", Roots: keys},
		parentLayer: parentLayer, owner: owner, grant: grant.Hash(), origin: plan.Origin, foreignDevice: n.target.Device,
		foreignBefore: foreignBefore, approvalUntil: time.Now().Add(15 * time.Minute).UnixMilli(), bridge: bridge, done: make(chan error, 1)}
	server := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	defer server.Close()
	public, err := x509.MarshalPKIXPublicKey(&n.f.key.PublicKey)
	if err != nil {
		t.Fatal("encode exact assigned policy public key", err)
	}
	ready, err := json.Marshal(map[string]string{"origin": server.URL, "certificate": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"spki": base64.StdEncoding.EncodeToString(public)})
	if err != nil {
		t.Fatal("prepare scoped AC26 relay record", err)
	}
	readyPath := filepath.Join(filepath.Dir(path), "ready.json")
	if err := os.WriteFile(readyPath+".new", ready, 0600); err != nil {
		t.Fatal("write private AC26 ready record", err)
	}
	if err := os.Rename(readyPath+".new", readyPath); err != nil {
		t.Fatal("publish complete AC26 ready record", err)
	}
	select {
	case err := <-f.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(150 * time.Second):
		t.Fatal("Android did not acknowledge the exact issued device policy")
	}
}
