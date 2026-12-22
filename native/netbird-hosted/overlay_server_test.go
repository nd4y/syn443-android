// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/util/crypt"
)

func prepareHostedNetBird(t *testing.T, ctx context.Context, root string) (*x509.CertPool, string, string) {
	t.Helper()
	return prepareHostedNetBirdOn(t, ctx, root, root, hostedServerAddr, hostedServerURL, "localhost", nil)
}

func prepareHostedNetBirdOn(t *testing.T, ctx context.Context, root, runtimeRoot, listenAddress, exposedURL, tlsName string, stuns []map[string]string) (*x509.CertPool, string, string) {
	t.Helper()
	cert, key, ca := hostedNetBirdCA(t, tlsName)
	certPath, keyPath := filepath.Join(root, "server.crt"), filepath.Join(root, "server.key")
	writeHostedPrivate(t, certPath, cert)
	writeHostedPrivate(t, keyPath, key)

	relaySecret, err := crypt.GenerateKey()
	if err != nil {
		t.Fatal("cannot generate disposable relay authentication")
	}
	storeSecret, err := crypt.GenerateKey()
	if err != nil {
		t.Fatal("cannot generate disposable store encryption")
	}
	server := map[string]any{
		"listenAddress": listenAddress, "exposedAddress": exposedURL,
		"healthcheckAddress": "127.0.0.1:17002", "metricsPort": 17003,
		"dataDir": runtimeRoot, "logLevel": "error", "stunPorts": []int{},
		"tls": map[string]string{
			"certFile": filepath.Join(runtimeRoot, "server.crt"),
			"keyFile":  filepath.Join(runtimeRoot, "server.key"),
		},
		"authSecret": relaySecret, "disableAnonymousMetrics": true, "disableGeoliteUpdate": true,
		"auth":  map[string]any{"issuer": exposedURL + "/oauth2"},
		"store": map[string]string{"engine": "sqlite", "encryptionKey": storeSecret},
	}
	if len(stuns) != 0 {
		server["stuns"] = stuns
	}
	config, err := json.Marshal(map[string]any{"server": server})
	if err != nil {
		t.Fatal("cannot encode disposable combined configuration")
	}
	writeHostedPrivate(t, filepath.Join(root, "combined.json"), config)
	first, second := enrollHostedNetBirdFixture(t, ctx, root)
	return ca, first, second
}

func enrollHostedNetBirdFixture(t *testing.T, ctx context.Context, root string) (string, string) {
	t.Helper()
	db, err := store.NewStore(ctx, types.SqliteStoreEngine, root, nil, false)
	if err != nil {
		t.Fatal("cannot open disposable NetBird SQLite")
	}
	defer func() {
		if err := db.Close(ctx); err != nil {
			t.Error("cannot close disposable SQLite before server handoff")
		}
	}()
	const accountID = "hosted-overlay-fixture"
	owner := types.NewOwnerUser("hosted-owner", "", "")
	owner.AccountID = accountID
	account := &types.Account{
		Id: accountID, CreatedBy: owner.Id, CreatedAt: time.Now().UTC(), Network: types.NewNetwork(),
		Users:    map[string]*types.User{owner.Id: owner},
		Settings: &types.Settings{Extra: &types.ExtraSettings{}, LazyConnectionEnabled: false},
	}
	// The upstream default policy applies only to this one synthetic account.
	// Its All group contains only the two peers enrolled by this fixture.
	if err := account.AddAllGroup(false); err != nil {
		t.Fatal("cannot create local peer group and policy")
	}
	if err := db.SaveAccount(ctx, account); err != nil {
		t.Fatal("cannot persist generated fixture account")
	}
	first := hostedSetupKey(t, ctx, db, accountID, "fixture-peer-a")
	second := hostedSetupKey(t, ctx, db, accountID, "fixture-peer-b")
	return first, second
}

func hostedSetupKey(t *testing.T, ctx context.Context, db store.Store, accountID, name string) string {
	t.Helper()
	key, plaintext := types.GenerateSetupKey(name, types.SetupKeyOneOff, 5*time.Minute, nil, 1, false, false)
	key.AccountID = accountID
	if err := db.SaveSetupKey(ctx, key); err != nil {
		t.Fatal("cannot create disposable one-use setup key")
	}
	return plaintext
}

func hostedNetBirdCA(t *testing.T, tlsName string) ([]byte, []byte, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("cannot generate the fixture TLS key")
	}
	now := time.Now()
	dnsNames := []string{"localhost"}
	if tlsName != "localhost" {
		dnsNames = append(dnsNames, tlsName)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: dnsNames,
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal("cannot sign loopback TLS")
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal("cannot encode fixture TLS key")
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	private := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(cert) {
		t.Fatal("cannot load the generated loopback certificate")
	}
	return cert, private, pool
}

func writeHostedPrivate(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal("cannot write a private disposable fixture file")
	}
}
