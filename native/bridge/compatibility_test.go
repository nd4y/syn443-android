// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	netbird "io.syn443/engine-netbird"
)

type engineCompatibilityRow struct {
	EngineAPI        int    `json:"engineApi"`
	Orchestrator     int    `json:"orchestrator"`
	ProxyAdapter     int    `json:"proxyAdapter"`
	NetBirdAdapter   int    `json:"netBirdAdapter"`
	AIDLSHA256       string `json:"aidlSha256"`
	EngineLockSHA256 string `json:"engineLockSha256"`
}

func (r engineCompatibilityRow) identity() string {
	return strings.Join([]string{"syn443", strconv.Itoa(r.EngineAPI), strconv.Itoa(r.Orchestrator),
		strconv.Itoa(r.ProxyAdapter), strconv.Itoa(r.NetBirdAdapter), r.EngineLockSHA256}, "/")
}

// The host sees no AIDL digest in the Go identity. Even rows differing only
// in that field would be ambiguous for the same linked modules.
func currentEngineRow(rows []engineCompatibilityRow, lock string) (engineCompatibilityRow, bool) {
	var selected engineCompatibilityRow
	if len(rows) == 0 || len(rows) > 64 {
		return selected, false
	}
	seen := make(map[string]bool, len(rows))
	found := false
	for _, row := range rows {
		identity := row.identity()
		if seen[identity] {
			return engineCompatibilityRow{}, false
		}
		seen[identity] = true
		if row.EngineAPI == engineAPI && row.Orchestrator == orchestratorABI &&
			row.ProxyAdapter == proxyAdapterABI && row.NetBirdAdapter == netbird.AdapterABI &&
			row.EngineLockSHA256 == lock {
			selected = row
			found = true
		}
	}
	return selected, found
}

func TestEngineCompatibilityIdentity(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// The disposable build/bridge copy must use the source tree's lock.
	native := ".."
	if filepath.Base(filepath.Dir(wd)) == "build" {
		native = filepath.Join("..", "..")
	}
	lock, err := os.ReadFile(filepath.Join(native, "engine-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(lock)
	digest := hex.EncodeToString(hash[:])
	raw, err := os.ReadFile(filepath.Join(native, "engine-compatibility.json"))
	if err != nil {
		t.Fatal(err)
	}
	var matrix struct {
		SchemaVersion int                      `json:"schemaVersion"`
		Supported     []engineCompatibilityRow `json:"supported"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if !json.Valid(raw) || decoder.Decode(&matrix) != nil || matrix.SchemaVersion != 1 {
		t.Fatal("invalid engine compatibility matrix")
	}
	validHash := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, row := range matrix.Supported {
		for _, version := range []int{row.EngineAPI, row.Orchestrator, row.ProxyAdapter, row.NetBirdAdapter} {
			if version < 1 || version > 65535 {
				t.Fatal("invalid engine compatibility version")
			}
		}
		if !validHash.MatchString(row.EngineLockSHA256) || !validHash.MatchString(row.AIDLSHA256) {
			t.Fatal("invalid engine compatibility digest")
		}
	}
	current, ok := currentEngineRow(matrix.Supported, digest)
	if !ok {
		t.Fatal("expected exactly one supported row for the linked adapters and engine lock")
	}
	t.Run("current", func(t *testing.T) {
		if digest != engineLockSHA256 || EngineCompatibility() != current.identity() {
			t.Fatal("bridge identity differs from the approved row or the engine lock")
		}
		if _, ok := currentEngineRow(nil, digest); ok {
			t.Fatal("accepted an empty compatibility matrix")
		}
	})
	for _, tc := range []struct {
		name   string
		change func(*engineCompatibilityRow)
	}{
		{"api", func(r *engineCompatibilityRow) { r.EngineAPI++ }},
		{"preflight-only", func(r *engineCompatibilityRow) { r.EngineAPI = 8 }},
		{"trial-start-only", func(r *engineCompatibilityRow) { r.EngineAPI = 9 }},
		{"orchestrator", func(r *engineCompatibilityRow) { r.Orchestrator++ }},
		{"proxy", func(r *engineCompatibilityRow) { r.ProxyAdapter++ }},
		{"netbird", func(r *engineCompatibilityRow) { r.NetBirdAdapter++ }},
		{"lock", func(r *engineCompatibilityRow) {
			other := hash
			other[0] ^= 1
			r.EngineLockSHA256 = hex.EncodeToString(other[:])
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := current
			tc.change(&changed)
			if _, ok := currentEngineRow([]engineCompatibilityRow{changed}, digest); ok || EngineCompatibility() == changed.identity() {
				t.Fatal("accepted a mismatched engine compatibility row")
			}
		})
	}
	t.Run("duplicate", func(t *testing.T) {
		if _, ok := currentEngineRow([]engineCompatibilityRow{current, current}, digest); ok {
			t.Fatal("accepted duplicate compatible rows")
		}
		alias := current
		alias.AIDLSHA256 = strings.Repeat("0", 64)
		if _, ok := currentEngineRow([]engineCompatibilityRow{current, alias}, digest); ok {
			t.Fatal("accepted ambiguous Binder contracts for the same identity")
		}
	})
}
