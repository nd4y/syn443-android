// Copied into the pinned Control Plane module only by the emulator workflow.
package supportarchive

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestAndroidRemoteSupportArchiveInterop(t *testing.T) {
	directory := os.Getenv("SYN443_SYNTHETIC_ARCHIVE_DIR")
	if directory == "" {
		t.Fatal("synthetic archive directory missing")
	}
	raw, err := os.ReadFile(filepath.Join(directory, "archive.zip"))
	if err != nil {
		t.Fatal("synthetic ZIP missing")
	}
	manifest, err := os.ReadFile(filepath.Join(directory, "manifest.json"))
	if err != nil {
		t.Fatal("synthetic preview manifest missing")
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	frame, err := VerifyRemoteFrame(raw, digest, manifest)
	if err != nil || frame.Bytes != len(raw) || frame.PresentComponents != 5 || frame.Complete {
		t.Fatal("Android ZIP rejected or projection counts differ")
	}
	t.Run("same JSON with different bytes", func(t *testing.T) {
		changed := append(bytes.Clone(manifest), '\n')
		if _, err := VerifyFrame(raw, digest, changed); err != nil {
			t.Fatal("the negative fixture changed the parsed manifest")
		}
		if _, err := VerifyRemoteFrame(raw, digest, changed); err != ErrInvalid {
			t.Fatal("the remote validator accepted changed Android manifest bytes")
		}
	})
	entries, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil || len(entries.File) != 6 {
		t.Fatal("synthetic ZIP entry count differs")
	}
	var preview struct {
		Components []struct {
			State  string `json:"state"`
			Reason string `json:"reason"`
		} `json:"components"`
	}
	if err := json.Unmarshal(manifest, &preview); err != nil || len(preview.Components) != 9 {
		t.Fatal("synthetic manifest row count differs")
	}
	var projected, withheld int
	for _, component := range preview.Components {
		switch {
		case component.State == "available" && component.Reason == "projection_only":
			projected++
		case component.State == "missing" && component.Reason == "unsupported":
			withheld++
		}
	}
	if projected != 5 || withheld != 4 {
		t.Fatal("projected or withheld component count differs")
	}
}
