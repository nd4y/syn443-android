// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/netbirdio/netbird/client/embed"
	netbird "io.syn443/engine-netbird"
)

// Only the sender uses the local importer contract. Do not initialize its
// profile by hand: that would bypass proof of the first owner's registration.
type directLocalOwner struct {
	namespace string
	directory string
	evidence  string
	discovery atomic.Uint64
}

func newDirectLocalOwner(t *testing.T, side directSide) *directLocalOwner {
	t.Helper()
	digest := sha256.Sum256([]byte("local-v1\x00" + directControlURL + "\x00direct-fixture-a\x00mesh"))
	namespace := "netbird/" + hex.EncodeToString(digest[:])
	owner := &directLocalOwner{namespace: namespace, directory: filepath.Join(directFixtureState, namespace)}
	if side != directA {
		t.Fatal("only the SYN443 sender can own a local profile")
	}
	if _, err := os.Lstat(owner.directory); !os.IsNotExist(err) {
		t.Fatal("local registration did not start in a fresh namespace")
	}
	name := requireDirectAddresses(t, side.controlIP, side.directIP)[side.directIP]
	external := func() (string, error) {
		// Mirror the Android interface format using only the actual shared
		// bridge. The control link must never appear among A's ICE candidates.
		nic, err := net.InterfaceByName(name)
		if err != nil || nic == nil || nic.Index <= 0 || nic.MTU <= 0 ||
			nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagLoopback != 0 ||
			strings.ContainsAny(nic.Name, " \t\r\n|") {
			return "", errors.New("shared direct interface unavailable")
		}
		addrs, err := nic.Addrs()
		if err != nil || len(addrs) != 1 {
			return "", errors.New("unexpected direct interface addresses")
		}
		prefix, err := netip.ParsePrefix(addrs[0].String())
		if err != nil || prefix.Addr().String() != side.directIP || prefix.Masked() != directFixtureSubnet {
			return "", errors.New("direct address changed")
		}
		owner.discovery.Add(1)
		return fmt.Sprintf("%s %d %d true true false %t %t|%s", nic.Name, nic.Index, nic.MTU,
			nic.Flags&net.FlagPointToPoint != 0, nic.Flags&net.FlagMulticast != 0, prefix), nil
	}
	embed.SetPhysicalInterfaceDiscoverer(external)
	t.Cleanup(func() { embed.SetPhysicalInterfaceDiscoverer(nil) })
	return owner
}

func (o *directLocalOwner) confirm(t *testing.T, parent context.Context, keyless bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	result := make(chan string, 1)
	go func() { result <- netbird.ManagedRegistrationProof() }()
	var receipt map[string]any
	select {
	case raw := <-result:
		if json.Unmarshal([]byte(raw), &receipt) != nil || len(receipt) != 3 ||
			receipt["localNamespace"] != o.namespace || receipt["keyless"] != keyless {
			t.Fatal("local registration did not match this owner and start mode")
		}
	case <-ctx.Done():
		t.Fatal("local registration read timed out")
	}
	value, ok := receipt["identityEvidence"].(string)
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if !ok || err != nil || len(raw) != sha256.Size || base64.RawURLEncoding.EncodeToString(raw) != value ||
		(keyless || o.evidence != "") && o.evidence != value {
		t.Fatal("local peer identity was not preserved")
	}
	requireHostedSetupAttempt(t, o.directory, value)
	o.evidence = value
}

// Check the real embedded SDK used the guard. Synthetic peers with just a
// successful Start do not exercise request admission.
func requireHostedSetupAttempt(t *testing.T, dir, evidence string) {
	t.Helper()
	path := filepath.Join(dir, "syn443-registration-attempt-v1")
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != 0600 || info.Size() != 54 {
		t.Fatal("hosted registration did not record an admission")
	}
	attempt, err := os.ReadFile(path)
	if err != nil || string(attempt) != "attempt-v1:"+evidence {
		t.Fatal("hosted registration admission does not match the live peer")
	}
}

func (o *directLocalOwner) retired(t *testing.T) {
	t.Helper()
	if o.evidence == "" || netbird.ManagedRegistrationProof() != "{}" {
		t.Fatal("local registration did not retire with its owner")
	}
}
