// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/netbirdio/netbird/client/embed"
	netbird "io.syn443/engine-netbird"
)

func interruptedNamespace() string {
	sum := sha256.Sum256([]byte("syn443-hosted-interruption"))
	return "managed-netbird/" + base64.RawURLEncoding.EncodeToString(sum[:])
}

func bindInterruptedLoopback(t *testing.T) *atomic.Bool {
	t.Helper()
	previous := netbird.PhysicalResolver
	t.Cleanup(func() { netbird.PhysicalResolver = previous })
	var attempted atomic.Bool
	installOverlayPlatform(dnsProtector{exchange: func([]byte) ([]byte, error) {
		attempted.Store(true)
		return nil, net.ErrClosed
	}})
	return &attempted
}

// Run only in the isolated child. The SDK has already returned success
// when the barrier is published, but its outer owner cannot commit Start.
func TestHostedNetBirdRegistrationChild(t *testing.T) {
	requireHostedNetBirdIsolation(t)
	role := os.Getenv(hostedRoleEnv)
	local := role == "local-registration"
	if !local && role != "registration" {
		t.Fatal("expected interrupted sender process")
	}
	root, err := os.Getwd()
	if err != nil || filepath.Dir(root) != "/tmp" && !strings.HasPrefix(root, "/tmp/") {
		t.Fatal("missing private fixture directory")
	}
	grant, err := os.ReadFile("sender.key")
	if err != nil || len(grant) != 36 || os.Remove("sender.key") != nil {
		t.Fatal("missing disposable sender enrollment")
	}
	physical := bindInterruptedLoopback(t)
	namespace := interruptedNamespace()
	options := netbird.OutboundOptions{
		ConnectionMode: "direct", Hostname: "hosted-peer-a", ManagementURL: hostedServerURL,
		ManagedNamespace: namespace, StateDirectory: filepath.Join(root, namespace), SetupKey: string(grant),
	}
	clear(grant)
	if local {
		options.ManagedNamespace = ""
		options.LocalNamespace = interruptedLocalNamespace()
		options.StateDirectory = filepath.Join(root, options.LocalNamespace)
	}
	netbird.HostedStartBeforeCommit(context.Background(), options, func(ctx context.Context, sdk *embed.Client) {
		var address netip.Addr
		hostedUntil(t, ctx, "sender management and signal not connected", func() bool {
			s := sdk.ConnectionSnapshot()
			host, _, _ := strings.Cut(s.IP, "/")
			ip, err := netip.ParseAddr(host)
			if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || !s.ManagementConnected || !s.SignalConnected {
				return false
			}
			address = ip
			return true
		})
		if netbird.ManagedRegistrationProof() != "{}" || ctx.Err() != nil {
			t.Fatal("receipt authorized before owner commit")
		}
		if local && physical.Load() {
			t.Fatal("local bootstrap used physical DNS")
		}
		writeHostedPrivate(t, "accepted", []byte(address.String()))
		<-ctx.Done()
	})
	t.Fatal("sender escaped the interruption barrier")
}

type interruptedSender struct {
	command *exec.Cmd
	exited  chan error
}

func startInterruptedSender(t *testing.T, ctx context.Context, root string, local bool) *interruptedSender {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("cannot locate interruption fixture")
	}
	command := exec.CommandContext(ctx, binary, "-test.run=^TestHostedNetBirdRegistrationChild$", "-test.timeout=70s")
	command.Dir = root
	role := "registration"
	if local {
		role = "local-registration"
	}
	command.Env = append(os.Environ(), hostedRoleEnv+"="+role)
	command.Stdout, command.Stderr = io.Discard, io.Discard
	if err := command.Start(); err != nil {
		t.Fatal("cannot start interruption fixture")
	}
	child := &interruptedSender{command, make(chan error, 1)}
	go func() {
		child.exited <- command.Wait()
		close(child.exited)
	}()
	t.Cleanup(func() {
		_ = command.Process.Kill()
		select {
		case <-child.exited:
		case <-time.After(4 * time.Second):
			t.Error("sender did not terminate")
		}
	})
	return child
}

func (sender *interruptedSender) interrupt(t *testing.T, ctx context.Context) {
	t.Helper()
	if ctx.Err() != nil || sender.command.Process.Kill() != nil {
		t.Fatal("sender no longer held at interruption barrier")
	}
	select {
	case err := <-sender.exited:
		var exit *exec.ExitError
		if !errors.As(err, &exit) || ctx.Err() != nil {
			t.Fatal("unexpected sender exit")
		}
		status, ok := exit.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
			t.Fatal("sender was not forcibly interrupted")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("sender not reaped")
	}
}

// Read only the disposable server's two identity assignments. Never copy
// the database, private keys or account data into reports.
type interruptedAssignments [2][sha256.Size]byte

func readInterruptedAssignments(ctx context.Context, db *sql.DB, sender, receiver netip.Addr) (interruptedAssignments, bool) {
	const account = "hosted-overlay-fixture"
	var result interruptedAssignments
	if !sender.Is4() || !receiver.Is4() || sender == receiver {
		return result, false
	}
	query, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := db.BeginTx(query, nil)
	if err != nil {
		return result, false
	}
	defer tx.Rollback()
	var enrolled, usedOnce int
	err = tx.QueryRowContext(query, "SELECT count(*),sum(CASE WHEN used_times=1 AND usage_limit=1 THEN 1 ELSE 0 END) FROM setup_keys WHERE account_id=? AND name IN ('fixture-peer-a','fixture-peer-b')", account).Scan(&enrolled, &usedOnce)
	if err != nil || enrolled != 2 || usedOnce != 2 {
		return result, false
	}
	rows, err := tx.QueryContext(query, "SELECT id,key,ip FROM peers WHERE account_id=? LIMIT 3", account)
	if err != nil {
		return result, false
	}
	defer rows.Close()
	var seen [2]bool
	var firstKey string
	for rows.Next() {
		var id, key, ip string
		if rows.Scan(&id, &key, &ip) != nil || id == "" || key == "" || key == firstKey {
			return result, false
		}
		firstKey = key
		address, err := netip.ParseAddr(strings.Trim(ip, "\""))
		if err != nil || address != sender && address != receiver {
			return result, false
		}
		index := 0
		if address == receiver {
			index = 1
		}
		if seen[index] {
			return result, false
		}
		seen[index] = true
		result[index] = sha256.Sum256([]byte(id + "\x00" + key + "\x00" + address.String()))
	}
	return result, rows.Err() == nil && seen[0] && seen[1]
}

func pendingHostedOwner(t *testing.T, directory, namespace string) string {
	t.Helper()
	var owner map[string]any
	raw, err := os.ReadFile(filepath.Join(directory, "syn443-managed-identity.json"))
	if err != nil || len(raw) > 1024 || json.Unmarshal(raw, &owner) != nil || len(owner) != 4 ||
		owner["schemaVersion"] != float64(1) || owner["initialized"] != true || owner["namespace"] != namespace {
		t.Fatal("missing sealed sender identity")
	}
	evidence, ok := owner["identityEvidence"].(string)
	raw, err = base64.RawURLEncoding.DecodeString(evidence)
	if !ok || err != nil || len(raw) != sha256.Size || base64.RawURLEncoding.EncodeToString(raw) != evidence {
		t.Fatal("invalid sealed identity")
	}
	requireHostedSetupAttempt(t, directory, evidence)
	if _, err := os.Lstat(filepath.Join(directory, "syn443-managed-start-v1")); !os.IsNotExist(err) {
		t.Fatal("interruption happened after the owner committed success")
	}
	return evidence
}

// Keep process interruption independent of the emergency latency sample.
// No server process, setup material, observers or databases are reused.
func TestHostedNetBirdRegistrationInterruption(t *testing.T) {
	runHostedRegistrationInterruption(t, false)
}

func runHostedRegistrationInterruption(t *testing.T, local bool) {
	t.Helper()
	requireHostedNetBirdIsolation(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	t.Cleanup(cancel)
	root := t.TempDir()
	ca, first, second := prepareHostedNetBird(t, ctx, root)
	t.Setenv("SSL_CERT_FILE", filepath.Join(root, "server.crt"))
	for _, name := range []string{"XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"} {
		t.Setenv(name, root)
	}
	hostedNetBirdChild(t, ctx, root, "server")
	hostedUntil(t, ctx, "management did not start", func() bool {
		return hostedManagementLive(ctx, ca)
	})
	writeHostedPrivate(t, filepath.Join(root, "peer.key"), []byte(second))
	receiver := "peer"
	namespace := interruptedNamespace()
	pending := pendingHostedOwner
	if local {
		receiver = "local-peer"
		namespace = interruptedLocalNamespace()
		pending = pendingHostedLocalOwner
	}
	hostedNetBirdChild(t, ctx, root, receiver)
	var ready hostedPeerReady
	hostedUntil(t, ctx, "receiver startup failed", func() bool {
		raw, err := os.ReadFile(filepath.Join(root, "peer.ready"))
		if err != nil || len(raw) > 256 || json.Unmarshal(raw, &ready) != nil {
			return false
		}
		a, b := ready.Endpoints[0], ready.Endpoints[1]
		return a.Addr().Is4() && a.Addr().IsGlobalUnicast() && b.Addr() == a.Addr() &&
			a.Port() != 0 && b.Port() != 0 && a.Port() != b.Port()
	})
	endpoint := ready.Endpoints[0]
	if local && (ready.UDP.Addr() != endpoint.Addr() || ready.UDP.Port() == 0 ||
		ready.Name == "" || hostedDNSName(ready.Name) != ready.Name) {
		t.Fatal("invalid local receiver assignment")
	}
	directory := filepath.Join(root, namespace)
	db, err := sql.Open("sqlite3", "file:"+filepath.Join(root, "store.db")+"?mode=ro&_query_only=1&_busy_timeout=500")
	if err != nil {
		t.Fatal("cannot read isolated management assignments")
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	writeHostedPrivate(t, filepath.Join(root, "sender.key"), []byte(first))
	if local {
		first = ""
	}
	child := startInterruptedSender(t, ctx, root, local)
	var evidence string
	var sender netip.Addr
	var assigned interruptedAssignments
	if !t.Run("accepted_before_start_commit", func(t *testing.T) {
		hostedUntil(t, ctx, "sender did not report acceptance", func() bool {
			select {
			case <-child.exited:
				t.Fatal("sender exited during registration")
			default:
			}
			raw, err := os.ReadFile(filepath.Join(root, "accepted"))
			if err != nil || len(raw) > 15 {
				return false
			}
			sender, err = netip.ParseAddr(string(raw))
			return err == nil && sender.Is4() && sender.IsGlobalUnicast()
		})
		hostedUntil(t, ctx, "provider did not record two unique peer assignments and one use each", func() bool {
			var ok bool
			assigned, ok = readInterruptedAssignments(ctx, db, sender, endpoint.Addr())
			return ok
		})
		evidence = pending(t, directory, namespace)
	}) {
		return
	}
	if !t.Run("process_stopped_with_attempt_only", func(t *testing.T) {
		child.interrupt(t, ctx)
		if pending(t, directory, namespace) != evidence || !hostedManagementLive(ctx, ca) {
			t.Fatal("unexpected state after forced sender interruption")
		}
	}) {
		return
	}
	if local {
		owner := &directLocalOwner{namespace: namespace, directory: directory, evidence: evidence}
		recoverInterruptedLocalOwner(t, ctx, root, owner, ready, sender, db, assigned)
		return
	}
	t.Run("same_peer_keyless_delivery", func(t *testing.T) {
		bindInterruptedLoopback(t)
		// The controller died before erasing its pending grant. Exercise the
		// normal production entry point with exactly that stale configuration.
		recovered := wireBox(t, map[string]any{
			"type": "netbird", "tag": "mesh", "connection_mode": "direct",
			"management_url": hostedServerURL, "hostname": "hosted-peer-a",
			"state_directory": directory, "managed_namespace": namespace, "setup_key": first,
		})
		mesh, ok := recovered.Outbound().Outbound("mesh")
		if !ok {
			t.Fatal("missing recovery outbound")
		}
		connected := func() bool {
			return hostedPeerTransport(endpoint.Addr(), "direct", "", false) && netbird.HostedRecoveryIsKeyless()
		}
		hostedUntil(t, ctx, "existing peer did not reconnect without setup", connected)
		if hostedManagedEvidence(t, ctx, namespace) != evidence {
			t.Fatal("fresh live receipt did not match the interrupted owner")
		}
		requireHostedSetupAttempt(t, directory, evidence)
		raw, err := os.ReadFile(filepath.Join(directory, "syn443-managed-start-v1"))
		if err != nil || string(raw) != evidence {
			t.Fatal("keyless Start did not commit the correct owner")
		}
		if _, err := os.Lstat(filepath.Join(root, "endpoint.1.deliveries")); !os.IsNotExist(err) ||
			!hostedProbe(ctx, mesh, endpoint, 1) || hostedDeliveryCount(root, 1) != 1 || !connected() {
			t.Fatal("keyless recovery did not deliver exactly once over P2P")
		}
		hostedUntil(t, ctx, "provider assignments or setup usage changed", func() bool {
			after, ok := readInterruptedAssignments(ctx, db, sender, endpoint.Addr())
			return ok && after == assigned
		})
		requireStoppedOverlay(t, recovered.Close)
		if netbird.ManagedRegistrationProof() != "{}" || hostedDeliveryCount(root, 1) != 1 {
			t.Fatal("recovered owner did not retire exactly once")
		}
	})
}
