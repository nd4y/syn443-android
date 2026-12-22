package netbird

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func deferredFixture(t *testing.T) *Deferred {
	t.Helper()
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.OutboundManager](ctx, fakeManager{})
	value, err := NewDeferredOutbound(ctx, nil, logger.NOP(), "overlay", OutboundOptions{
		ConnectionMode: "vless", ManagementURL: "https://example.invalid", SetupKey: "synthetic-key", StateDirectory: t.TempDir(), DialerOptions: option.DialerOptions{Detour: "vless"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return value.(*Deferred)
}
func TestOptionalEnrollmentDoesNotHoldGlobalStartAndPrivateDialFailsClosed(t *testing.T) {
	d := deferredFixture(t)
	peer := &pendingPeer{entered: make(chan struct{})}
	d.current.newClient = func(embed.Options) (peerClient, error) { return peer, nil }
	started := time.Now()
	if err := d.Start(adapter.StartStateStarted); err != nil {
		t.Fatal(err)
	}
	if time.Since(started) > 100*time.Millisecond {
		t.Fatal("optional startup blocked global barrier")
	}
	select {
	case <-peer.entered:
	case <-time.After(time.Second):
		t.Fatal("optional client did not start")
	}
	if conn, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddr("198.51.100.7:443")); err == nil || conn != nil {
		t.Fatal("unready private route fell through")
	}
	stopped := time.Now()
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if time.Since(stopped) > time.Second || peer.stops.Load() != 1 {
		t.Fatal("startup cancellation did not clean up")
	}
}

func TestManagedCredentialWaitingNeverStartsSDKTouchesStorageOrEscapesPrivateRoute(t *testing.T) {
	dir, namespace := managedTestDirectory(t)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.OutboundManager](ctx, fakeManager{})
	opts := OutboundOptions{ConnectionMode: "direct", ManagementURL: "https://overlay.example.invalid", StateDirectory: dir, ManagedNamespace: namespace, CredentialPending: true}
	value, err := NewDeferredOutbound(ctx, nil, logger.NOP(), "overlay", opts)
	if err != nil {
		t.Fatal(err)
	}
	d := value.(*Deferred)
	defer d.Close()
	var constructors atomic.Int32
	d.current.newClient = func(embed.Options) (peerClient, error) {
		constructors.Add(1)
		return nil, errors.New("SDK forbidden while credentials pending")
	}
	if err = d.current.Start(adapter.StartStateStarted); err == nil {
		t.Fatal("direct startup bypassed waiting")
	}
	if err = d.Start(adapter.StartStateStarted); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for d.state.Load().(moduleState).Reason != "credentials_pending" && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if state := d.state.Load().(moduleState); state.Phase != "Recovering" || state.Reason != "credentials_pending" || state.Retry.Attempt != 0 {
		t.Fatal("waiting state/retry budget")
	}
	if conn, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddr("198.51.100.7:443")); err == nil || conn != nil {
		t.Fatal("private TCP escaped waiting")
	}
	if packet, err := d.ListenPacket(context.Background(), M.ParseSocksaddr("198.51.100.7:443")); err == nil || packet != nil {
		t.Fatal("private UDP escaped waiting")
	}
	d.InterfaceUpdated()
	if constructors.Load() != 0 {
		t.Fatal("SDK created while waiting")
	}
	if _, err = os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal("waiting touched SDK namespace")
	}
	if err = d.Close(); err != nil {
		t.Fatal("waiting Stop blocked", err)
	}
	for _, invalid := range []OutboundOptions{
		{ConnectionMode: "direct", ManagementURL: opts.ManagementURL, StateDirectory: dir, CredentialPending: true},
		{ConnectionMode: "direct", ManagementURL: opts.ManagementURL, StateDirectory: dir, ManagedNamespace: namespace, SetupKey: "synthetic-key", CredentialPending: true},
	} {
		if _, err := NewDeferredOutbound(ctx, nil, logger.NOP(), "overlay", invalid); err == nil {
			t.Fatal("unmanaged/key-bearing waiting state accepted")
		}
	}
}

func TestManagedRecoveryWithMissingKeysRemainsClosedWithoutCreatingSDKStorage(t *testing.T) {
	dir, namespace := managedTestDirectory(t)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.OutboundManager](ctx, fakeManager{})
	options := OutboundOptions{ConnectionMode: "direct", ManagementURL: "https://overlay.example.invalid", StateDirectory: dir, ManagedNamespace: namespace, RecoverExisting: true}
	value, err := NewDeferredOutbound(ctx, nil, logger.NOP(), "overlay", options)
	if err != nil {
		t.Fatal(err)
	}
	d := value.(*Deferred)
	defer d.Close()
	if err = d.Start(adapter.StartStateStarted); err != nil {
		t.Fatal(err)
	}
	select {
	case <-d.done:
	case <-time.After(time.Second):
		t.Fatal("missing recovery identity retried indefinitely")
	}
	state := d.state.Load().(moduleState)
	if state.Phase != "NeedsAction" || state.Reason != "identity_unavailable" || state.Retry.Attempt != 0 {
		t.Fatal("missing keys invented registration")
	}
	if _, err = os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal("recovery created SDK storage")
	}
	if conn, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddr("198.51.100.7:443")); err == nil || conn != nil {
		t.Fatal("missing key recovery escaped private route")
	}
	for _, invalid := range []OutboundOptions{
		{ConnectionMode: "direct", ManagementURL: options.ManagementURL, StateDirectory: dir, RecoverExisting: true},
		{ConnectionMode: "direct", ManagementURL: options.ManagementURL, StateDirectory: dir, ManagedNamespace: namespace, RecoverExisting: true, SetupKey: "synthetic-key"},
		{ConnectionMode: "direct", ManagementURL: options.ManagementURL, StateDirectory: dir, ManagedNamespace: namespace, RecoverExisting: true, CredentialPending: true},
	} {
		if _, err := NewDeferredOutbound(ctx, nil, logger.NOP(), "overlay", invalid); err == nil {
			t.Fatal("recovery accepted enrollment/foreign state")
		}
	}
}

type stuckPeer struct {
	peerClient
	entered, release chan struct{}
}

func (p *stuckPeer) Start(context.Context) error {
	close(p.entered)
	<-p.release
	return context.Canceled
}
func (p *stuckPeer) Stop(context.Context) error { return embed.ErrClientNotStarted }

type cleanupPeer struct {
	peerClient
	startErr, stopErr error
	stopping, release chan struct{}
	starts, stops     atomic.Int32
}

func (p *cleanupPeer) Start(context.Context) error {
	p.starts.Add(1)
	return p.startErr
}

func (p *cleanupPeer) Stop(context.Context) error {
	if p.stops.Add(1) == 1 {
		close(p.stopping)
	}
	if p.release != nil {
		<-p.release
	}
	return p.stopErr
}

func waitDeferredStarted(t *testing.T, d *Deferred) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if d.state.Load().(moduleState).Phase == "Started" {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("fixture did not reach successful start")
}

func TestDeferredCloseReportsUnconfirmedCleanup(t *testing.T) {
	for _, tc := range []struct {
		name              string
		startErr, stopErr error
	}{
		{"started-stop-error", nil, errors.New("private-stop-detail")},
		{"failed-start-stop-error", errors.New("private-start-detail"), errors.New("private-stop-detail")},
		{"started-stop-timeout", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := deferredFixture(t)
			owner := d.current
			p := &cleanupPeer{startErr: tc.startErr, stopErr: tc.stopErr, stopping: make(chan struct{}), release: make(chan struct{})}
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(p.release) }) }
			defer unblock()
			defer d.cancel()
			if tc.stopErr == nil {
				d.cleanupTimeout = 80 * time.Millisecond
			}
			owner.newClient = func(embed.Options) (peerClient, error) { return p, nil }
			var replacements atomic.Int32
			d.makePeer = func() (*Outbound, error) {
				replacements.Add(1)
				return nil, net.ErrClosed
			}
			if err := d.Start(adapter.StartStateStarted); err != nil {
				t.Fatal("fixture startup failed")
			}
			if tc.startErr == nil {
				waitDeferredStarted(t, d)
			} else {
				// Do not let cancellation win the race against the startup error.
				select {
				case <-p.stopping:
				case <-time.After(time.Second):
					t.Fatal("failed startup did not enter cleanup")
				}
			}
			results := make(chan error, 4)
			for i := 0; i < cap(results); i++ {
				go func() { results <- d.Close() }()
			}
			select {
			case <-p.stopping:
			case <-time.After(time.Second):
				t.Fatal("Close did not call Stop")
			}
			if tc.stopErr != nil {
				unblock()
			}
			for i := 0; i < cap(results); i++ {
				select {
				case err := <-results:
					if err != errCleanupUnconfirmed {
						t.Fatal("Close did not return the bounded cleanup error")
					}
				case <-time.After(time.Second):
					t.Fatal("Close did not finish within the fixture budget")
				}
			}
			if tc.stopErr != nil {
				// Production retains the locks on error. Release only this fake
				// owner's locks after checking them so later tests stay isolated.
				t.Cleanup(owner.releaseIdentity)
				t.Cleanup(owner.releaseProcess)
			}
			if unlock, err := acquireIdentity(d.options.StateDirectory); err == nil {
				unlock()
				t.Fatal("unconfirmed Stop freed the SDK identity")
			}
			if unlock, err := acquirePeerProcess(); err == nil {
				unlock()
				t.Fatal("unconfirmed Stop freed the process")
			}
			// A late completion of the stability sampler cannot mask the error.
			d.set("Started", "control_session_stable", retryState{})
			raw := DeferredStatus()
			if !strings.Contains(raw, `"phase":"NeedsAction"`) || !strings.Contains(raw, `"reason":"cleanup_unconfirmed"`) ||
				strings.Contains(raw, "private-start-detail") || strings.Contains(raw, "private-stop-detail") {
				t.Fatal("unconfirmed cleanup lost its bounded status")
			}
			if tc.stopErr == nil {
				unblock()
				waitDeferredCleanup(t, d)
			}
			if d.Start(adapter.StartStateStarted) != nil || d.Close() != errCleanupUnconfirmed ||
				p.starts.Load() != 1 || p.stops.Load() != 1 || replacements.Load() != 0 {
				t.Fatal("late completion or repeated Close admitted a replacement or lost the error")
			}
		})
	}
}

func TestDeferredCloseRetiresOnlyCurrentOwner(t *testing.T) {
	d := deferredFixture(t)
	p := &cleanupPeer{stopping: make(chan struct{})}
	d.current.newClient = func(embed.Options) (peerClient, error) { return p, nil }
	if err := d.Start(adapter.StartStateStarted); err != nil {
		t.Fatal("fixture startup failed")
	}
	waitDeferredStarted(t, d)
	if d.Close() != nil || p.stops.Load() != 1 || DeferredStatus() != `{"active":false,"phase":"Off"}` {
		t.Fatal("confirmed Stop left a stale connection")
	}
	next := deferredFixture(t)
	defer next.Close()
	if d.Close() != nil || p.stops.Load() != 1 || !strings.Contains(DeferredStatus(), `"phase":"Configured"`) {
		t.Fatal("late Close erased a new owner or repeated Stop")
	}
}

func TestUnconfirmedCleanupCannotCreateASecondIdentityOwner(t *testing.T) {
	d := deferredFixture(t)
	d.cleanupTimeout = 40 * time.Millisecond
	peer := &stuckPeer{entered: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(peer.release) }) }
	defer release()
	defer d.cancel()
	d.current.newClient = func(embed.Options) (peerClient, error) { return peer, nil }
	d.makePeer = func() (*Outbound, error) {
		t.Error("replacement constructed before cleanup proof")
		return nil, net.ErrClosed
	}
	d.Start(adapter.StartStateStarted)
	select {
	case <-peer.entered:
	case <-time.After(time.Second):
		t.Fatal("startup did not begin")
	}
	// Exercise uncertain cleanup only after the uncooperative dependency has
	// actually entered. A tiny startup timeout could expire during filesystem
	// preparation and never reach the behavior this test intends to verify.
	d.cancel()
	select {
	case <-d.done:
	case <-time.After(time.Second):
		t.Fatal("uncooperative dependency blocked optional coordinator")
	}
	if state := d.state.Load().(moduleState); state.Phase != "NeedsAction" || state.Reason != "cleanup_unconfirmed" {
		t.Fatal("missing uncertain cleanup state")
	}
	if unlocked, err := acquireIdentity(d.options.StateDirectory); err == nil {
		unlocked()
		t.Fatal("uncertain teardown released identity ownership")
	}
	if unlocked, err := acquirePeerProcess(); err == nil {
		unlocked()
		t.Fatal("uncertain teardown released process ownership")
	}
	release()
	waitDeferredCleanup(t, d)
	if d.Close() != errCleanupUnconfirmed {
		t.Fatal("late cleanup hid the startup cleanup timeout")
	}
}

func waitDeferredCleanup(t *testing.T, d *Deferred) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		release, err := acquireIdentity(d.options.StateDirectory)
		if err == nil {
			release()
			releaseProcess, err := acquirePeerProcess()
			if err == nil {
				releaseProcess()
				return
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("eventual cleanup did not release identity")
}
func TestCorruptedRetryCheckpointRequiresActionWithoutEnrollment(t *testing.T) {
	d := deferredFixture(t)
	if err := os.WriteFile(filepath.Join(d.options.StateDirectory, "syn443-retry.json"), []byte(`{"attempt":31}`), 0600); err != nil {
		t.Fatal(err)
	}
	d.current.newClient = func(embed.Options) (peerClient, error) {
		t.Error("enrollment crossed an invalid checkpoint")
		return nil, net.ErrClosed
	}
	d.Start(adapter.StartStateStarted)
	select {
	case <-d.done:
	case <-time.After(time.Second):
		t.Fatal("invalid checkpoint was retried")
	}
	if d.state.Load().(moduleState).Reason != "retry_checkpoint_invalid" {
		t.Fatal("invalid checkpoint was silently reset")
	}
	d.Close()
}

type rejectedPeer struct{ peerClient }

func (*rejectedPeer) Start(context.Context) error {
	return status.Error(codes.PermissionDenied, "enrollment rejected")
}
func (*rejectedPeer) Stop(context.Context) error { return embed.ErrClientNotStarted }
func TestRejectedEnrollmentRequiresActionInsteadOfRetryingForever(t *testing.T) {
	d := deferredFixture(t)
	d.current.newClient = func(opts embed.Options) (peerClient, error) {
		opts.LogOutput.Write([]byte("failed registering peer: code = PermissionDenied account-private synthetic-key"))
		return &rejectedPeer{}, nil
	}
	d.makePeer = func() (*Outbound, error) { t.Error("authorization rejection retried"); return nil, net.ErrClosed }
	d.Start(adapter.StartStateStarted)
	select {
	case <-d.done:
	case <-time.After(time.Second):
		t.Fatal("authorization rejection did not finish")
	}
	state := d.state.Load().(moduleState)
	if state.Phase != "NeedsAction" || state.Reason != "enrollment_rejected" || !strings.Contains(state.Failure, "PermissionDenied") {
		t.Fatal("missing actionable diagnostic")
	}
	raw := DeferredStatus()
	if !strings.Contains(raw, `"startup_codes":["grpc_permission_denied","management_registration_failed"]`) || strings.Contains(raw, "account-private") || strings.Contains(raw, "synthetic-key") {
		t.Fatal("disabled logger lost cause codes or exposed SDK text")
	}
	d.Close()
}
func TestStartupFailureRedactsCredentialsBeforeBoundingText(t *testing.T) {
	key := "synthetic-enrollment-value"
	secret := strings.Repeat("A", 43) + "="
	message := "setup_key=" + strings.ToUpper(key) + " " + secret + " https://" + "user:placeholder@" + "example.invalid/path\n" + strings.Repeat("x", 600)
	result := redactStartupFailure(errors.New(message), key)
	if strings.Contains(result, strings.ToUpper(key)) || strings.Contains(result, secret) || strings.Contains(result, "placeholder") || strings.Contains(result, "\n") || len([]rune(result)) > 512 {
		t.Fatal("unsafe startup diagnostic")
	}
}
