package netbird

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const Type = "netbird"

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[OutboundOptions](registry, Type, NewDeferredOutbound)
}

type Outbound struct {
	outbound.Adapter
	ctx        context.Context
	logger     log.ContextLogger
	options    OutboundOptions
	manager    adapter.OutboundManager
	diagMu     sync.Mutex
	job        DiagnosticJob
	diagBusy   bool // retained until the actual snapshot/probe worker returns
	diagCancel context.CancelFunc
	diagEpoch  uint64
	viewMu     sync.Mutex
	views      reportSelections
	// Local hard limit; tests may shorten it. Not a remotely configurable option.
	diagnosticSnapshotTimeout time.Duration
	mu                        sync.RWMutex
	client                    peerClient
	newClient                 func(embed.Options) (peerClient, error)
	underlay                  *trackedUnderlay
	closed                    bool
	ready                     bool
	directNetworkChanged      bool
	directNotifierRunning     bool
	startDone                 chan struct{}
	startRecordFailed         atomic.Bool
	setupAdmitted             atomic.Bool // This owner durably admitted its first setup RPC.
	recoveringSetup           atomic.Bool
	startCancel               context.CancelFunc
	releaseIdentity           func()
	releaseProcess            func()
	identityEvidence          string
	localKeyless              bool
	held                      *heldPeerBinding
	startup                   startupTrace
}

type peerClient interface {
	Start(context.Context) error
	Stop(context.Context) error
	DialContext(context.Context, string, string) (net.Conn, error)
	ListenUDP(string) (net.PacketConn, error)
	LookupIP(context.Context, string) ([]net.IP, error)
	ExchangeDNS(context.Context, []byte) ([]byte, error)
}

func NewOutbound(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options OutboundOptions) (adapter.Outbound, error) {
	if options.ConnectionMode == "" {
		options.ConnectionMode = "direct"
	}
	if options.ConnectionMode != "direct" && options.ConnectionMode != "vless" {
		return nil, errors.New("invalid NetBird connection mode")
	}
	if n := options.DirectICESeconds; n != 0 && (n < 2 || n > 30 || options.ConnectionMode != "direct") {
		return nil, errors.New("invalid NetBird direct ICE timeout")
	}
	if options.ConnectionMode == "direct" && options.Detour != "" {
		return nil, errors.New("direct NetBird cannot have a detour")
	}
	if options.ConnectionMode == "vless" && (options.Detour == "" || options.Detour == tag) {
		return nil, errors.New("netbird requires a separate VLESS detour")
	}
	u, err := url.Parse(options.ManagementURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("netbird management_url must be an HTTPS server URL without credentials, query or path")
	}
	if options.StateDirectory == "" || !filepath.IsAbs(options.StateDirectory) {
		return nil, errors.New("netbird requires an absolute persistent state_directory")
	}
	if !validLocalOptions(tag, options) {
		return nil, errLocalIdentity
	}
	if options.ManagedNamespace != "" && validateManagedPath(options.StateDirectory, options.ManagedNamespace) != nil {
		return nil, errManagedIdentity
	}
	if options.CredentialPending && (options.ManagedNamespace == "" || options.SetupKey != "") {
		return nil, errManagedIdentity
	}
	if options.RecoverExisting && (options.CredentialPending || options.ManagedNamespace == "" || options.SetupKey != "") {
		return nil, errManagedIdentity
	}
	if options.HoldForPath {
		if !validHeldOptions(options) {
			return nil, errManagedIdentity
		}
	} else if options.HoldIdentityEvidence != "" {
		return nil, errManagedIdentity
	}
	manager := service.FromContext[adapter.OutboundManager](ctx)
	if manager == nil {
		return nil, errors.New("netbird outbound manager is unavailable")
	}
	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		ctx:     ctx, logger: logger, options: options, manager: manager,
		newClient: func(opts embed.Options) (peerClient, error) { return embed.New(opts) },
	}, nil
}

func (o *Outbound) Start(stage adapter.StartStage) error {
	if o.options.CredentialPending || o.options.HoldForPath || o.options.HoldIdentityEvidence != "" {
		return errManagedIdentity
	}
	if stage != adapter.StartStateStarted {
		return nil
	}
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return net.ErrClosed
	}
	if o.ready {
		o.mu.Unlock()
		return nil
	}
	if o.startDone != nil {
		o.mu.Unlock()
		return errors.New("netbird startup has already been attempted")
	}
	ctx, cancel := context.WithTimeout(o.ctx, 45*time.Second)
	done := make(chan struct{})
	o.startCancel, o.startDone = cancel, done
	o.mu.Unlock()
	defer close(done)
	defer cancel()

	if o.options.ConnectionMode != "direct" {
		if _, err := validatedVLESSDetour(o.manager, o.options.Detour); err != nil {
			return err
		}
	} else if PhysicalResolver == nil {
		return errors.New("physical DNS resolver is unavailable")
	}
	if o.options.ManagedNamespace != "" && validateManagedParents(o.options.StateDirectory, o.options.ManagedNamespace) != nil {
		return errManagedIdentity
	}
	if o.options.LocalNamespace != "" {
		if !validLocalStorage(o.options) {
			return errLocalIdentity
		}
	} else if strings.TrimSpace(o.options.SetupKey) == "" {
		info, err := os.Stat(filepath.Join(o.options.StateDirectory, "config.json"))
		if err != nil || info.IsDir() {
			return errors.New("netbird setup_key is required for first enrollment")
		}
	}
	if o.options.LocalRecoveryEvidence == "" {
		if err := os.MkdirAll(o.options.StateDirectory, 0700); err != nil {
			return fmt.Errorf("create netbird state directory: %w", err)
		}
	}
	if err := os.Chmod(o.options.StateDirectory, 0700); err != nil {
		return fmt.Errorf("protect netbird state directory: %w", err)
	}
	releaseIdentity, err := acquireIdentity(o.options.StateDirectory)
	if err != nil {
		return err
	}
	o.mu.Lock()
	o.releaseIdentity = releaseIdentity
	o.mu.Unlock()
	var ownedIdentity *managedIdentity
	var local *localIdentity
	if o.options.LocalNamespace != "" {
		local, err = prepareLocalIdentity(o.options)
		if err != nil {
			return errLocalIdentity
		}
	} else if o.options.ManagedNamespace != "" {
		if o.options.RecoverExisting {
			manifest, readErr := readManagedManifest(o.options.StateDirectory)
			evidence, configErr := managedConfigEvidence(o.options.StateDirectory, o.options.ManagedNamespace, false)
			if readErr != nil || configErr != nil || !manifest.Initialized || manifest.Namespace != o.options.ManagedNamespace || manifest.IdentityEvidence != evidence {
				return errManagedIdentity
			}
		}
		ownedIdentity, err = prepareManagedIdentity(o.options.StateDirectory, o.options.ManagedNamespace)
		if err != nil {
			return errManagedIdentity
		}
	}
	hostname, err := peerHostname(o.options.StateDirectory, o.options.ManagedNamespace, o.options.Hostname)
	if err != nil {
		return err
	}
	u := newUnderlay(o.ctx, vlessGroupDialer{manager: o.manager, tag: o.options.Detour})
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		u.Close()
		return net.ErrClosed
	}
	o.underlay = u
	o.mu.Unlock()
	releaseProcess, err := acquirePeerProcess()
	if err != nil {
		u.Close()
		return err
	}
	o.mu.Lock()
	o.releaseProcess = releaseProcess
	o.mu.Unlock()
	opts := embed.Options{
		DeviceName:     hostname,
		ManagementURL:  o.options.ManagementURL,
		SetupKey:       o.options.SetupKey,
		ConfigPath:     filepath.Join(o.options.StateDirectory, "config.json"),
		StatePath:      filepath.Join(o.options.StateDirectory, "state.json"),
		UnderlayDialer: u,
		BlockInbound:   true,
		DisableIPv6:    true,
		LogLevel:       "warn",
		LogOutput:      logWriter{logger: o.logger, secret: o.options.SetupKey, startup: &o.startup},
	}
	issued := (local != nil && local.attempted) || (ownedIdentity != nil && ownedIdentity.attempted)
	started := (local != nil && local.manifest.Registered) || (ownedIdentity != nil && ownedIdentity.started)
	o.recoveringSetup.Store(issued && !started)
	if issued || started {
		// A stale grant can outlive either the first RPC or the completed
		// Start. Authenticate the existing keys even if the controller still
		// has that grant. Only a live owner can confirm registration.
		opts.SetupKey = ""
		opts.LogOutput = logWriter{logger: o.logger, startup: &o.startup}
	} else if opts.SetupKey != "" {
		switch {
		case local != nil:
			opts.BeforeSetupRequest = o.recordSetup(ctx, local.markAttempt)
		case ownedIdentity != nil:
			opts.BeforeSetupRequest = o.recordSetup(ctx, ownedIdentity.markAttempt)
		}
	}
	if o.options.ConnectionMode == "direct" {
		opts.UnderlayDialer = nil
		opts.DirectResolver = PhysicalResolver
		opts.DirectICESeconds = o.options.DirectICESeconds
	}
	client, err := o.newClient(opts)
	if err != nil {
		u.Close()
		return fmt.Errorf("initialize netbird: %w", err)
	}
	o.mu.Lock()
	o.client = client
	o.mu.Unlock()
	if local != nil && local.seal(false) != nil {
		u.Close()
		return errLocalIdentity
	}
	if ownedIdentity != nil {
		evidence, sealErr := ownedIdentity.seal()
		if sealErr != nil {
			u.Close()
			return errManagedIdentity
		}
		o.mu.Lock()
		o.identityEvidence = evidence
		o.mu.Unlock()
	}
	if ctx.Err() != nil {
		u.Close()
		return ctx.Err()
	}
	if err = client.Start(ctx); err != nil {
		u.Close()
		return fmt.Errorf("start netbird (%s): %w", o.options.ConnectionMode, err)
	}
	if o.startRecordFailed.Load() {
		u.Close()
		if local != nil {
			return errLocalIdentity
		}
		return errManagedIdentity
	}
	// Close waits for startDone before releasing the process and directory
	// locks. Persist the outcome of an authenticated Start even if Stop raced.
	if local != nil && local.seal(true) != nil {
		o.startRecordFailed.Store(true)
		u.Close()
		return errLocalIdentity
	}
	if ownedIdentity != nil && ownedIdentity.completeStart() != nil {
		o.startRecordFailed.Store(true)
		u.Close()
		return errManagedIdentity
	}
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return net.ErrClosed
	}
	if local != nil {
		o.identityEvidence = local.expected
		o.localKeyless = opts.SetupKey == ""
	}
	o.ready = true
	runtimePeer.Lock()
	runtimePeer.outbound = o
	runtimePeer.Unlock()
	o.mu.Unlock()
	o.logger.Info("NetBird client started: ", o.options.ConnectionMode)
	return nil
}

// The SDK calls this on its authentication path only after preparing the
// registration RPC. Stop drains Start before releasing either identity lock.
func (o *Outbound) recordSetup(ctx context.Context, mark func() error) func() error {
	var once sync.Once
	return func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		allowed := false
		once.Do(func() {
			if mark() != nil {
				o.startRecordFailed.Store(true)
				return
			}
			// Cancellation after this point cannot prove the request was unsent.
			o.setupAdmitted.Store(true)
			allowed = true
		})
		if !allowed {
			return errors.New("setup requires identity recovery")
		}
		return ctx.Err()
	}
}

func (o *Outbound) getClient() (peerClient, error) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.closed {
		return nil, net.ErrClosed
	}
	if o.options.HoldForPath || !o.ready || o.client == nil {
		return nil, errors.New("netbird is not connected")
	}
	return o.client, nil
}

func (o *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if destination.Addr.Is6() && !destination.Addr.Is4In6() {
		return nil, errOverlayIPv6
	}
	network = N.NetworkName(network)
	if network != N.NetworkTCP && network != N.NetworkUDP {
		return nil, fmt.Errorf("netbird does not support network %s", network)
	}
	client, err := o.getClient()
	if err != nil {
		return nil, err
	}
	return client.DialContext(ctx, network, destination.String())
}

func (o *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if destination.Addr.Is6() && !destination.Addr.Is4In6() {
		return nil, errOverlayIPv6
	}
	client, err := o.getClient()
	if err != nil {
		return nil, err
	}
	conn, err := client.ListenUDP(":0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	return &packetConn{PacketConn: conn, ctx: ctx, cancel: cancel, resolver: client}, nil
}

func (o *Outbound) InterfaceUpdated() {
	o.diagMu.Lock()
	o.diagEpoch++
	// Page numbers and request IDs belong to one network, even when both
	// rosters use the first window and the continuation cursor is empty.
	o.viewMu.Lock()
	o.views = reportSelections{}
	o.viewMu.Unlock()
	if len(o.job.Results) > 0 || !o.job.Started.IsZero() {
		o.job.Stale = true
	}
	if o.diagCancel != nil {
		o.diagCancel()
	}
	o.diagMu.Unlock()
	o.mu.RLock()
	u := o.underlay
	o.mu.RUnlock()
	if u != nil {
		u.Reset()
	}
	if o.options.ConnectionMode != "direct" {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	peer, ok := o.client.(observablePeer)
	if o.closed || !o.ready || !ok {
		return
	}
	// Keep one pending notification for changes that arrive during the SDK call.
	o.directNetworkChanged = true
	if !o.directNotifierRunning {
		o.directNotifierRunning = true
		go o.notifyDirectNetworkChanges(peer)
	}
}

func (o *Outbound) notifyDirectNetworkChanges(peer observablePeer) {
	for {
		o.mu.Lock()
		if o.closed || !o.directNetworkChanged {
			o.directNetworkChanged = false
			o.directNotifierRunning = false
			o.mu.Unlock()
			return
		}
		o.directNetworkChanged = false
		o.mu.Unlock()
		peer.NotifyNetworkChange()
	}
}

func (o *Outbound) Close() error {
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return nil
	}
	o.closed = true
	u, cancelStart, done := o.underlay, o.startCancel, o.startDone
	o.mu.Unlock()
	runtimePeer.Lock()
	if runtimePeer.outbound == o {
		runtimePeer.outbound = nil
	}
	runtimePeer.Unlock()
	o.diagMu.Lock()
	if o.diagCancel != nil {
		o.diagCancel()
	}
	o.diagMu.Unlock()
	if cancelStart != nil {
		cancelStart()
	}
	if u != nil {
		u.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			// Preserve eventual cleanup even if a dependency ignores cancellation.
			go func() { <-done; _ = o.stopClient(context.Background()) }()
			return ctx.Err()
		}
	}
	return o.stopClient(ctx)
}

func (o *Outbound) stopClient(ctx context.Context) error {
	o.mu.RLock()
	client := o.client
	releaseIdentity := o.releaseIdentity
	releaseProcess := o.releaseProcess
	o.mu.RUnlock()
	if client == nil {
		if releaseIdentity != nil {
			releaseIdentity()
		}
		if releaseProcess != nil {
			releaseProcess()
		}
		return nil
	}
	err := client.Stop(ctx)
	// Keep the identity locked if teardown did not finish. A timed-out engine
	// must never race a new process writing the same keys/state.
	if (err == nil || errors.Is(err, embed.ErrClientNotStarted)) && releaseIdentity != nil {
		releaseIdentity()
	}
	if (err == nil || errors.Is(err, embed.ErrClientNotStarted)) && releaseProcess != nil {
		releaseProcess()
	}
	if errors.Is(err, embed.ErrClientNotStarted) {
		return nil
	}
	return err
}

type logWriter struct {
	logger  log.ContextLogger
	secret  string
	startup *startupTrace
}

func (w logWriter) Write(p []byte) (int, error) {
	w.startup.observe(p)
	line := strings.TrimSpace(string(p))
	if w.secret != "" {
		line = strings.ReplaceAll(line, w.secret, "[redacted]")
	}
	if line != "" {
		w.logger.Warn(line)
	}
	return len(p), nil
}
