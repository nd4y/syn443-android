// SPDX-License-Identifier: GPL-3.0-or-later
// Platform contract based on sing-box and the NekoBox Android adapter (see THIRD_PARTY.md).
package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	netbird "io.syn443/engine-netbird"
	"net"
	"net/netip"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxservice "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-box/protocol/socks"
	tunin "github.com/sagernet/sing-box/protocol/tun"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/wireguard"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
)

type Protector interface {
	Protect(fd int32) error
	ExchangeDNS(query []byte) ([]byte, error)
	PhysicalInterfaces() (string, error)
}

type Runtime struct {
	box             *box.Box
	dnsRouter       adapter.DNSRouter
	cancel          context.CancelFunc
	platform        *platform
	routes          *routeRunner
	adaptive        *privateAdaptiveOwner
	finalTCP        *finalTCPBinding
	routeGroups     *localGroupControl
	activity        *localActivity
	wifiConnections adapter.ConnectionManager // only local profiles with SSID rules
	trialBase       bool
	runningTrial    *runningTrialRoute
}

func NewRuntime(config, routeSelection string, fd int32, protector Protector, name string, index int32, leaseDeadline int64) (*Runtime, error) {
	return NewRoutedRuntime(config, routeSelection, fd, protector, nil, name, index, leaseDeadline, false)
}

// NewRoutedRuntime keeps host routing data separate from socket protection.
// The SDK invokes these optional callbacks only for matching rule conditions.
func NewRoutedRuntime(config, routeSelection string, fd int32, protector Protector, routing RoutingPlatform, name string, index int32, leaseDeadline int64, localRouteSession bool) (*Runtime, error) {
	if fd < 0 || protector == nil || name == "" || index <= 0 || routeSelection != "" && leaseDeadline <= 0 {
		return nil, errors.New("invalid host context")
	}
	guard := &leaseGuard{clock: bootMillis}
	if err := guard.set(leaseDeadline); err != nil {
		return nil, err
	}
	if !engineProcess.ordinary() {
		return nil, errTrialHost
	}
	return newGuardedRuntime(config, routeSelection, fd, protector, routing, name, index, leaseDeadline, localRouteSession, guard)
}

func newGuardedRuntime(config, routeSelection string, fd int32, protector Protector, routing RoutingPlatform,
	name string, index int32, leaseDeadline int64, localRouteSession bool, guard *leaseGuard) (*Runtime, error) {
	if guard == nil || !guard.trialCurrent() {
		return nil, errLeaseExpired
	}
	profileConfig, approvedProfiles, err := routeProfileMetadata(config)
	if err != nil || len(approvedProfiles) > 0 && leaseDeadline <= 0 {
		return nil, errors.New("invalid managed route profiles")
	}
	engineConfig, adaptiveInput, err := adaptiveRuntimeConfig(string(profileConfig), routeSelection)
	if err != nil || adaptiveInput != nil && leaseDeadline <= 0 {
		return nil, errors.New("invalid managed route configuration")
	}
	if len(approvedProfiles) > 0 && adaptiveInput == nil && routeSelection != "" {
		return nil, errors.New("profile selector ownership unsupported")
	}
	var routeConfig routeProbeConfig
	if adaptiveInput != nil {
		routeConfig = adaptiveInput.routes
	} else if json.Unmarshal([]byte(config), &routeConfig) != nil || !routeConfig.admit(nil) {
		return nil, errors.New("invalid route probe configuration")
	}
	netbird.DiagnosticsAllowed = guard.allowed
	installOverlayPlatform(protector)
	ir := inbound.NewRegistry()
	tunin.RegisterInbound(ir)
	or := outbound.NewRegistry()
	direct.RegisterOutbound(or)
	http.RegisterOutbound(or)
	socks.RegisterOutbound(or)
	vless.RegisterOutbound(or)
	registerPinnedSSHOutbound(or)
	group.RegisterSelector(or)
	group.RegisterURLTest(or)
	netbird.RegisterOutbound(or)
	if adaptiveInput != nil {
		registerPrivateAdaptiveOutbound(or)
	}
	dr := dns.NewTransportRegistry()
	registerPhysicalDNS(dr, protector)
	netbird.RegisterDNSTransport(dr)
	registerRemoteDNS(dr)
	ctx, cancel := context.WithCancel(dialer.WithRuntimeOptions(context.Background(), dialer.RuntimeOptions{SkipInterfaceSelection: true}))
	er := endpoint.NewRegistry()
	wireguard.RegisterEndpoint(er)
	ctx = box.Context(ctx, ir, or, er, dr, boxservice.NewRegistry())
	ctx = service.ContextWithDefaultRegistry(ctx)
	p := &platform{fd: int(fd), protector: protector, iface: control.Interface{Index: int(index), Name: name, MTU: 1500, Flags: net.FlagUp}, lease: guard}
	p.mon = &monitor{iface: p.iface}
	service.MustRegister[adapter.PlatformInterface](ctx, p)
	var adaptiveReference *privateAdaptiveReference
	if adaptiveInput != nil {
		bindings := make(map[string]string, len(adaptiveInput.wire.groups))
		for group, tag := range adaptiveInput.wire.groups {
			bindings[tag] = group
		}
		adaptiveReference, err = newPrivateAdaptiveReference(ctx, bindings)
		if err != nil {
			cancel()
			return nil, errors.New("managed route ownership failed")
		}
		ctx = adaptiveReference.ctx
	}
	cleanup := func() {
		if adaptiveReference != nil {
			adaptiveReference.Close()
		}
		cancel()
	}
	var options option.Options
	if err := options.UnmarshalJSONContext(ctx, engineConfig); err != nil {
		cleanup()
		return nil, errors.New("invalid engine configuration")
	}
	applicationRules := 0
	if options.Route != nil {
		applicationRules = len(options.Route.Rules)
	}
	if len(options.Endpoints) != len(routeConfig.Endpoints) || !protectWireGuardInbound(&options) {
		cleanup()
		return nil, errors.New("unexpected engine endpoints")
	}
	if err := p.configureRouting(&options, routing); err != nil {
		cleanup()
		return nil, err
	}
	routes := newRouteRunner(ctx, nil)
	routes.exits = routeConfig.exits
	routes.nodes = map[string]routeNode{}
	routes.selectors = map[string]map[string]bool{}
	for i, node := range routeConfig.allNodes() {
		routes.nodes[node.Tag] = routeNode{ID: fmt.Sprintf("route-%d", i+1), Detour: node.Detour, Kind: node.Kind}
		if node.Kind == "selector" && !node.Interrupt && len(node.Members) <= 64 {
			members := make(map[string]bool, len(node.Members))
			for _, member := range node.Members {
				members[member] = true
			}
			routes.selectors[node.Tag] = members
		}
	}
	legacySelection := routeSelection
	managedTags := map[string]string{}
	if adaptiveInput != nil {
		legacySelection = ""
		for group, tag := range adaptiveInput.wire.groups {
			managedTags[tag] = group
		}
	}
	if !routes.configureProfiles(approvedProfiles, managedTags) {
		cleanup()
		return nil, errors.New("invalid route profile ownership")
	}
	if !routes.configureSelection(legacySelection) {
		cleanup()
		return nil, errors.New("invalid route selection plan")
	}
	if !guard.trialCurrent() {
		cleanup()
		return nil, errLeaseExpired
	}
	ctx = withManagedDNSOwners(ctx, options.Outbounds)
	instance, err := box.New(box.Options{Options: options, Context: ctx})
	if err != nil {
		cleanup()
		return nil, errors.New("engine construction failed")
	}
	routes.lookup = func(tag string) (adapter.Outbound, bool) { return instance.Outbound().Outbound(tag) }
	router := service.FromContext[adapter.DNSRouter](ctx)
	if router == nil {
		cleanup()
		_ = instance.Close()
		return nil, errors.New("missing engine DNS router")
	}
	r := &Runtime{box: instance, dnsRouter: router, cancel: cancel, platform: p, routes: routes}
	r.trialBase = !guard.trial && leaseDeadline > 0 && !localRouteSession && routeSelection == "" && adaptiveInput == nil &&
		trialServiceBaseline(engineConfig)
	if localRouteSession && leaseDeadline == 0 && routeSelection == "" && adaptiveInput == nil && len(approvedProfiles) == 0 {
		if exp := options.Experimental; exp != nil && exp.CacheFile != nil && exp.CacheFile.Enabled {
			// box.New registered the cache. Selectors resolve it lazily at
			// Start and SelectOutbound, before reading or writing a choice.
			cache := service.FromContext[adapter.CacheFile](ctx)
			if cache == nil {
				cleanup()
				_ = instance.Close()
				return nil, errors.New("missing local route cache")
			}
			service.MustRegister[adapter.CacheFile](ctx, localSelectionCache{cache})
		}
		if p.UsePlatformWIFIMonitor() {
			r.wifiConnections = service.FromContext[adapter.ConnectionManager](ctx)
			if r.wifiConnections == nil {
				cleanup()
				_ = instance.Close()
				return nil, errors.New("missing route connection manager")
			}
		}
		r.routeGroups = localGroupCatalogue(routeConfig.Outbounds)
		r.activity = newLocalActivity(instance.Router().Rules(), applicationRules, &routeConfig, routes, guard)
		if r.activity != nil {
			r.activity.replies = localReplyNodes(routeConfig.allNodes(), options.Outbounds)
			instance.Router().AppendTracker(r.activity)
		}
	}
	if leaseDeadline > 1 && routeSelection == "" && adaptiveInput == nil {
		if tag := finalTCPTag(engineConfig); tag != "" {
			// The SDK materializes the default at construction, before its
			// initial scan. Limit flow pinning to the signed final pool.
			if pool, ok := instance.Outbound().Default().(*group.URLTest); ok && pool.Tag() == tag {
				pool.PreserveEstablishedTCP()
			}
			r.finalTCP = &finalTCPBinding{owner: r, lease: guard, tag: tag}
		}
	}
	if adaptiveInput != nil {
		wire := adaptiveInput.wire
		catalogue, err := newPrivatePathCatalogue(ctx, instance.Router(), wire.catalogue)
		if err != nil {
			cleanup()
			_ = instance.Close()
			return nil, errors.New("managed catalogue validation failed")
		}
		hub, err := newPrivateAdaptiveHubWithPrograms(catalogue, wire.graphRaw, adaptiveInput.programs, adaptiveInput.scope, adaptiveInput.mode, 128, guard)
		if err != nil {
			cleanup()
			_ = instance.Close()
			return nil, errors.New("managed graph validation failed")
		}
		if !adaptiveReference.initialize(hub) {
			hub.Close()
			cleanup()
			_ = instance.Close()
			return nil, errors.New("managed graph binding failed")
		}
		r.adaptive, err = newPrivateAdaptiveOwner(adaptiveReference, adaptiveInput.scope, adaptiveInput.mode, wire.hash, nil)
		if err != nil {
			cleanup()
			_ = instance.Close()
			return nil, errors.New("managed graph owner failed")
		}
		instance.Router().AppendTracker(&privateReplyTracker{ref: adaptiveReference})
	}
	r.routes.limit = func() time.Duration {
		if !guard.allowed() {
			return 0
		}
		s := guard.state.Load()
		remaining := int64(30_000)
		if s.deadline > 0 && s.deadline-guard.clock() < remaining {
			remaining = s.deadline - guard.clock()
		}
		if remaining <= 0 {
			return 0
		}
		return time.Duration(remaining) * time.Millisecond
	}
	return r, nil
}
func (e *Runtime) Start() error {
	if err := startGuardedSDK(e.platform.lease, e.box.Start); err != nil {
		return err
	}
	e.routes.mu.Lock()
	if e.platform.lease.trial && !e.bindRunningTrialLocked() {
		e.routes.mu.Unlock()
		_ = e.platform.lease.set(1)
		return errTrialHost
	}
	e.routes.trialReady = e.trialBase && e.routes.ctx.Err() == nil
	if e.routeGroups != nil && !e.routeGroups.retired {
		e.routeGroups.ready = true
	}
	if e.activity != nil && !e.activity.retired {
		e.activity.window.Store(e.activity.freshWindow())
	}
	if e.finalTCP != nil && !e.finalTCP.retired.Load() {
		e.finalTCP.target, _ = e.box.Outbound().Default().(*group.URLTest)
	}
	e.routes.mu.Unlock()
	if !e.platform.lease.trialCurrent() {
		return errLeaseExpired
	}
	return nil
}

func (e *Runtime) Cancel() {
	if e.platform != nil && e.platform.lease != nil && e.platform.lease.trial {
		_ = e.platform.lease.set(1)
	}
	e.retireLocalGroups()
	if e.finalTCP != nil {
		e.finalTCP.retired.Store(true)
	}
	if e.adaptive != nil {
		e.adaptive.Close()
	}
	e.routes.retire()
	e.cancel()
}
func (e *Runtime) Close() error {
	e.Cancel()
	err := e.box.Close()
	if e.routes.trial.Load() != nil {
		return errPrivatePath
	}
	return err
}

// Bounded asynchronous probes never run on the native control/heartbeat worker.
func (e *Runtime) StartRouteChecks(request string) bool { return e.routes.start(request) }
func (e *Runtime) RouteCheckStatus() string             { return e.routes.snapshot() }
func (e *Runtime) CancelRouteChecks()                   { e.routes.cancelOrdinary() }

// CancelStaticRouteRequest checks ownership and cancellation under the same
// lock as publication. A completed report must survive a racing cancel.
func (e *Runtime) CancelStaticRouteRequest(request string) bool {
	r := e.routes
	r.mu.Lock()
	defer r.mu.Unlock()
	if request == "" || len(request) > 80 || r.assigned != nil || !r.busy ||
		!r.report.Running || r.report.Request != request || r.cancel == nil {
		return false
	}
	r.stopLocked()
	return true
}

func (e *Runtime) SelectVerifiedRoute(request, checkID, group, previous, candidate string) bool {
	return e.routes.selectVerified(request, checkID, group, previous, candidate)
}

// The supervisor additionally checks actual HTTPS data-path progress; this is only runtime liveness.
func (e *Runtime) Pulse() int64 { return 1 }

// The private Android host admits this only for an active session in DEBUG.
// A separate goroutine avoids converting a bridge panic into a Java exception.
func (e *Runtime) DebugFatal() {
	debug.SetTraceback("crash")
	go func() { panic("SYN443 synthetic native failure") }()
}

// No SDK locks on the native host control loop.
func (e *Runtime) NetBirdStatus() string { return netbird.DeferredStatus() }
func (e *Runtime) NetBirdIdentityProof() string {
	if e.platform == nil || !e.platform.lease.allowed() {
		return "{}"
	}
	return netbird.ManagedRegistrationProof()
}
func (e *Runtime) DiagnoseNetBird() bool { return netbird.RequestDiagnostics() }

func (e *Runtime) CancelNetBirdDiagnostic(id string) bool {
	return e != nil && netbird.CancelDiagnosticJob(id)
}

// Read-only page selection cannot outlive the current runtime's lease.
func (e *Runtime) NetBirdView(request string) bool {
	if e == nil || e.platform == nil || e.platform.lease == nil || !e.platform.lease.allowed() {
		return false
	}
	return netbird.RequestView(request)
}
func (e *Runtime) UpdateNetwork(name string, index int32) error {
	if name == "" || index <= 0 {
		return errors.New("invalid physical interface")
	}
	e.platform.updateMu.Lock()
	defer e.platform.updateMu.Unlock()
	e.platform.mu.Lock()
	old := e.platform.network
	e.platform.mu.Unlock()
	next, err := e.platform.readRoutingNetwork(name, index)
	if err != nil {
		if e.wifiConnections != nil {
			e.refreshWifiLocked(old, next, err)
		}
		return err
	}
	e.InvalidateAdaptiveContext()
	e.routes.networkChanged()
	e.platform.mu.Lock()
	e.platform.iface.Name = name
	e.platform.iface.Index = int(index)
	e.platform.network = next
	iface := e.platform.iface
	e.platform.mu.Unlock()
	// The pinned NetworkManager registers notifyInterfaceUpdate on our
	// monitor. After Start it synchronously resets connections and groups,
	// but ONLY if the index is in its latest list of active interfaces.
	// Publish that list and retire stale DNS before invoking it. A second
	// explicit ResetNetwork here would cancel the just-started checks.
	if err := e.box.Network().UpdateInterfaces(); err != nil {
		if e.wifiConnections != nil {
			e.refreshWifiLocked(old, next, err)
		}
		return errors.New("physical interface refresh failed")
	}
	if e.wifiConnections != nil {
		e.box.Network().UpdateWIFIState()
	}
	e.dnsRouter.ResetNetwork()
	e.revokePreviousWifi(old, next)
	if !e.platform.mon.update(iface) {
		return errors.New("physical interface monitor unavailable")
	}
	return nil
}

type platform struct {
	routeMetadata
	updateMu  sync.Mutex
	lease     *leaseGuard
	fd        int
	protector Protector
	iface     control.Interface
	addresses []netip.Addr
	mon       *monitor
	mu        sync.Mutex
}

func (p *platform) UsePlatformAutoDetectInterfaceControl() bool { return true }
func (p *platform) AutoDetectInterfaceControl(fd int) error     { return p.protector.Protect(int32(fd)) }
func (p *platform) UsePlatformInterface() bool                  { return true }
func (p *platform) OpenInterface(o *tun.Options, _ option.TunPlatformOptions) (tun.Tun, error) {
	if !p.lease.trialCurrent() {
		return nil, errLeaseExpired
	}
	fd, err := syscall.Dup(p.fd)
	if err != nil {
		return nil, err
	}
	if !p.lease.trialCurrent() {
		_ = syscall.Close(fd)
		return nil, errLeaseExpired
	}
	o.FileDescriptor = fd
	for _, a := range o.Inet4Address {
		p.addresses = append(p.addresses, a.Addr())
	}
	for _, a := range o.Inet6Address {
		p.addresses = append(p.addresses, a.Addr())
	}
	t, err := tun.New(*o)
	if err != nil {
		syscall.Close(fd)
	}
	if err != nil {
		return nil, err
	}
	if !p.lease.trialCurrent() {
		_ = t.Close()
		return nil, errLeaseExpired
	}
	return protectTun(t, p.lease), nil
}
func (p *platform) UsePlatformDefaultInterfaceMonitor() bool { return true }
func (p *platform) CreateDefaultInterfaceMonitor(logger.Logger) tun.DefaultInterfaceMonitor {
	return p.mon
}
func (p *platform) UsePlatformNetworkInterfaces() bool { return true }
func (p *platform) NetworkInterfaces() ([]adapter.NetworkInterface, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return []adapter.NetworkInterface{{Interface: p.iface, Type: p.network.kind}}, nil
}
func (p *platform) UnderNetworkExtension() bool                  { return false }
func (p *platform) NetworkExtensionIncludeAllNetworks() bool     { return false }
func (p *platform) ClearDNSCache()                               {}
func (p *platform) RequestPermissionForWIFIState() error         { return nil }
func (p *platform) SystemCertificates() []string                 { return nil }
func (p *platform) UsePlatformNotification() bool                { return false }
func (p *platform) SendNotification(*adapter.Notification) error { return nil }
func (p *platform) MyInterfaceAddress() []netip.Addr             { return p.addresses }

type monitor struct {
	mu        sync.Mutex
	iface     control.Interface
	callbacks list.List[tun.DefaultInterfaceUpdateCallback]
	mine      []string
}

func (m *monitor) Start() error { return nil }
func (m *monitor) Close() error { return nil }
func (m *monitor) DefaultInterface() *control.Interface {
	m.mu.Lock()
	defer m.mu.Unlock()
	copy := m.iface
	return &copy
}
func (m *monitor) OverrideAndroidVPN() bool { return false }
func (m *monitor) AndroidVPNEnabled() bool  { return false }
func (m *monitor) RegisterCallback(c tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.callbacks.PushBack(c)
}
func (m *monitor) UnregisterCallback(e *list.Element[tun.DefaultInterfaceUpdateCallback]) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callbacks.Remove(e)
}
func (m *monitor) RegisterMyInterface(s string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mine = append(m.mine, s)
}
func (m *monitor) MyInterfaces() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.mine...)
}
func (m *monitor) update(iface control.Interface) bool {
	m.mu.Lock()
	m.iface = iface
	callbacks := m.callbacks.Array()
	m.mu.Unlock()
	for _, callback := range callbacks {
		callback(&iface, 0)
	}
	return len(callbacks) != 0
}
