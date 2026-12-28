// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"errors"
	"strconv"
	"strings"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// RoutingPlatform is deliberately separate from Protector. Do not query
// location-sensitive information for clients that only need socket binding.
type RoutingPlatform interface {
	OwnerUid(protocol int32, source string, sourcePort int32, destination string, destinationPort int32) int32
	NetworkState(name string, index int32, includeWifi bool) (string, error)
}

type physicalRouteNetwork struct {
	kind      C.InterfaceType
	wifiToken string
}

type routeMetadata struct {
	routing     RoutingPlatform
	needOwner   bool
	needNetwork bool
	wifiTokens  map[string]string
	network     physicalRouteNetwork // platform.mu, after initialization
}

// The fork logs both configured matchers and changes to WIFIState. Only
// opaque, session-local labels enter those objects. Matching remains exact,
// including spaces, case and delimiters in the original network name.
func (p *platform) configureRouting(o *option.Options, source RoutingPlatform) error {
	p.network.kind = C.InterfaceTypeOther
	collect := func(owner, kind bool, names []string) {
		p.needOwner = p.needOwner || owner
		p.needNetwork = p.needNetwork || kind || len(names) != 0
		for i, name := range names {
			if p.wifiTokens == nil {
				p.wifiTokens = make(map[string]string)
			}
			if _, ok := p.wifiTokens[name]; !ok {
				p.wifiTokens[name] = "wifi-" + strconv.Itoa(len(p.wifiTokens)+1)
			}
			names[i] = p.wifiTokens[name]
		}
	}
	var routeRules func([]option.Rule)
	routeRules = func(rules []option.Rule) {
		for _, r := range rules {
			d := r.DefaultOptions
			collect(len(d.UserID) > 0, len(d.NetworkType) > 0, d.WIFISSID)
			routeRules(r.LogicalOptions.Rules)
		}
	}
	var dnsRules func([]option.DNSRule)
	dnsRules = func(rules []option.DNSRule) {
		for _, r := range rules {
			d := r.DefaultOptions
			collect(len(d.UserID) > 0, len(d.NetworkType) > 0, d.WIFISSID)
			dnsRules(r.LogicalOptions.Rules)
		}
	}
	if o.Route != nil {
		routeRules(o.Route.Rules)
	}
	if o.DNS != nil {
		dnsRules(o.DNS.Rules)
	}
	if p.needNetwork || p.needOwner {
		if source == nil {
			return errors.New("Android routing context required")
		}
		p.routing = source
	}
	if len(p.wifiTokens) != 0 {
		// The decoded document contained private names before tokenization.
		o.RawMessage = nil
	}
	return nil
}

func (p *platform) readRoutingNetwork(name string, index int32) (physicalRouteNetwork, error) {
	state := physicalRouteNetwork{kind: C.InterfaceTypeOther}
	if !p.needNetwork {
		return state, nil
	}
	raw, err := p.routing.NetworkState(name, index, p.UsePlatformWIFIMonitor())
	if err != nil {
		return state, errors.New("physical routing context unavailable")
	}
	// A single separator is sufficient even for names containing newlines.
	kind, ssid, _ := strings.Cut(raw, "\n")
	networkType, ok := C.StringToInterfaceType[kind]
	if !ok || (ssid != "" && (networkType != C.InterfaceTypeWIFI || !p.UsePlatformWIFIMonitor())) {
		return state, errors.New("invalid physical routing context")
	}
	state.kind = networkType
	if ssid != "" {
		state.wifiToken = p.wifiTokens[ssid]
	}
	return state, nil
}

func (p *platform) Initialize(nm adapter.NetworkManager) error {
	if !p.needNetwork {
		return nil
	}
	// Our monitor does not issue an unsolicited startup callback. Publish the
	// selected interface before the first flow, even when it never changes.
	state, err := p.readRoutingNetwork(p.iface.Name, int32(p.iface.Index))
	if err != nil {
		return err
	}
	p.network = state
	if err = nm.UpdateInterfaces(); err != nil {
		return err
	}
	nm.UpdateWIFIState()
	return nil
}

func (p *platform) UsePlatformWIFIMonitor() bool { return len(p.wifiTokens) > 0 }

func (p *platform) ReadWIFIState() adapter.WIFIState {
	p.mu.Lock()
	defer p.mu.Unlock()
	return adapter.WIFIState{SSID: p.network.wifiToken}
}

// The SDK creates its NetworkManager before registering ConnectionManager.
// Revoke existing direct flows explicitly if an SSID exception disappears.
// Publish the new matcher first so reconnects cannot reuse the old exception.
func (e *Runtime) revokePreviousWifi(old, next physicalRouteNetwork) {
	if old != next {
		e.activity.reset()
	}
	if e.wifiConnections == nil || old.wifiToken == "" || old.wifiToken == next.wifiToken {
		return
	}
	e.wifiConnections.CloseAll()
}

// RefreshRouteIdentity handles a new SSID on an unchanged physical interface.
func (e *Runtime) RefreshRouteIdentity() {
	p := e.platform
	if !p.UsePlatformWIFIMonitor() {
		return
	}
	p.updateMu.Lock()
	defer p.updateMu.Unlock()
	p.mu.Lock()
	iface, old := p.iface, p.network
	p.mu.Unlock()
	next, err := p.readRoutingNetwork(iface.Name, int32(iface.Index))
	e.refreshWifiLocked(old, next, err)
}

// Called with platform.updateMu held, also on a failed handover snapshot.
func (e *Runtime) refreshWifiLocked(old, next physicalRouteNetwork, err error) {
	p := e.platform
	if err != nil || next.kind != old.kind {
		// Never keep a formerly trusted match while a replacement is pending.
		next = physicalRouteNetwork{kind: old.kind}
	}
	p.mu.Lock()
	p.network = next
	p.mu.Unlock()
	if next == old {
		return
	}
	e.box.Network().UpdateWIFIState()
	e.dnsRouter.ResetNetwork()
	e.revokePreviousWifi(old, next)
}

func (p *platform) UsePlatformConnectionOwnerFinder() bool { return p.needOwner && p.routing != nil }

func (p *platform) FindConnectionOwner(r *adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	if !p.UsePlatformConnectionOwnerFinder() || r == nil ||
		r.IpProtocol != syscall.IPPROTO_TCP && r.IpProtocol != syscall.IPPROTO_UDP ||
		r.SourcePort <= 0 || r.SourcePort > 65535 || r.DestinationPort <= 0 || r.DestinationPort > 65535 {
		return nil, errors.New("owner lookup unavailable")
	}
	uid := p.routing.OwnerUid(r.IpProtocol, r.SourceAddress, r.SourcePort, r.DestinationAddress, r.DestinationPort)
	if uid < 0 {
		return nil, errors.New("connection owner unknown")
	}
	return &adapter.ConnectionOwner{UserId: uid}, nil
}
