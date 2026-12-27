// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// The userspace stack delivers replies to its existing outbound sockets.
// Only new peer-initiated flows enter the router under the endpoint's tag.
// Guard those before DNS hijacking, sniffing or any imported route can claim
// them, including the fork's translation of a local peer address to loopback.
func protectWireGuardInbound(options *option.Options) bool {
	if len(options.Endpoints) == 0 {
		return true
	}
	if len(options.Endpoints) != 1 {
		return false
	}
	ep := options.Endpoints[0]
	if ep.Type != C.TypeWireGuard || ep.Tag == "" {
		return false
	}
	for i, inbound := range options.Inbounds {
		if inbound.Tag == ep.Tag || inbound.Tag == "" && strconv.Itoa(i) == ep.Tag {
			return false
		}
	}
	if options.Route == nil {
		options.Route = &option.RouteOptions{}
	}
	guard := option.Rule{Type: C.RuleTypeDefault}
	guard.DefaultOptions.Inbound = []string{ep.Tag}
	guard.DefaultOptions.Action = C.RuleActionTypeReject
	guard.DefaultOptions.RejectOptions.Method = C.RuleActionRejectMethodDrop
	options.Route.Rules = append([]option.Rule{guard}, options.Route.Rules...)
	return true
}

// Never copy key material into the route graph or the diagnostic catalogue.
type wireGuardProbe struct {
	Kind       string          `json:"type"`
	Tag        string          `json:"tag"`
	Detour     string          `json:"detour"`
	System     bool            `json:"system"`
	ListenPort uint16          `json:"listen_port"`
	Address    json.RawMessage `json:"address"`
	Peers      []struct {
		Allowed json.RawMessage `json:"allowed_ips"`
	} `json:"peers"`
}

// Keep existing route IDs stable, appending only the endpoint namespace.
// The actual SDK uses the same lookup for outbound and endpoint tags.
func (cfg *routeProbeConfig) allNodes() []probeOutbound {
	nodes := slices.Clip(cfg.Outbounds)
	for _, ep := range cfg.Endpoints {
		nodes = append(nodes, probeOutbound{Tag: ep.Tag, Kind: ep.Kind, Detour: ep.Detour})
	}
	return nodes
}

func wireGuardFamilies(raw json.RawMessage) (ipv4, ipv6 bool) {
	var values []netip.Prefix
	if json.Unmarshal(raw, &values) != nil {
		var prefix netip.Prefix
		if json.Unmarshal(raw, &prefix) != nil {
			return false, false
		}
		values = []netip.Prefix{prefix}
	}
	for _, value := range values {
		if !value.IsValid() || value.Addr().Is4In6() {
			return false, false
		}
		if value.Addr().Is4() {
			ipv4 = true
		} else {
			ipv6 = true
		}
	}
	return
}

func (cfg *routeProbeConfig) admitEndpoints(nodes map[string]probeOutbound, exits routeProbeExits) bool {
	// The carrier transports encrypted UDP even for an inner TCP connection.
	// Validate every selectable choice, including an unselected fallback.
	carriers := make(map[string]bool)
	var permitsUDP func(string) bool
	permitsUDP = func(tag string) bool {
		if allowed, visited := carriers[tag]; visited {
			return allowed
		}
		carriers[tag] = false
		node := nodes[tag]
		switch node.Kind {
		case "selector", "urltest":
			if len(node.Members) == 0 {
				return false
			}
			for _, member := range node.Members {
				if !permitsUDP(member) {
					return false
				}
			}
		case "vless":
			if len(node.Network) != 0 {
				var protocols option.NetworkList
				if string(node.Network) == "null" || json.Unmarshal(node.Network, &protocols) != nil ||
					!slices.Contains(protocols.Build(), "udp") {
					return false
				}
			}
		default:
			return false
		}
		carriers[tag] = true
		return true
	}
	if len(cfg.Endpoints) != 1 {
		return false
	}
	for _, ep := range cfg.Endpoints {
		_, hasOutbound := nodes[ep.Tag]
		_, hasEndpoint := exits[ep.Tag]
		if ep.Kind != "wireguard" || ep.Tag == "" || hasOutbound || hasEndpoint || ep.System || ep.ListenPort != 0 ||
			ep.Detour == "" || nodes[ep.Detour].Kind != "urltest" || !permitsUDP(ep.Detour) {
			return false
		}
		local4, local6 := wireGuardFamilies(ep.Address)
		var remote4, remote6 bool
		for _, peer := range ep.Peers {
			v4, v6 := wireGuardFamilies(peer.Allowed)
			if !v4 && !v6 {
				return false
			}
			remote4, remote6 = remote4 || v4, remote6 || v6
		}
		if !local4 || !remote4 {
			return false
		}
		exits[ep.Tag] = routeProbeExit{tcp: true, ipv6: local6 && remote6}
	}
	return true
}
