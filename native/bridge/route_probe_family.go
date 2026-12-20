package bridge

import (
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
)

// Only the dial target dictates the required address family. A domain can
// resolve to IPv4 even when a path, query or expected egress IP contains IPv6.
func checkNeedsIPv6(c routeCheck) bool {
	var host string
	switch c.Method {
	case "tcp", "ssh_banner":
		host, _, _ = net.SplitHostPort(c.Target)
	default:
		if u, err := url.Parse(c.Target); err == nil {
			host = u.Hostname()
		}
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is6()
}

type routeProbeFamilies map[string]bool // true when every possible exit supports IPv6

func (f routeProbeFamilies) permits(tag string, checks []routeCheck, profile *routeCheckProfile) bool {
	if f[tag] {
		return true
	}
	for _, c := range checks {
		if checkNeedsIPv6(c) {
			return false
		}
	}
	if profile != nil {
		// A branch skipped on one run may be reached on the next one.
		for _, leaf := range profile.Leaves {
			if checkNeedsIPv6(leaf.Check) {
				return false
			}
		}
	}
	return true
}

type probeOutbound struct {
	Tag       string   `json:"tag"`
	Detour    string   `json:"detour"`
	Kind      string   `json:"type"`
	Version   string   `json:"version"`
	Members   []string `json:"outbounds"`
	Interrupt bool     `json:"interrupt_exist_connections"`
}

type routeProbeConfig struct {
	Outbounds []probeOutbound `json:"outbounds"`
	Checks    []struct {
		Outbound string             `json:"outbound"`
		Required bool               `json:"required"`
		Checks   []routeCheck       `json:"checks"`
		Profile  *routeCheckProfile `json:"profile"`
	} `json:"route_checks"`
	ipv6 routeProbeFamilies
}

func (n probeOutbound) socksV5() bool { return n.Version == "" || n.Version == "5" }

// Resolve once at preflight. The query runner must enforce the same bound
// for later requests from the host, including a changed legacy check target.
func (cfg *routeProbeConfig) admit(wire *privateAdaptiveWire) bool {
	nodes := make(map[string]probeOutbound, len(cfg.Outbounds))
	for _, node := range cfg.Outbounds {
		nodes[node.Tag] = node
	}
	ipv6 := routeProbeFamilies{}
	if wire != nil {
		limited := map[string]bool{}
		for id, raw := range wire.catalogue {
			var node probeOutbound
			if json.Unmarshal(raw, &node) != nil {
				return false
			}
			if node.Kind == "socks" && !node.socksV5() {
				limited[id] = true
			}
		}
		for group, tag := range wire.groups {
			ipv6[tag] = !wire.graph.HasReachableExit(group, limited)
		}
	}
	// Only a direct wrapper and a selector inherit the exit family. A
	// detour to a proxy's IPv4 server is not the proxy's final destination.
	var supports func(string) bool
	supports = func(tag string) bool {
		if known, done := ipv6[tag]; done {
			return known
		}
		ipv6[tag] = false
		node := nodes[tag]
		switch node.Kind {
		case "selector", "urltest":
			if len(node.Members) == 0 {
				return false
			}
			for _, child := range node.Members {
				if !supports(child) {
					return false
				}
			}
		case "direct":
			if node.Detour != "" && !supports(node.Detour) {
				return false
			}
		case "socks":
			if !node.socksV5() {
				return false
			}
		case "http", "ssh", "vless":
		default:
			return false
		}
		ipv6[tag] = true
		return true
	}
	for tag := range nodes {
		supports(tag)
	}
	for _, row := range cfg.Checks {
		if !ipv6.permits(row.Outbound, row.Checks, row.Profile) {
			return false
		}
	}
	cfg.ipv6 = ipv6
	return true
}
