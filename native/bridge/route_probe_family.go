package bridge

import (
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/option"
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

type routeProbeExit struct {
	tcp, ipv6 bool
}

type routeProbeExits map[string]routeProbeExit

func (exits routeProbeExits) permits(tag string, checks []routeCheck, profile *routeCheckProfile) bool {
	// Every current method dials a TCP stream, even for an IPv4 target.
	// A standalone runner without a bound config retains its IPv4-only gate.
	exit := exits[tag]
	if exits != nil && !exit.tcp {
		return false
	}
	if exit.ipv6 {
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
	Tag       string          `json:"tag"`
	Detour    string          `json:"detour"`
	Kind      string          `json:"type"`
	URL       string          `json:"url"`
	Version   string          `json:"version"`
	Network   json.RawMessage `json:"network,omitempty"`
	Members   []string        `json:"outbounds"`
	Interrupt bool            `json:"interrupt_exist_connections"`
}

type routeProbeConfig struct {
	Outbounds []probeOutbound  `json:"outbounds"`
	Endpoints []wireGuardProbe `json:"endpoints"`
	Checks    []struct {
		Outbound string             `json:"outbound"`
		Required bool               `json:"required"`
		Checks   []routeCheck       `json:"checks"`
		Profile  *routeCheckProfile `json:"profile"`
	} `json:"route_checks"`
	exits routeProbeExits
}

func (n probeOutbound) socksV5() bool { return n.Version == "" || n.Version == "5" }

// Only SOCKS and VLESS expose the engine's payload network option. The
// network used to reach the server (e.g. XHTTP over h3) is independent.
func (n probeOutbound) allowsTCP() bool {
	if (n.Kind != "socks" && n.Kind != "vless") || len(n.Network) == 0 {
		return true
	}
	var networks option.NetworkList
	return string(n.Network) != "null" && json.Unmarshal(n.Network, &networks) == nil &&
		slices.Contains(networks.Build(), "tcp")
}

// Resolve once at preflight. The query runner must enforce the same bound
// for later requests from the host, including a changed legacy check target.
func (cfg *routeProbeConfig) admit(wire *privateAdaptiveWire) bool {
	nodes := make(map[string]probeOutbound, len(cfg.Outbounds))
	for _, node := range cfg.Outbounds {
		nodes[node.Tag] = node
	}
	exits := routeProbeExits{}
	if len(cfg.Endpoints) > 0 && (wire != nil || !cfg.admitEndpoints(nodes, exits)) {
		return false
	}
	if wire != nil {
		ipv4Only, noTCP := map[string]bool{}, map[string]bool{}
		for id, raw := range wire.catalogue {
			var node probeOutbound
			if json.Unmarshal(raw, &node) != nil {
				return false
			}
			if node.Kind == "socks" && !node.socksV5() {
				ipv4Only[id] = true
			}
			if !node.allowsTCP() {
				noTCP[id] = true
			}
		}
		for group, tag := range wire.groups {
			exit := routeProbeExit{
				tcp:  !wire.graph.HasReachableExit(group, noTCP),
				ipv6: !wire.graph.HasReachableExit(group, ipv4Only),
			}
			// The group requirement applies even to probes that use names.
			// An IPv4-only prefix can still carry a dual-stack exit over IPv4.
			info, ok := wire.graph.GroupInfo(group)
			if !ok || !exit.ipv6 && slices.Contains(info.Features, "IPV6") {
				return false
			}
			exits[tag] = exit
		}
	}
	// Only direct wrappers and groups inherit the payload capabilities
	// of their dependencies. Intersect all possible group choices.
	var resolve func(string) routeProbeExit
	resolve = func(tag string) routeProbeExit {
		if known, done := exits[tag]; done {
			return known
		}
		exits[tag] = routeProbeExit{} // An unresolved cycle cannot prove support.
		node := nodes[tag]
		exit := routeProbeExit{tcp: node.allowsTCP(), ipv6: true}
		switch node.Kind {
		case "selector", "urltest":
			if len(node.Members) == 0 {
				return routeProbeExit{}
			}
			for _, child := range node.Members {
				member := resolve(child)
				exit.tcp = exit.tcp && member.tcp
				exit.ipv6 = exit.ipv6 && member.ipv6
			}
		case "direct":
			if node.Detour != "" {
				exit = resolve(node.Detour)
			}
		case "socks":
			exit.ipv6 = node.socksV5()
		case "netbird":
			exit.ipv6 = false
		case "http", "ssh", "vless":
		default:
			return routeProbeExit{}
		}
		exits[tag] = exit
		return exit
	}
	for tag, node := range nodes {
		exit := resolve(tag)
		// The URLTest scheduler always starts a TCP check, even if the
		// caller did not configure a separate route_checks plan.
		if node.Kind == "urltest" {
			if !exit.tcp {
				return false
			}
			if node.URL != "" {
				target, err := url.Parse(node.URL)
				if err != nil || target.Hostname() == "" || target.Scheme != "http" && target.Scheme != "https" ||
					target.User != nil || strings.Contains(node.URL, "#") || strings.HasSuffix(target.Host, ":") ||
					!exit.ipv6 && checkNeedsIPv6(routeCheck{Target: node.URL}) {
					return false
				}
				if target.Port() != "" {
					port, err := strconv.ParseUint(target.Port(), 10, 16)
					if err != nil || port == 0 {
						return false
					}
				}
			}
		}
	}
	for _, row := range cfg.Checks {
		if !exits.permits(row.Outbound, row.Checks, row.Profile) {
			return false
		}
		// Required rows gate readiness even without an automatic selector.
		// A status match alone could be an unrelated captive portal response.
		if row.Required {
			program, err := newRouteCheckProgram(row.Checks, row.Profile)
			if err != nil || program.statusAloneCanPass() {
				return false
			}
		}
	}
	cfg.exits = exits
	return true
}
