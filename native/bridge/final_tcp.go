// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"

	"github.com/sagernet/sing-box/protocol/group"
)

// Owned by one Runtime under routes.mu. Only Start can publish the concrete
// default outbound. Cancel retires the signal before waiting for routes.mu.
type finalTCPBinding struct {
	owner       *Runtime
	lease       *leaseGuard
	tag         string
	target      *group.URLTest
	retired     atomic.Bool
	observation finalTCPObservation
}

// EngineConfig.render adds exactly this one non-application rule. Any other
// routing instruction could mean the failed HTTPS flow bypassed route.final.
func finalTCPRoute(route map[string]any) string {
	final, _ := route["final"].(string)
	if final == "" || !privateCatalogueFields(route, "final rules auto_detect_interface") {
		return ""
	}
	if detect, exists := route["auto_detect_interface"]; exists && detect != true {
		return ""
	}
	if raw, exists := route["rules"]; exists {
		rules, ok := raw.([]any)
		if !ok || len(rules) > 1 {
			return ""
		}
		if len(rules) == 1 {
			rule, _ := rules[0].(map[string]any)
			if len(rule) != 2 || rule["port"] != json.Number("53") || rule["action"] != "hijack-dns" {
				return ""
			}
		}
	}
	return final
}

func finalTCPCapable(value any) bool {
	switch network := value.(type) {
	case nil:
		return true // Missing field. The decoder rejects explicit JSON null.
	case string:
		return network == "tcp"
	case []any:
		return len(network) == 1 && network[0] == "tcp" ||
			len(network) == 2 && (network[0] == "tcp" && network[1] == "udp" ||
				network[0] == "udp" && network[1] == "tcp")
	}
	return false
}

// Optional signal only. Declining it must not change SDK configuration or
// reject a working VPN. Never accept a group, address or test URL from IPC.
func finalTCPTag(raw []byte) string {
	budget := 65536
	parsed, ok := readPrivateAdaptiveJSON(raw, &budget, privateAdaptiveJSONLimits{rootMembers: 16, arrayItems: 256, maxBytes: 524288})
	root, object := parsed.(map[string]any)
	if !ok || !object || !privateCatalogueFields(root, "inbounds outbounds route dns log") {
		return ""
	}
	route, _ := root["route"].(map[string]any)
	final := finalTCPRoute(route)
	outbounds, _ := root["outbounds"].([]any)
	if final == "" || len(outbounds) < 3 || len(outbounds) > 64 {
		return ""
	}
	nodes := make(map[string]map[string]any, len(outbounds))
	owner := make(map[string]string)
	for _, rawNode := range outbounds {
		node, _ := rawNode.(map[string]any)
		tag, _ := node["tag"].(string)
		if tag == "" || len(tag) > 256 || nodes[tag] != nil {
			return ""
		}
		// Reject aliases that a case-insensitive SDK decoder could collapse.
		for key := range node {
			if key == "detour" || strings.Trim(key, "abcdefghijklmnopqrstuvwxyz_0123456789") != "" {
				return ""
			}
		}
		nodes[tag] = node
		switch node["type"] {
		case "urltest":
			members, _ := node["outbounds"].([]any)
			if len(members) == 0 || tag == final && len(members) < 2 {
				return ""
			}
			for _, value := range members {
				member, _ := value.(string)
				if member == "" || owner[member] != "" {
					return "" // Duplicate or shared URLTest history.
				}
				owner[member] = tag
			}
		case "direct", "http", "socks", "ssh", "vless", "netbird":
			if _, nested := node["outbounds"]; nested {
				return ""
			}
		default:
			return "" // Includes selectors and adaptive outbounds.
		}
	}
	if nodes[final]["type"] != "urltest" {
		return ""
	}
	for member, parent := range owner {
		node := nodes[member]
		if node == nil || node["type"] == "urltest" {
			return ""
		}
		if parent == final && (node["type"] != "vless" || !finalTCPCapable(node["network"])) {
			return ""
		}
	}
	return final
}

// RecheckFinalTcp asks the already selected URLTest to verify its TCP choice.
// It never waits for a network operation or accepts a replacement destination.
func (e *Runtime) RecheckFinalTcp() bool {
	return e.recheckFinalTCP("", false)
}

// RecheckFinalTcpReserve admits only a comparison against a signed URL.
// Nothing supplied by the platform is ever used as a dial destination.
func (e *Runtime) RecheckFinalTcpReserve(expected string) bool {
	if len(expected) != 64 || strings.Trim(expected, "0123456789abcdef") != "" {
		return false
	}
	return e.recheckFinalTCP(expected, false)
}

// ArmFinalTcp enables a short observation window after the owner confirms
// the single required HTTPS check. The proof does not supply a destination.
// Arming is local and never opens an application or probe connection.
func (e *Runtime) ArmFinalTcp(expected string) bool {
	if len(expected) != 64 || strings.Trim(expected, "0123456789abcdef") != "" {
		return false
	}
	return e.recheckFinalTCP(expected, true)
}

// Never acquire the route lock from a data-plane callback. Bind authority
// to this exact native lifetime, authorization and route context.
func (b *finalTCPBinding) liveWindow(ctx context.Context, state *leaseState) bool {
	return b != nil && !b.retired.Load() && ctx != nil && ctx.Err() == nil &&
		b.lease != nil && state != nil && state.deadline > 1 &&
		b.lease.state.Load() == state && b.lease.allowed() &&
		b.lease.state.Load() == state && !b.retired.Load()
}

func (e *Runtime) recheckFinalTCP(expected string, armOnly bool) bool {
	if e == nil || e.routes == nil || !e.routes.mu.TryLock() {
		return false
	}
	defer e.routes.mu.Unlock()
	b, state := e.liveFinalTCPLocked()
	if b == nil {
		return false
	}
	if armOnly {
		ctx := e.routes.ctx
		return b.target.ArmEarlyTCP(expected, func() bool {
			return b.liveWindow(ctx, state)
		})
	}
	if expected != "" {
		return b.target.RecheckReserveTCP(expected)
	}
	return b.target.RecheckSelectedTCP()
}

// Called only with routes.mu held. Sampling and acting require the same
// concrete default group, runtime, route context and live lease.
func (e *Runtime) liveFinalTCPLocked() (*finalTCPBinding, *leaseState) {
	b := e.finalTCP
	if b == nil || b.retired.Load() || b.owner != e || b.target == nil || e.box == nil || e.adaptive != nil ||
		e.platform == nil || b.lease == nil || b.lease != e.platform.lease ||
		e.routes.ctx == nil || e.routes.ctx.Err() != nil || e.routes.lookup == nil {
		return nil, nil
	}
	state := b.lease.state.Load()
	if state == nil || state.deadline <= 1 || !b.lease.allowed() {
		return nil, nil
	}
	current, ok := e.routes.lookup(b.tag)
	if !ok || current != b.target || b.target.Tag() != b.tag || e.box.Outbound().Default() != b.target ||
		b.retired.Load() || b.lease.state.Load() != state || !b.lease.allowed() || e.routes.ctx.Err() != nil {
		return nil, nil
	}
	return b, state
}

// Only the last observed member is retained in native memory. A serial is
// comparable within one applied network epoch of this engine. It does not
// identify any proxy or prove that a particular request traversed it.
type finalTCPObservation struct {
	epoch  int64
	serial int64
	member string
}

func (o *finalTCPObservation) sample(epoch int64, member string) int64 {
	if epoch <= 0 || epoch < o.epoch || member == "" {
		return 0
	}
	if epoch != o.epoch {
		*o = finalTCPObservation{epoch: epoch, serial: 1, member: member}
	} else if member != o.member {
		o.member = member
		o.serial++
	}
	return o.serial
}

// FinalTcpObservation is passive. Zero means no current selection was
// observed. It never schedules a probe and never falls back to UDP.
func (e *Runtime) FinalTcpObservation(epoch int64) int64 {
	if epoch <= 0 || e == nil || e.routes == nil || !e.routes.mu.TryLock() {
		return 0
	}
	defer e.routes.mu.Unlock()
	b, state := e.liveFinalTCPLocked()
	if b == nil {
		return 0
	}
	member := b.target.NowTCP()
	if !b.liveWindow(e.routes.ctx, state) {
		return 0
	}
	return b.observation.sample(epoch, member)
}
