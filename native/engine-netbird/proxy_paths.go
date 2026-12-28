// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

type proxyPathDialer interface {
	dialProxy(context.Context, string, string) (net.Conn, string, error)
}

// One observer per dial. A nil member list denotes a validated TCP VLESS
// leaf. Discard the graph on completion, even if a transport retains ctx.
type proxyChoice struct {
	mu    sync.Mutex
	nodes map[string][]string
	next  string
}

func newProxyChoice(tag string) *proxyChoice {
	return &proxyChoice{nodes: make(map[string][]string), next: tag}
}

// Only called during validation, before the observer is published. Bound
// diagnostic storage independently of admission and never re-read the graph.
func (p *proxyChoice) record(tag string, members []string) {
	if p == nil || p.nodes == nil {
		return
	}
	if len(tag) > 256 || !utf8.ValidString(tag) || strings.TrimSpace(tag) == "" ||
		strings.IndexFunc(tag, unicode.IsControl) >= 0 || len(members) > 64 {
		p.nodes = nil
		return
	}
	if prior, exists := p.nodes[tag]; exists {
		if !slices.Equal(prior, members) {
			p.nodes = nil
		}
		return
	}
	if len(p.nodes) >= 64 {
		p.nodes = nil
		return
	}
	p.nodes[tag] = slices.Clone(members)
}

func (p *proxyChoice) observe(parent, member string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	members, ok := p.nodes[p.next]
	if !ok || members == nil {
		// Once the first VLESS leaf is reached, callbacks can belong to
		// its own carrier detour. They cannot replace the observed leaf.
		return
	}
	if parent != p.next || !slices.Contains(members, member) {
		p.nodes = nil
		return
	}
	p.next = member
}

func (p *proxyChoice) finish() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	members, ok := p.nodes[p.next]
	tag := p.next
	p.nodes, p.next = nil, ""
	if !ok || members != nil {
		return ""
	}
	return strings.Clone(tag)
}

// proxyPaths counts registered SDK TCP connections in the current epoch.
// The number is still known when a dial could not be attributed to a leaf.
func (u *trackedUnderlay) proxyPaths() (state string, count int, tag string) {
	if u == nil {
		return "unknown", 0, ""
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed || u.epoch == nil || u.epoch.Err() != nil {
		return "unknown", 0, ""
	}
	state = "single"
	for conn := range u.connections {
		if conn.retired {
			continue
		}
		count++
		if count > 65535 {
			return "unknown", 0, ""
		}
		if conn.proxyTag == "" || state == "unknown" {
			state = "unknown"
			continue
		}
		if tag != "" && tag != conn.proxyTag {
			state = "multiple"
		}
		tag = conn.proxyTag
	}
	if count == 0 {
		return "idle", 0, ""
	}
	if state != "single" {
		return state, count, ""
	}
	return state, count, tag
}
