// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"context"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sagernet/sing-box/option"
	netbird "io.syn443/engine-netbird"
)

type managedDNSOwnersKey struct{}

type managedDNSOwners struct {
	done <-chan struct{}
	tags map[string]string
}

func withManagedDNSOwners(ctx context.Context, nodes []option.Outbound) context.Context {
	// Always shadow any parent runtime, even when this graph has no managed peer.
	// Keep only the resolved tags, never the outbound options or credentials.
	return context.WithValue(ctx, managedDNSOwnersKey{}, managedDNSOwners{
		done: ctx.Done(),
		tags: managedDNSOwnerTags(nodes),
	})
}

func managedDNSOwner(ctx context.Context, detour string, server string) string {
	if ctx == nil || ctx.Err() != nil || detour == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(server); err != nil || addr.Zone() != "" {
		return ""
	}
	owners, _ := ctx.Value(managedDNSOwnersKey{}).(managedDNSOwners)
	select {
	case <-owners.done: // A detached child cannot revive a stopped runtime.
		return ""
	default:
		return owners.tags[detour]
	}
}

// Static issuance and Android reject blank tags before handing over a
// managed peer. Match both Unicode spaces and the JVM separator controls,
// without changing any byte of a valid tag.
func validManagedDNSTag(tag string) bool {
	return len(tag) <= 256 && utf8.ValidString(tag) && strings.TrimFunc(tag, func(r rune) bool {
		return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f
	}) != ""
}

func managedDNSOwnerTags(nodes []option.Outbound) map[string]string {
	// EngineConfig permits one peer, 64 outbounds and 256 UTF-8 bytes per tag.
	if len(nodes) == 0 || len(nodes) > 64 {
		return nil
	}
	var peer string
	seen := make(map[string]bool, len(nodes))
	groups := make(map[string][]string)
	for _, node := range nodes {
		if !validManagedDNSTag(node.Tag) || seen[node.Tag] {
			return nil
		}
		seen[node.Tag] = true
		var members []string
		var selected string
		switch node.Type {
		case "netbird":
			opts, _ := node.Options.(*netbird.OutboundOptions)
			if peer != "" || opts == nil || opts.LocalNamespace != "" || !managedOverlayNamespace(opts.ManagedNamespace) {
				return nil
			}
			peer = node.Tag
			continue
		case "selector":
			opts, _ := node.Options.(*option.SelectorOutboundOptions)
			if opts == nil {
				continue
			}
			members, selected = opts.Outbounds, opts.Default
		case "urltest":
			opts, _ := node.Options.(*option.URLTestOutboundOptions)
			if opts == nil {
				continue
			}
			members = opts.Outbounds
		default:
			continue
		}
		if len(members) == 0 || len(members) > len(nodes) {
			continue
		}
		distinct := make(map[string]bool, len(members))
		for _, member := range members {
			distinct[member] = true
		}
		if len(distinct) == len(members) && (selected == "" || distinct[selected]) {
			groups[node.Tag] = members
		}
	}
	if peer == "" {
		return nil
	}
	// As in TransportPaths, every branch must qualify, independent of the
	// current selection. Each round adds exactly one level. A cycle or an
	// unknown member can never be resolved, even alongside a valid branch.
	tags := map[string]string{peer: peer}
	for depth := 1; depth <= 16; depth++ {
		var next []string
	groupsAtDepth:
		for tag, members := range groups {
			for _, member := range members {
				if tags[member] != peer {
					continue groupsAtDepth
				}
			}
			next = append(next, tag)
		}
		if len(next) == 0 {
			break
		}
		for _, tag := range next {
			tags[tag] = peer
			delete(groups, tag)
		}
	}
	return tags
}
