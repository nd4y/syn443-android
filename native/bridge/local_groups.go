// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"encoding/json"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/group"
)

// The controller already restores the local selection through JSON defaults.
// Keep the SDK's rule-set storage and lifecycle, but never let a stale native
// selection override that default or save local group choices alongside it.
type localSelectionCache struct{ adapter.CacheFile }

func (localSelectionCache) LoadSelected(string) string          { return "" }
func (localSelectionCache) StoreSelected(string, string) error  { return nil }
func (localSelectionCache) StoreGroupExpand(string, bool) error { return nil }

// Group indexes are positions in the original outbound array. Member indexes
// are positions in that group's own list. Tags remain inside this process.
type localGroupEntry struct {
	index   int32
	tag     string
	manual  bool
	members []string
}
type localGroupControl struct {
	entries        []localGroupEntry
	ready, retired bool // routeRunner.mu, shared with probe and selection ownership
}
type localGroupView struct {
	Index    int32 `json:"index"`
	Size     int   `json:"size"`
	Selected int   `json:"selected"`
	UDP      int   `json:"udp"`
	Manual   bool  `json:"manual"`
}

func localGroupCatalogue(nodes []probeOutbound) *localGroupControl {
	if len(nodes) > 64 {
		return nil
	}
	c := &localGroupControl{}
	for i, node := range nodes {
		if node.Kind != "selector" && node.Kind != "urltest" {
			continue
		}
		if node.Tag == "" || len(node.Members) == 0 || len(node.Members) > 64 {
			return nil
		}
		for j, member := range node.Members {
			if member == "" || slices.Contains(node.Members[:j], member) {
				return nil
			}
		}
		c.entries = append(c.entries, localGroupEntry{int32(i), node.Tag, node.Kind == "selector", slices.Clone(node.Members)})
	}
	if len(c.entries) == 0 {
		return nil
	}
	return c
}

// A lease transition permanently closes this local-only API. Neither an
// imported string field nor a later zero deadline can create a new owner.
func (e *Runtime) retireLocalGroups() {
	if e.routeGroups == nil && e.activity == nil {
		return
	}
	e.routes.mu.Lock()
	if e.routeGroups != nil {
		e.routeGroups.retired = true
	}
	if e.activity != nil {
		e.activity.retired = true
		e.activity.window.Store(nil)
	}
	e.routes.mu.Unlock()
}

func (e *Runtime) localGroupsLiveLocked() bool {
	state := e.platform.lease.state.Load()
	return e.routeGroups.ready && !e.routeGroups.retired && e.routes.ctx.Err() == nil &&
		state != nil && !state.expired && state.deadline == 0
}

// LocalGroups reports only bounded integers and a manual-selection flag.
// No observed member is represented by -1, including a URLTest still probing.
func (e *Runtime) LocalGroups() string {
	if e.routeGroups == nil {
		return "[]"
	}
	e.routes.mu.Lock()
	defer e.routes.mu.Unlock()
	if !e.localGroupsLiveLocked() {
		return "[]"
	}
	rows := make([]localGroupView, 0, len(e.routeGroups.entries))
	for _, entry := range e.routeGroups.entries {
		outbound, ok := e.routes.lookup(entry.tag)
		if !ok {
			return "[]"
		}
		row := localGroupView{Index: entry.index, Size: len(entry.members), Manual: entry.manual}
		switch selected := outbound.(type) {
		case *group.Selector:
			if !entry.manual || !slices.Equal(selected.All(), entry.members) {
				return "[]"
			}
			row.Selected = slices.Index(entry.members, selected.Now())
			row.UDP = row.Selected
		case *group.URLTest:
			if entry.manual || !slices.Equal(selected.All(), entry.members) {
				return "[]"
			}
			// A failed dial can retire a candidate before the next scan
			// publishes its winners. Report what a new connection can use.
			tcp, udp := selected.PassiveSelection()
			row.Selected = slices.Index(entry.members, tcp)
			row.UDP = slices.Index(entry.members, udp)
		default:
			return "[]"
		}
		rows = append(rows, row)
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		return "[]"
	}
	return string(encoded)
}

// SelectLocalGroup can only switch a pre-existing, manually controlled
// selector. URLTest keeps independent ownership of its TCP and UDP choices.
func (e *Runtime) SelectLocalGroup(index, member int32) bool {
	if e.routeGroups == nil || index < 0 || member < 0 {
		return false
	}
	e.routes.mu.Lock()
	defer e.routes.mu.Unlock()
	if !e.localGroupsLiveLocked() {
		return false
	}
	for _, entry := range e.routeGroups.entries {
		if !entry.manual || entry.index != index || int(member) >= len(entry.members) {
			continue
		}
		outbound, ok := e.routes.lookup(entry.tag)
		selector, isSelector := outbound.(*group.Selector)
		if !ok || !isSelector || !slices.Equal(selector.All(), entry.members) {
			return false
		}
		next := entry.members[member]
		if selector.Now() == next {
			return true
		}
		if !selector.SelectOutbound(next) || selector.Now() != next {
			return false
		}
		// A probe that spanned the switch cannot prove either path.
		e.routes.stopLocked()
		return true
	}
	return false
}
