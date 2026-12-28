// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"errors"
	"strings"
)

// Default reports keep the existing 96-byte identifier limit. The embedded
// local route editor admits names up to 256 bytes. This marker is generated
// by the local engine, never inferred from the length of an untrusted name.
// It does not change peer names, hostnames or any authorization check.
type reportLabelLimit uint16

const localLabelLimit reportLabelLimit = 256

func (l *reportLabelLimit) UnmarshalJSON(value []byte) error {
	if string(value) != "256" {
		return errors.New("invalid report label limit")
	}
	*l = localLabelLimit
	return nil
}

func (l reportLabelLimit) bytes() int {
	if l == localLabelLimit {
		return int(localLabelLimit)
	}
	return 96
}

func (l reportLabelLimit) label(raw string) (string, bool) {
	value, changed := reportText(raw, l.bytes())
	if changed {
		return "", false
	}
	return value, true
}

func (o *Outbound) labelLimit() reportLabelLimit {
	if o != nil && o.options.LocalNamespace != "" && o.options.ManagedNamespace == "" {
		return localLabelLimit
	}
	return 0
}

// This observation belongs to one report, not to the fallback header.
// Counts represent live tracked TCP dials; they do not prove the success of
// an application handshake or describe each peer's P2P / relay path.
type reportTCPPath struct {
	State string `json:"state"`
	Count int    `json:"count"`
	Proxy string `json:"proxy"`
}

func (p *reportTCPPath) valid(h connectionHeader) bool {
	if p == nil {
		return true
	}
	if h.Mode != "vless" || !h.Active || h.ConnectionUnknown || p.Count < 0 || p.Count > 65535 {
		return false
	}
	if p.State == "single" {
		_, ok := h.LabelLimit.label(p.Proxy)
		return p.Count > 0 && ok && strings.TrimSpace(p.Proxy) != ""
	}
	if p.Proxy != "" {
		return false
	}
	switch p.State {
	case "idle":
		return p.Count == 0
	case "multiple":
		return p.Count >= 2
	case "unknown":
		return true
	}
	return false
}

func (o *Outbound) reportTCP(h connectionHeader) *reportTCPPath {
	if h.Mode != "vless" || !h.Active || h.ConnectionUnknown {
		return nil
	}
	o.mu.RLock()
	underlay, closed := o.underlay, o.closed
	o.mu.RUnlock()
	if closed || underlay == nil {
		return nil
	}
	state, count, tag := underlay.proxyPaths()
	path := &reportTCPPath{State: state, Count: count}
	if state == "single" {
		path.Proxy, _ = h.LabelLimit.label(tag)
	}
	if !path.valid(h) {
		// Never publish a truncated name as a different, apparently valid leaf.
		return &reportTCPPath{State: "unknown"}
	}
	return path
}

func (r connectionReport) validFor(o *Outbound) bool {
	return (r.LabelLimit == 0 || r.LabelLimit == o.labelLimit()) && validConnectionReport(r)
}

func (d *Deferred) livePathOwner(o *Outbound, epoch uint64) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if o == nil || d.current != o || d.ctx == nil || d.ctx.Err() != nil || epoch != d.reportEpoch || d.reportUpdates != 0 {
		return false
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	return !o.closed
}
