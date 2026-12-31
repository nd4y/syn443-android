// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Only exact addresses already delivered by the managed resolver have
// meaning here. No subnet is inferred. Keep a negative entry after expiry:
// removing it would silently admit a direct fallback from an app's cache.
const (
	maxManagedAddresses = 2048
	maxManagedQueries   = 128
	maxManagedRecords   = 64
)

type assignmentGuard = interface{ Current() bool }

type managedNames struct {
	mu      sync.Mutex
	owner   assignmentGuard
	waiting map[*managedTicket]struct{}
	serial  uint64
	byIP    map[netip.Addr]managedAddress
}

type managedAddress struct {
	name            string
	observed, until time.Time
}
type managedTicket struct {
	question     dns.Question
	name         string
	serial       uint64
	newerSibling bool // protected by managedNames.mu
}
type managedQuery struct{ ticket *managedTicket }

func canonicalAssignedName(value string) string {
	if !dns.IsFqdn(value) || len(value) < 2 || len(value) > 254 {
		return ""
	}
	if _, ok := dns.IsDomainName(value); !ok {
		return ""
	}
	for _, c := range value {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return ""
		}
	}
	return strings.ToLower(strings.TrimSuffix(value, "."))
}

func (m *managedNames) clearLocked() {
	m.owner = nil
	clear(m.waiting)
	for ip := range m.byIP {
		m.byIP[ip] = managedAddress{}
	}
}
func (m *managedNames) reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clearLocked()
}

func (m *managedNames) begin(owner assignmentGuard, question dns.Question) (managedQuery, bool) {
	name := canonicalAssignedName(question.Name)
	if name == "" || question.Qclass != dns.ClassINET || (question.Qtype != dns.TypeA && question.Qtype != dns.TypeAAAA) || owner == nil {
		return managedQuery{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !owner.Current() {
		return managedQuery{}, false
	}
	if m.owner != owner {
		if m.owner != nil && m.owner.Current() {
			return managedQuery{}, false
		}
		m.clearLocked()
		m.owner = owner
	}
	if len(m.waiting) >= maxManagedQueries || m.serial == ^uint64(0) {
		return managedQuery{}, false
	}
	if m.waiting == nil {
		m.waiting = make(map[*managedTicket]struct{})
	}
	m.serial++
	ticket := &managedTicket{question: question, name: name, serial: m.serial}
	m.waiting[ticket] = struct{}{}
	return managedQuery{ticket}, true
}

func (m *managedNames) discard(q managedQuery) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.waiting, q.ticket)
}

// Only a complete reply for this exact question may replace an assignment.
// Follow a bounded CNAME chain from the question. An unrelated answer cannot
// claim an IP, and no link in the chain can extend an address lifetime.
func verifiedAddresses(question dns.Question, reply *dns.Msg) (map[netip.Addr]uint32, bool) {
	if reply == nil || !reply.Response || reply.Truncated || reply.Opcode != dns.OpcodeQuery ||
		len(reply.Question) != 1 || reply.Question[0] != question || len(reply.Answer) > maxManagedRecords {
		return nil, false
	}
	for _, extra := range reply.Extra {
		switch extra.(type) {
		case *dns.A, *dns.AAAA, *dns.SVCB, *dns.HTTPS:
			return nil, false
		}
	}
	if reply.Rcode != dns.RcodeSuccess {
		return nil, len(reply.Answer) == 0
	}
	name := canonicalAssignedName(question.Name)
	aliases := make(map[string]string)
	addrs := make(map[netip.Addr]uint32)
	canonical := ""
	ttl := ^uint32(0)
	for _, rr := range reply.Answer {
		if rr == nil {
			return nil, false
		}
		h := rr.Header()
		current := canonicalAssignedName(h.Name)
		if current == "" || h.Class != dns.ClassINET || h.Ttl == 0 {
			return nil, false
		}
		var ip netip.Addr
		switch record := rr.(type) {
		case *dns.CNAME:
			target := canonicalAssignedName(record.Target)
			if target == "" || aliases[current] != "" || h.Rrtype != dns.TypeCNAME || len(aliases) >= 16 {
				return nil, false
			}
			aliases[current] = target
			ttl = min(ttl, h.Ttl)
			continue
		case *dns.A:
			ip, _ = netip.AddrFromSlice(record.A.To4())
			if !ip.Is4() || h.Rrtype != dns.TypeA {
				return nil, false
			}
		case *dns.AAAA:
			ip, _ = netip.AddrFromSlice(record.AAAA)
			if !ip.Is6() || ip.Is4In6() || h.Rrtype != dns.TypeAAAA {
				return nil, false
			}
		default:
			return nil, false
		}
		if h.Rrtype != question.Qtype || !ip.IsGlobalUnicast() || canonical != "" && canonical != current {
			return nil, false
		}
		canonical = current
		if old, ok := addrs[ip]; !ok || h.Ttl < old {
			addrs[ip] = h.Ttl
		}
	}
	visited := make(map[string]bool)
	for len(aliases) > 0 {
		next, found := aliases[name]
		visited[name] = true
		if !found || visited[next] {
			return nil, false
		}
		delete(aliases, name)
		name = next
	}
	if canonical != "" && canonical != name {
		return nil, false
	}
	for ip, t := range addrs {
		addrs[ip] = min(ttl, t)
	}
	return addrs, true
}

func (m *managedNames) commit(q managedQuery, reply *dns.Msg, now time.Time) bool {
	request := q.ticket
	if request == nil {
		return false
	}
	addresses, valid := verifiedAddresses(request.question, reply)
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, present := m.waiting[request]; !present {
		return false
	}
	delete(m.waiting, request)
	if !valid || m.owner == nil || !m.owner.Current() {
		return false
	}
	// A transient failure cannot create a route or erase a valid reply.
	if reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
		return true
	}
	size := len(m.byIP)
	for ip := range addresses {
		old, known := m.byIP[ip]
		if !known {
			size++
		} else if old.name != "" && old.name != request.name && old.live(now) {
			return false
		}
	}
	if size > maxManagedAddresses {
		return false
	}
	// Commit in response order within a name and family. A later successful
	// refresh cancels older outstanding packets, but never a sibling AAAA query.
	allFamilies := reply.Rcode == dns.RcodeNameError
	if allFamilies && request.newerSibling {
		return false
	}
	for other := range m.waiting {
		if other.name != request.name || other.serial >= request.serial {
			continue
		}
		if allFamilies || other.question.Qtype == request.question.Qtype {
			delete(m.waiting, other)
		} else {
			// A late name error cannot withdraw the newer family's success.
			other.newerSibling = true
		}
	}
	if m.byIP == nil {
		m.byIP = make(map[netip.Addr]managedAddress)
	}
	for ip, old := range m.byIP {
		if old.name == request.name && (allFamilies || ip.Is4() == (request.question.Qtype == dns.TypeA)) {
			m.byIP[ip] = managedAddress{}
		}
	}
	for ip, ttl := range addresses {
		m.byIP[ip] = managedAddress{request.name, now, now.Add(time.Duration(ttl) * time.Second)}
	}
	return m.owner.Current()
}

func (a managedAddress) live(now time.Time) bool {
	// Check elapsed and wall time. Suspend can stop the monotonic clock.
	return a.name != "" && !now.Before(a.observed) && now.Before(a.until) &&
		!now.Round(0).Before(a.observed.Round(0)) && now.Round(0).Before(a.until.Round(0))
}

func (m *managedNames) lookup(ip netip.Addr, now time.Time) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ip = ip.Unmap()
	a, known := m.byIP[ip]
	if !known {
		return "", true
	}
	if !a.live(now) || m.owner == nil || !m.owner.Current() {
		m.byIP[ip] = managedAddress{}
		return "", false
	}
	return a.name, true
}
