// SPDX-License-Identifier: GPL-3.0-or-later
package netbird

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type fakeOwner struct{ retired atomic.Bool }

func (o *fakeOwner) Current() bool { return !o.retired.Load() }

func assignmentQuestion(name string) dns.Question {
	return dns.Question{Name: name, Qclass: dns.ClassINET, Qtype: dns.TypeA}
}

func assignmentIP(last byte) netip.Addr {
	return netip.AddrFrom4([4]byte{192, 0, 2, last})
}

func assignmentRecord(q dns.Question, ip netip.Addr) dns.RR {
	h := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 5}
	if q.Qtype == dns.TypeAAAA {
		return &dns.AAAA{Hdr: h, AAAA: net.IP(ip.AsSlice())}
	}
	return &dns.A{Hdr: h, A: net.IP(ip.AsSlice())}
}

// Zero denotes a successful response with no records, including for AAAA.
func assignmentReply(question dns.Question, last byte) *dns.Msg {
	reply := new(dns.Msg).SetReply(&dns.Msg{Question: []dns.Question{question}})
	if last != 0 {
		reply.Answer = []dns.RR{assignmentRecord(question, assignmentIP(last))}
	}
	return reply
}

func beginAssignment(t *testing.T, m *managedNames, owner *fakeOwner, question dns.Question) managedQuery {
	t.Helper()
	query, ok := m.begin(owner, question)
	if !ok {
		t.Fatal("current owner could not start a query")
	}
	return query
}

func acceptAssignment(t *testing.T, m *managedNames, owner *fakeOwner, question dns.Question, last byte, now time.Time) {
	t.Helper()
	if !m.commit(beginAssignment(t, m, owner, question), assignmentReply(question, last), now) {
		t.Fatal("current assignment response rejected")
	}
}

func expectAssignment(t *testing.T, m *managedNames, last byte, now time.Time, name string, allowed bool) {
	t.Helper()
	if got, ok := m.lookup(assignmentIP(last), now); got != name || ok != allowed {
		t.Fatal("incorrect assignment or numeric address permission")
	}
}

func TestManagedNamesHonorsExactTTLAndUnknownAddresses(t *testing.T) {
	var m managedNames
	now := time.Unix(1_700_000_000, 0)
	question := assignmentQuestion("FiLeS.MeSh.Invalid.")
	expectAssignment(t, &m, 8, now, "", true)
	acceptAssignment(t, &m, new(fakeOwner), question, 8, now)
	expectAssignment(t, &m, 8, now, "files.mesh.invalid", true)
	until := now.Add(5 * time.Second)
	expectAssignment(t, &m, 8, until.Add(-time.Nanosecond), "files.mesh.invalid", true)
	expectAssignment(t, &m, 8, until, "", false)
	expectAssignment(t, &m, 8, until.Add(time.Second), "", false)
	expectAssignment(t, &m, 9, until.Add(time.Second), "", true)
}

func TestManagedNamesReplacesAnswersAndSeparatesFamilies(t *testing.T) {
	var m managedNames
	owner := new(fakeOwner)
	now := time.Unix(1_700_000_000, 0)
	question := assignmentQuestion("files.mesh.invalid.")
	acceptAssignment(t, &m, owner, question, 8, now)
	acceptAssignment(t, &m, owner, assignmentQuestion("FILES.mesh.invalid."), 9, now)
	expectAssignment(t, &m, 8, now, "", false)
	expectAssignment(t, &m, 9, now, "files.mesh.invalid", true)
	v6 := question
	v6.Qtype = dns.TypeAAAA
	acceptAssignment(t, &m, owner, v6, 0, now)
	expectAssignment(t, &m, 9, now, "files.mesh.invalid", true)
	acceptAssignment(t, &m, owner, question, 0, now)
	expectAssignment(t, &m, 9, now, "", false)
	expectAssignment(t, &m, 8, now, "", false)
}

func TestManagedNamesRejectsStaleOwnerAndResponses(t *testing.T) {
	var m managedNames
	owner := new(fakeOwner)
	now := time.Unix(1_700_000_000, 0)
	question := assignmentQuestion("files.mesh.invalid.")
	older := beginAssignment(t, &m, owner, question)
	newer := beginAssignment(t, &m, owner, question)
	if !m.commit(newer, assignmentReply(question, 9), now) {
		t.Fatal("newer response rejected")
	}
	if m.commit(older, assignmentReply(question, 8), now) || m.commit(newer, assignmentReply(question, 9), now) {
		t.Fatal("stale or replayed response accepted")
	}
	expectAssignment(t, &m, 9, now, "files.mesh.invalid", true)
	late := beginAssignment(t, &m, owner, question)
	owner.retired.Store(true)
	expectAssignment(t, &m, 9, now, "", false)
	if m.commit(late, assignmentReply(question, 9), now) {
		t.Fatal("retired owner renewed an address")
	}
	acceptAssignment(t, &m, new(fakeOwner), question, 10, now)
	expectAssignment(t, &m, 9, now, "", false)
	expectAssignment(t, &m, 10, now, "files.mesh.invalid", true)
}

func TestManagedNamesResetRequiresFreshAnswer(t *testing.T) {
	var m managedNames
	owner := new(fakeOwner)
	now := time.Unix(1_700_000_000, 0)
	question := assignmentQuestion("files.mesh.invalid.")
	acceptAssignment(t, &m, owner, question, 8, now)
	pending := beginAssignment(t, &m, owner, question)
	m.reset()
	expectAssignment(t, &m, 8, now, "", false)
	expectAssignment(t, &m, 9, now, "", true)
	if m.commit(pending, assignmentReply(question, 8), now) {
		t.Fatal("pre-reset answer revived the old address")
	}
	fresh := beginAssignment(t, &m, owner, question)
	expectAssignment(t, &m, 8, now, "", false)
	if !m.commit(fresh, assignmentReply(question, 8), now) {
		t.Fatal("fresh answer could not restore the address")
	}
	expectAssignment(t, &m, 8, now, "files.mesh.invalid", true)
}

func TestManagedNamesRejectsConflictingLiveAssignments(t *testing.T) {
	var m managedNames
	owner := new(fakeOwner)
	now := time.Unix(1_700_000_000, 0)
	files := assignmentQuestion("files.mesh.invalid.")
	mail := assignmentQuestion("mail.mesh.invalid.")
	acceptAssignment(t, &m, owner, files, 8, now)
	if m.commit(beginAssignment(t, &m, owner, mail), assignmentReply(mail, 8), now) {
		t.Fatal("another name claimed a live assignment")
	}
	expectAssignment(t, &m, 8, now, "files.mesh.invalid", true)
	acceptAssignment(t, &m, owner, mail, 9, now)
	expectAssignment(t, &m, 8, now, "files.mesh.invalid", true)
	expectAssignment(t, &m, 9, now, "mail.mesh.invalid", true)
}

func TestManagedNamesConcurrentQueriesAndReset(t *testing.T) {
	var m managedNames
	owner := new(fakeOwner)
	now := time.Unix(1_700_000_000, 0)
	files := assignmentQuestion("files.mesh.invalid.")
	mail := assignmentQuestion("mail.mesh.invalid.")
	for range 24 {
		// Different names can complete out of issue order.
		a := beginAssignment(t, &m, owner, files)
		b := beginAssignment(t, &m, owner, mail)
		if !m.commit(b, assignmentReply(mail, 9), now) || !m.commit(a, assignmentReply(files, 8), now) {
			t.Fatal("unrelated names invalidated one another")
		}
		expectAssignment(t, &m, 8, now, "files.mesh.invalid", true)
		expectAssignment(t, &m, 9, now, "mail.mesh.invalid", true)

		refresh := beginAssignment(t, &m, owner, files)
		start := make(chan struct{})
		var workers sync.WaitGroup
		workers.Go(func() {
			<-start
			m.commit(refresh, assignmentReply(files, 8), now)
		})
		workers.Go(func() {
			<-start
			m.reset()
		})
		workers.Go(func() {
			<-start
			for range 16 {
				name, allowed := m.lookup(assignmentIP(8), now)
				if (allowed && name != "files.mesh.invalid") || (!allowed && name != "") {
					t.Error("lookup exposed an unprotected or inconsistent address during reset")
					return
				}
			}
		})
		close(start)
		workers.Wait()
		// A refresh either preceded reset or was stale. Neither can survive.
		expectAssignment(t, &m, 8, now, "", false)
		expectAssignment(t, &m, 9, now, "", false)
	}
}

func TestManagedNamesBoundsCanonicalChainLifetime(t *testing.T) {
	var m managedNames
	owner := new(fakeOwner)
	now := time.Unix(1_700_000_000, 0)
	q := assignmentQuestion("Files.mesh.invalid.")
	alias := func(name, target string, ttl uint32) *dns.CNAME {
		return &dns.CNAME{
			Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl},
			Target: target,
		}
	}
	const middle, leaf = "middle.mesh.invalid.", "leaf.mesh.invalid."
	// The shortest link controls the lifetime even when records arrive out of order.
	valid := assignmentReply(q, 0)
	valid.Answer = []dns.RR{
		assignmentRecord(assignmentQuestion(leaf), assignmentIP(8)),
		alias(middle, "LEAF.mesh.invalid.", 2),
		alias(q.Name, middle, 4),
	}
	if !m.commit(beginAssignment(t, &m, owner, q), valid, now) {
		t.Fatal("complete canonical chain rejected")
	}
	expectAssignment(t, &m, 8, now, "files.mesh.invalid", true)
	for i, records := range [][]dns.RR{
		{alias(q.Name, middle, 4), alias(middle, q.Name, 2)},
		{alias(q.Name, middle, 4), assignmentRecord(assignmentQuestion(leaf), assignmentIP(9))},
		{alias(q.Name, middle, 4), assignmentRecord(assignmentQuestion(middle), assignmentIP(8)),
			assignmentRecord(assignmentQuestion(leaf), assignmentIP(9))},
		{alias(q.Name, middle, 4), alias(q.Name, leaf, 2), assignmentRecord(assignmentQuestion(leaf), assignmentIP(9))},
	} {
		bad := assignmentReply(q, 0)
		bad.Answer = records
		if m.commit(beginAssignment(t, &m, owner, q), bad, now) {
			t.Fatalf("accepted malformed canonical chain %d", i)
		}
		expectAssignment(t, &m, 8, now, "files.mesh.invalid", true)
		expectAssignment(t, &m, 9, now, "", true)
	}
	until := now.Add(2 * time.Second)
	expectAssignment(t, &m, 8, until.Add(-time.Nanosecond), "files.mesh.invalid", true)
	expectAssignment(t, &m, 8, until, "", false)
}

func TestManagedNamesEnforcesQueryAndAddressLimits(t *testing.T) {
	var m managedNames
	owner := new(fakeOwner)
	now := time.Unix(1_700_000_000, 0)
	q := assignmentQuestion("files.mesh.invalid.")
	var pending [128]managedQuery
	for i := range pending {
		pending[i] = beginAssignment(t, &m, owner, q)
	}
	if _, ok := m.begin(owner, q); ok {
		t.Fatal("pending query limit exceeded")
	}
	m.discard(pending[1])
	if m.commit(pending[1], assignmentReply(q, 9), now) {
		t.Fatal("discarded query retained authority")
	}
	beginAssignment(t, &m, owner, q)
	if _, ok := m.begin(owner, q); ok {
		t.Fatal("discard freed more than one query slot")
	}
	if !m.commit(pending[0], assignmentReply(q, 8), now) {
		t.Fatal("oldest pending query was displaced")
	}
	m.reset()
	acceptAssignment(t, &m, owner, q, 8, now)

	// Keep the first address live and fill the remaining slots with distinct
	// synthetic answers. No batch exceeds the wire limit.
	next := netip.MustParseAddr("2001:db8:1::1")
	for used := 1; used < 2048; {
		batch := assignmentQuestion(fmt.Sprintf("batch%d.mesh.invalid.", used))
		batch.Qtype = dns.TypeAAAA
		reply := assignmentReply(batch, 0)
		for range min(64, 2048-used) {
			reply.Answer = append(reply.Answer, assignmentRecord(batch, next))
			next = next.Next()
			used++
		}
		if !m.commit(beginAssignment(t, &m, owner, batch), reply, now) {
			t.Fatal("address table filled early")
		}
	}
	for _, live := range []bool{true, false} {
		if !live {
			m.reset()
		}
		if m.commit(beginAssignment(t, &m, owner, q), assignmentReply(q, 9), now) {
			t.Fatal("additional address displaced a protected slot")
		}
		expectAssignment(t, &m, 9, now, "", true)
		if live {
			expectAssignment(t, &m, 8, now, "files.mesh.invalid", true)
		} else {
			expectAssignment(t, &m, 8, now, "", false)
		}
	}
	acceptAssignment(t, &m, owner, q, 8, now)
	expectAssignment(t, &m, 8, now, "files.mesh.invalid", true)
}

func TestManagedNamesValidatesReplyAndSeparatesFamilies(t *testing.T) {
	var m managedNames
	owner := new(fakeOwner)
	now := time.Unix(1_700_000_000, 0)
	a := assignmentQuestion("files.mesh.invalid.")
	aaaa := a
	aaaa.Qtype = dns.TypeAAAA
	ip6 := netip.MustParseAddr("2001:db8::8")
	both := func() {
		t.Helper()
		expectAssignment(t, &m, 8, now, "files.mesh.invalid", true)
		if name, ok := m.lookup(ip6, now); name != "files.mesh.invalid" || !ok {
			t.Fatal("missing independent IPv6 assignment")
		}
	}
	older := beginAssignment(t, &m, owner, aaaa)
	acceptAssignment(t, &m, owner, a, 8, now)
	v6 := assignmentReply(aaaa, 0)
	v6.Answer = []dns.RR{assignmentRecord(aaaa, ip6)}
	if !m.commit(older, v6, now) {
		t.Fatal("newer A query suppressed a valid AAAA answer")
	}
	both()
	for i, invalidate := range []func(*dns.Msg){
		func(r *dns.Msg) { r.Response = false },
		func(r *dns.Msg) { r.Truncated = true },
		func(r *dns.Msg) { r.Opcode = dns.OpcodeUpdate },
		func(r *dns.Msg) { r.Question = nil },
		func(r *dns.Msg) { r.Question = append(r.Question, a) },
		func(r *dns.Msg) { r.Question[0].Name = "other.mesh.invalid." },
		func(r *dns.Msg) { r.Question[0].Qtype = dns.TypeAAAA },
		func(r *dns.Msg) { r.Rcode = dns.RcodeNameError },
		func(r *dns.Msg) { r.Answer[0].Header().Ttl = 0 },
		func(r *dns.Msg) { r.Answer[0].Header().Class = dns.ClassANY },
		func(r *dns.Msg) { r.Answer[0].Header().Rrtype = dns.TypeAAAA },
		func(r *dns.Msg) { r.Answer[0] = assignmentRecord(aaaa, ip6) },
		func(r *dns.Msg) { r.Extra = []dns.RR{assignmentRecord(a, assignmentIP(10))} },
		func(r *dns.Msg) {
			for range 64 {
				r.Answer = append(r.Answer, r.Answer[0])
			}
		},
	} {
		bad := assignmentReply(a, 9)
		invalidate(bad)
		if m.commit(beginAssignment(t, &m, owner, a), bad, now) {
			t.Fatalf("accepted invalid DNS response %d", i)
		}
		both()
		expectAssignment(t, &m, 9, now, "", true)
		expectAssignment(t, &m, 10, now, "", true)
	}
	mapped := assignmentReply(aaaa, 0)
	mapped.Answer = []dns.RR{assignmentRecord(aaaa, netip.MustParseAddr("::ffff:192.0.2.9"))}
	if m.commit(beginAssignment(t, &m, owner, aaaa), mapped, now) {
		t.Fatal("accepted IPv4-mapped AAAA data")
	}
	both()

	// NXDOMAIN is name-wide, so its ordering must include both families.
	late := beginAssignment(t, &m, owner, aaaa)
	acceptAssignment(t, &m, owner, a, 8, now)
	missing := assignmentReply(aaaa, 0)
	missing.Rcode = dns.RcodeNameError
	if m.commit(late, missing, now) {
		t.Fatal("older NXDOMAIN withdrew a newer address")
	}
	both()
	pending := beginAssignment(t, &m, owner, a)
	if !m.commit(beginAssignment(t, &m, owner, aaaa), missing, now) {
		t.Fatal("current NXDOMAIN was rejected")
	}
	if m.commit(pending, assignmentReply(a, 8), now) {
		t.Fatal("late A answer survived a current NXDOMAIN")
	}
	expectAssignment(t, &m, 8, now, "", false)
	if name, ok := m.lookup(ip6, now); name != "" || ok {
		t.Fatal("current NXDOMAIN did not withdraw IPv6")
	}
}
