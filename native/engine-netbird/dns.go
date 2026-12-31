package netbird

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"
)

type DNSOptions struct {
	Outbound string `json:"outbound"`
}

func RegisterDNSTransport(registry *dns.TransportRegistry) {
	dns.RegisterTransport[DNSOptions](registry, Type, newDNSTransport)
}

type dnsTransport struct {
	dns.TransportAdapter
	manager     adapter.OutboundManager
	outboundTag string
	peer        interface{ getClient() (peerClient, error) }
}

func newDNSTransport(ctx context.Context, _ log.ContextLogger, tag string, options DNSOptions) (adapter.DNSTransport, error) {
	if options.Outbound == "" {
		return nil, errors.New("netbird DNS requires an outbound reference")
	}
	manager := service.FromContext[adapter.OutboundManager](ctx)
	if manager == nil {
		return nil, errors.New("netbird DNS outbound manager is unavailable")
	}
	return &dnsTransport{
		TransportAdapter: dns.NewTransportAdapter(Type, tag, nil),
		manager:          manager,
		outboundTag:      options.Outbound,
	}, nil
}

func (t *dnsTransport) Start(stage adapter.StartStage) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	outbound, ok := t.manager.Outbound(t.outboundTag)
	if !ok {
		return errors.New("netbird DNS outbound not found")
	}
	t.peer, ok = outbound.(interface{ getClient() (peerClient, error) })
	if !ok {
		return errors.New("netbird DNS reference must point to a netbird outbound")
	}
	return nil
}

// The peer map can change independently of the physical network and TTL.
// Never reuse another resolver's cached answer, including in Lookup.
func (*dnsTransport) RequiresLiveDNS() bool { return true }

// The state belongs to a single managed owner, shared by its DNS aliases.
// Local imports retain the resolver behavior of the imported configuration.
func (t *dnsTransport) assignments() *managedNames {
	peer, ok := t.peer.(*Deferred)
	if !ok || peer.options.ManagedNamespace == "" || peer.options.LocalNamespace != "" {
		return nil
	}
	return &peer.assigned
}

func (t *dnsTransport) Close() error { t.Reset(); return nil }
func (t *dnsTransport) Reset() {
	if table := t.assignments(); table != nil {
		table.reset()
	}
}

func (t *dnsTransport) LookupAssignedDomain(ip netip.Addr) (string, bool) {
	if table := t.assignments(); table != nil {
		return table.lookup(ip, time.Now())
	}
	return "", true
}

var errAssignment = errors.New("managed DNS assignment unavailable")

func (t *dnsTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	if t.peer == nil {
		return nil, errors.New("netbird DNS is not initialized")
	}
	client, err := t.peer.getClient()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	table := t.assignments()
	if message == nil {
		return nil, errAssignment
	}
	if table == nil || !assignedAddressQuery(ctx, message) {
		return exchangeDNS(ctx, client, message)
	}
	return recordAssignedAnswer(ctx, table, client, message.Question[0], func() (*mDNS.Msg, error) { return exchangeDNS(ctx, client, message) })
}

func assignedAddressQuery(ctx context.Context, message *mDNS.Msg) bool {
	metadata := adapter.ContextFrom(ctx)
	if metadata == nil || metadata.InboundType != C.TypeTun || len(message.Question) != 1 || message.Response {
		return false
	}
	switch message.Question[0].Qtype {
	case mDNS.TypeA, mDNS.TypeAAAA:
		return true
	}
	return false
}

// A protocol such as DoH may use ID zero on the wire. Its transport owns
// transaction matching. We still require the exact original question and
// the same live peer generation on both sides of that exchange.
func recordAssignedAnswer(ctx context.Context, table *managedNames, client peerClient, question mDNS.Question, send func() (*mDNS.Msg, error)) (*mDNS.Msg, error) {
	if ctx.Err() != nil {
		return nil, errAssignment
	}
	source, ok := client.(interface{ DNSAssignment() assignmentGuard })
	if !ok {
		return nil, errAssignment
	}
	owner := source.DNSAssignment()
	pending, ok := table.begin(owner, question)
	if !ok {
		return nil, errAssignment
	}
	defer table.discard(pending)
	response, err := send()
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil || !table.commit(pending, response, time.Now()) {
		return nil, errAssignment
	}
	return response, nil
}

type dnsExchanger interface {
	ExchangeDNS(context.Context, []byte) ([]byte, error)
}

func exchangeDNS(ctx context.Context, client dnsExchanger, message *mDNS.Msg) (*mDNS.Msg, error) {
	if len(message.Question) != 1 || message.Response {
		return nil, errors.New("netbird DNS expects a single-question query")
	}
	wire, err := message.Pack()
	if err != nil {
		return nil, err
	}
	wire, err = client.ExchangeDNS(ctx, wire)
	if err != nil {
		return nil, err
	}
	var response mDNS.Msg
	if err := response.Unpack(wire); err != nil {
		return nil, fmt.Errorf("invalid netbird DNS response: %w", err)
	}
	if response.Id != message.Id || !response.Response || len(response.Question) != 1 || response.Question[0] != message.Question[0] {
		return nil, errors.New("netbird DNS response does not match query")
	}
	return &response, nil
}
