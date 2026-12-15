package bridge

import (
	"context"
	"errors"
	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"sync/atomic"
)

// Android resolves on the currently selected physical Network, never the VPN
// default resolver or a DNS server saved from the previous Wi-Fi/LTE epoch.
func registerPhysicalDNS(registry *dns.TransportRegistry, resolver Protector) {
	dns.RegisterTransport[option.LocalDNSServerOptions](registry, "local",
		func(_ context.Context, _ log.ContextLogger, tag string, opts option.LocalDNSServerOptions) (adapter.DNSTransport, error) {
			if opts.Detour != "" || opts.BindInterface != "" || opts.PreferGo {
				return nil, errors.New("physical DNS does not support a detour, interface override or Go resolver")
			}
			return &physicalDNS{TransportAdapter: dns.NewTransportAdapterWithLocalOptions("local", tag, opts), resolver: resolver}, nil
		})
}

type physicalDNS struct {
	dns.TransportAdapter
	resolver Protector
	epoch    atomic.Uint64
}

func (d *physicalDNS) Start(adapter.StartStage) error { return nil }
func (d *physicalDNS) Close() error                   { return nil }
func (d *physicalDNS) Reset()                         { d.epoch.Add(1) }
func (d *physicalDNS) Exchange(ctx context.Context, query *mdns.Msg) (*mdns.Msg, error) {
	epoch := d.epoch.Load()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(query.Question) != 1 {
		return nil, errors.New("one DNS question is required")
	}
	raw, err := query.Pack()
	if err != nil {
		return nil, err
	}
	if len(raw) > 4096 {
		return nil, errors.New("DNS query exceeded bound")
	}
	answer, err := d.resolver.ExchangeDNS(raw)
	if err != nil {
		return nil, errors.New("physical DNS query failed")
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	response := new(mdns.Msg)
	if len(answer) > 65535 {
		return nil, errors.New("DNS answer exceeded bound")
	}
	if err = response.Unpack(answer); err != nil {
		return nil, err
	}
	if !response.Response || response.Id != query.Id || len(response.Question) != 1 || response.Question[0] != query.Question[0] {
		return nil, errors.New("DNS answer does not match query")
	}
	// Android already caches these answers for the selected physical
	// Network. A second cache attached to the persistent VPN would make
	// split-horizon answers survive a change of that Network. Preserve EDNS
	// flags, SOA minimums and DNSSEC original TTLs. Do not rewrite a signed
	// message. The router itself drops its cache on each network reset.
	if !signedDNSMessage(response) {
		for _, section := range [][]mdns.RR{response.Answer, response.Ns, response.Extra} {
			for _, rr := range section {
				if rr.Header().Rrtype != mdns.TypeOPT {
					rr.Header().Ttl = 0
				}
			}
		}
	}
	if d.epoch.Load() != epoch {
		return nil, errors.New("physical network changed during DNS query")
	}
	return response, nil
}

func signedDNSMessage(response *mdns.Msg) bool {
	for _, rr := range response.Extra {
		switch rr.Header().Rrtype {
		case mdns.TypeTSIG, mdns.TypeSIG:
			return true
		}
	}
	return false
}
