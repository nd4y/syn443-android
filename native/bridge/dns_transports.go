package bridge

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/quic"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
	netbird "io.syn443/engine-netbird"
)

func registerRemoteDNS(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.RemoteDNSServerOptions](registry, C.DNSTypeUDP, ownedRemote(transport.NewUDP))
	dns.RegisterTransport[option.RemoteDNSServerOptions](registry, C.DNSTypeTCP, ownedRemote(transport.NewTCP))
	dns.RegisterTransport[option.RemoteTLSDNSServerOptions](registry, C.DNSTypeTLS, ownedRemote(transport.NewTLS))
	dns.RegisterTransport[option.RemoteHTTPSDNSServerOptions](registry, C.DNSTypeHTTPS, ownedRemote(transport.NewHTTPS))
	dns.RegisterTransport[option.RemoteTLSDNSServerOptions](registry, C.DNSTypeQUIC, ownedRemote(quic.NewQUIC))
	dns.RegisterTransport[option.RemoteHTTPSDNSServerOptions](registry, C.DNSTypeHTTP3, ownedRemote(quic.NewHTTP3))
}

type remoteOptions interface {
	option.RemoteDNSServerOptions | option.RemoteTLSDNSServerOptions | option.RemoteHTTPSDNSServerOptions
}

// Preserve the registered option types and the original constructor of
// each protocol. Only a numeric resolver behind one proven managed peer
// may share the peer's routing assignments.
func ownedRemote[T remoteOptions](makeTransport dns.TransportConstructorFunc[T]) dns.TransportConstructorFunc[T] {
	return func(ctx context.Context, logger log.ContextLogger, tag string, options T) (adapter.DNSTransport, error) {
		var server option.RemoteDNSServerOptions
		switch v := any(options).(type) {
		case option.RemoteDNSServerOptions:
			server = v
		case option.RemoteTLSDNSServerOptions:
			server = v.RemoteDNSServerOptions
		case option.RemoteHTTPSDNSServerOptions:
			server = v.RemoteDNSServerOptions
		}
		owner := managedDNSOwner(ctx, server.Detour, server.Server)
		if owner != "" {
			// A proven userspace overlay cannot report a physical path
			// MTU. Only DoQ and HTTP/3 read this constructor setting.
			ctx = quic.WithMinimumDatagrams(ctx)
		}
		transport, err := makeTransport(ctx, logger, tag, options)
		if err != nil {
			return nil, err
		}
		if owner == "" {
			return transport, nil
		}
		wrapped, err := netbird.BindRemoteDNS(service.FromContext[adapter.OutboundManager](ctx), owner, transport)
		if err != nil {
			_ = transport.Close()
			return nil, err
		}
		return wrapped, nil
	}
}
