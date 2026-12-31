// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

// The real constructors run without opening a network connection. Their
// dialers must not consult a live peer until the transport is started.
func TestManagedDNSRemoteRegistryAcrossProtocols(t *testing.T) {
	registry := dns.NewTransportRegistry()
	registerRemoteDNS(registry)
	ctx := service.ContextWithDefaultRegistry(t.Context())
	service.MustRegister[adapter.OutboundManager](ctx, struct{ adapter.OutboundManager }{})
	ctx = withManagedDNSOwners(ctx, []option.Outbound{
		dnsOwnerPeer("Mesh"),
		dnsOwnerSelector("outer", "inner", "inner", "Mesh"),
		dnsOwnerSelector("inner", "Mesh", "Mesh"),
		dnsOwnerSelector("mixed", "Mesh", "Mesh", "direct"),
		{Type: "direct", Tag: "direct"},
	})
	logger := log.NewNOPFactory().Logger()
	for _, protocol := range []string{C.DNSTypeUDP, C.DNSTypeTCP, C.DNSTypeTLS, C.DNSTypeHTTPS, C.DNSTypeQUIC, C.DNSTypeHTTP3} {
		t.Run(protocol, func(t *testing.T) {
			for _, detour := range []string{"Mesh", "outer", "mixed", "direct"} {
				opts, ok := registry.CreateOptions(protocol)
				if !ok {
					t.Fatal("unregistered remote DNS protocol")
				}
				var o *option.RemoteDNSServerOptions
				switch v := opts.(type) {
				case *option.RemoteDNSServerOptions:
					o = v
				case *option.RemoteTLSDNSServerOptions:
					o = &v.RemoteDNSServerOptions
					v.TLS = &option.OutboundTLSOptions{Enabled: true, ServerName: "resolver.example.invalid"}
				case *option.RemoteHTTPSDNSServerOptions:
					o = &v.RemoteDNSServerOptions
					v.TLS = &option.OutboundTLSOptions{Enabled: true, ServerName: "resolver.example.invalid"}
				default:
					t.Fatal("remote DNS options changed")
				}
				o.Server = "192.0.2.53"
				o.Detour = detour
				resolver, err := registry.CreateDNSTransport(ctx, logger, "service", protocol, opts)
				if err != nil {
					t.Fatalf("creating %s via %s: %v", protocol, detour, err)
				}
				_, legacy := resolver.(adapter.LegacyDNSTransport)
				live, tracked := resolver.(interface {
					RequiresLiveDNS() bool
					LookupAssignedDomain(netip.Addr) (string, bool)
				})
				want := detour == "Mesh" || detour == "outer"
				if tracked != want || !legacy || resolver.Type() != protocol || resolver.Tag() != "service" || tracked && !live.RequiresLiveDNS() {
					t.Fatalf("transport or route scope changed for %s via %s", protocol, detour)
				}
				if err = resolver.Close(); err != nil {
					t.Fatalf("close %s: %v", protocol, err)
				}
			}
		})
	}
}
