// SPDX-License-Identifier: GPL-3.0-or-later
// Compiled only as a test overlay on the pinned SDK's stdnet package.
package stdnet

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	"github.com/netbirdio/netbird/client/iface/netstack"
	"github.com/netbirdio/netbird/client/underlay"
)

type discoveryBlockedDialer struct{}

func (discoveryBlockedDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, underlay.ErrDirectBlocked
}

// Linux ICE uses NewNet, Android uses NewNetWithDiscover. Both must honor
// the same physical interface source only during a direct lease.
func TestEmbeddedInterfaceDiscovery(t *testing.T) {
	t.Setenv(netstack.EnvUseNetstackMode, "true")
	for _, factory := range []struct {
		name  string
		build func(context.Context, *WGDetector) *Net
	}{
		{"NewNet", func(ctx context.Context, detector *WGDetector) *Net {
			return NewNet(ctx, nil, detector)
		}},
		{"NewNetWithDiscover", func(ctx context.Context, detector *WGDetector) *Net {
			return NewNetWithDiscover(ctx, nil, nil, detector)
		}},
	} {
		t.Run(factory.name, func(t *testing.T) {
			for _, mode := range []string{"direct", "callback_error", "strict", "no_callback"} {
				t.Run(mode, func(t *testing.T) {
					checkEmbeddedDiscovery(t, factory.build, mode)
				})
			}
		})
	}
}

func checkEmbeddedDiscovery(t *testing.T, build func(context.Context, *WGDetector) *Net, mode string) {
	t.Helper()
	if physicalInterfaceDiscoverer() != nil || underlay.DirectEnabled() {
		t.Fatal("previous discovery lease was not cleared")
	}
	// A nil detector probes the host through wgctrl even for synthetic names.
	detector := NewWGDetector("")
	detector.probe = func(string) bool { return false }
	var calls atomic.Int32
	unavailable := errors.New("fixture link unavailable")
	if mode != "no_callback" {
		SetPhysicalInterfaceDiscoverer(func() (string, error) {
			calls.Add(1)
			if mode == "callback_error" {
				return "", unavailable
			}
			// Same single-link encoding as TunnelService.physicalInterfaces.
			return "fixture0 7 1450 true true false false true|203.0.113.2/28", nil
		})
		t.Cleanup(func() {
			SetPhysicalInterfaceDiscoverer(nil)
			if physicalInterfaceDiscoverer() != nil {
				t.Error("physical interface callback survived cleanup")
			}
		})
	}

	var release func()
	var err error
	if mode == "strict" {
		release, err = underlay.Acquire(discoveryBlockedDialer{})
	} else {
		release, err = underlay.AcquireDirect(func(context.Context, string) ([]net.IPAddr, error) {
			return nil, net.ErrClosed
		})
	}
	if err != nil {
		t.Fatal("could not acquire discovery lease")
	}
	t.Cleanup(release)
	if underlay.DirectEnabled() != (mode != "strict") || underlay.Enabled() != (mode == "strict") {
		t.Fatal("wrong underlay lease mode")
	}

	n := build(t.Context(), detector)
	if mode == "strict" || mode == "no_callback" {
		// Check the selected source without invoking host discovery.
		if _, ok := n.iFaceDiscover.(pionDiscover); !ok || calls.Load() != 0 {
			t.Fatal("default discovery unexpectedly selected a physical callback")
		}
	} else {
		// Guard before Interfaces so a regression cannot enumerate host links.
		mobile, ok := n.iFaceDiscover.(*mobileIFaceDiscover)
		if !ok || mobile == nil {
			t.Fatal("direct lease ignored the embedded source")
		}
		if _, ok := mobile.externalDiscover.(embeddedDiscover); !ok {
			t.Fatal("direct lease selected another interface source")
		}
		links, err := n.Interfaces()
		if calls.Load() != 1 {
			t.Fatal("unexpected physical discovery count")
		}
		if mode == "callback_error" {
			if !errors.Is(err, unavailable) || len(links) != 0 {
				t.Fatal("discovery error was lost or another source returned interfaces")
			}
		} else {
			if err != nil || len(links) != 1 || links[0] == nil {
				t.Fatal("expected a single physical interface")
			}
			link := links[0]
			if link.Name != "fixture0" || link.Index != 7 || link.MTU != 1450 ||
				link.Flags != net.FlagUp|net.FlagBroadcast|net.FlagMulticast {
				t.Fatal("wrong physical link metadata")
			}
			addrs, err := link.Addrs()
			if err != nil || len(addrs) != 1 || addrs[0].String() != "203.0.113.2/28" {
				t.Fatal("wrong selected host address or prefix")
			}
		}
	}

	// Release keeps the underlay fail-closed. A new factory must ignore the
	// still-installed callback until a new direct lease is acquired.
	before := calls.Load()
	release()
	next := build(t.Context(), detector)
	if _, ok := next.iFaceDiscover.(pionDiscover); !ok || calls.Load() != before ||
		underlay.DirectEnabled() || !underlay.Enabled() {
		t.Fatal("released lease retained physical discovery")
	}
}
