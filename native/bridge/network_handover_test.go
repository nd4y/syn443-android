// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/control"
	netbird "io.syn443/engine-netbird"
)

type countingHandoverDNS struct {
	adapter.DNSRouter
	count int
}

func (d *countingHandoverDNS) ResetNetwork() {
	d.DNSRouter.ResetNetwork()
	d.count++
}

// Exercise the live platform callback, including a second change on the same
// interface. The SDK ignores updates for an index absent from the current list.
func TestRuntimeHandoverNotificationOrder(t *testing.T) {
	const fixture = `{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"out"}],"route":{"final":"out","auto_detect_interface":true},"dns":{"servers":[{"type":"local","tag":"physical"}],"final":"physical"}}`
	allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
	r, err := NewRuntime(fixture, "", 0, dnsProtector{exchange: func([]byte) ([]byte, error) {
		t.Error("unexpected DNS request")
		return nil, errPrivatePath
	}}, "first", 1, bootMillis()+60_000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if err = r.Start(); err != nil {
		t.Fatal(err)
	}
	dns := &countingHandoverDNS{DNSRouter: r.dnsRouter}
	r.dnsRouter = dns
	var notifications, want int
	monitor := r.platform.mon
	if len(monitor.callbacks.Array()) == 0 {
		t.Fatal("SDK did not register a platform listener")
	}
	listener := monitor.RegisterCallback(func(iface *control.Interface, _ int) {
		notifications++
		current := r.box.Network().NetworkInterfaces()
		if iface.Index != want || dns.count != notifications || len(current) != 1 || current[0].Index != want || current[0].Name != iface.Name {
			t.Fatal("interface event preceded DNS retirement or interface list publication")
		}
	})
	defer monitor.UnregisterCallback(listener)
	for i, index := range []int{2, 2, 1} {
		want = index
		if err := r.UpdateNetwork([]string{"", "first", "second"}[index], int32(index)); err != nil {
			t.Fatal(err)
		}
		if notifications != i+1 || dns.count != notifications {
			t.Fatal("expected one notification per update")
		}
	}
	if r.UpdateNetwork("", 0) == nil || notifications != 3 || dns.count != 3 {
		t.Fatal("invalid update reached the network")
	}
}
