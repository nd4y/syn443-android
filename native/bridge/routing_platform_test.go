// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/service"
	netbird "io.syn443/engine-netbird"
)

type syntheticRoutingPlatform struct {
	state                    string
	unavailable              bool
	names, snapshots, owners int
	uid                      int32
}

func (s *syntheticRoutingPlatform) NetworkState(name string, index int32, includeWifi bool) (string, error) {
	s.snapshots++
	if includeWifi {
		s.names++
	}
	if s.unavailable || name == "" || index < 1 {
		return "", errors.New("unavailable")
	}
	return s.state, nil
}

func (s *syntheticRoutingPlatform) OwnerUid(protocol int32, source string, sourcePort int32, destination string, destinationPort int32) int32 {
	s.owners++
	if protocol != syscall.IPPROTO_TCP && protocol != syscall.IPPROTO_UDP || source != "192.0.2.1" ||
		sourcePort != 34567 || destination != "192.0.2.2" || destinationPort != 443 {
		return -1
	}
	return s.uid
}

func syntheticRoutedRuntime(t *testing.T, config string, source RoutingPlatform) *Runtime {
	t.Helper()
	allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
	t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
	r, err := NewRoutedRuntime(config, "", 0, &testProtector{}, source, "first", 1, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func TestRoutingPlatformInitialIdentityAndHandover(t *testing.T) {
	const config = `{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"out"}],
        "route":{"auto_detect_interface":true,"final":"out","rules":[
            {"network_type":"wifi","wifi_ssid":["Lab, A","Backup"],"user_id":[20230],"outbound":"out"},
            {"network_type":"cellular","outbound":"out"}]},
        "dns":{"servers":[{"type":"local","tag":"physical"}],"final":"physical"}}`
	source := &syntheticRoutingPlatform{state: "wifi\nLab, A", uid: 20230}
	r := syntheticRoutedRuntime(t, config, source)
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	if source.names != 1 || !r.platform.UsePlatformConnectionOwnerFinder() {
		t.Fatal("routing context was not requested at startup")
	}
	ownerRequest := &adapter.FindConnectionOwnerRequest{
		IpProtocol: syscall.IPPROTO_TCP, SourceAddress: "192.0.2.1", SourcePort: 34567, DestinationAddress: "192.0.2.2", DestinationPort: 443,
	}
	owner, err := r.platform.FindConnectionOwner(ownerRequest)
	if err != nil || owner.UserId != source.uid {
		t.Fatal("owner tuple lost")
	}
	rules := r.box.Router().Rules()
	if len(rules) != 2 || strings.Contains(rules[0].String(), "Lab") || strings.Contains(r.box.Network().WIFIState().SSID, "Lab") {
		t.Fatal("native logging surface retained the physical SSID")
	}
	matches := func(i int, uid int32) bool {
		return rules[i].Match(&adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{UserId: uid}})
	}
	if !matches(0, owner.UserId) || matches(0, 10101) || matches(1, owner.UserId) {
		t.Fatal("initial UID and Wi-Fi condition mismatch")
	}
	dns := &countingHandoverDNS{DNSRouter: r.dnsRouter}
	r.dnsRouter = dns
	r.RefreshRouteIdentity()
	if dns.count != 0 {
		t.Fatal("unchanged identity reset DNS")
	}
	source.state = "wifi\nlab, A"
	r.RefreshRouteIdentity()
	if matches(0, source.uid) || dns.count != 1 {
		t.Fatal("case-insensitive or stale SSID match")
	}
	source.state = "wifi\nBackup"
	r.RefreshRouteIdentity()
	if !matches(0, source.uid) || dns.count != 2 {
		t.Fatal("same-interface transition not observed")
	}
	source.unavailable = true
	r.RefreshRouteIdentity()
	if matches(0, source.uid) || dns.count != 3 {
		t.Fatal("stale SSID survived a failed observation")
	}
	source.unavailable = false
	source.state = "wifi"
	if err = r.UpdateNetwork("second", 2); err != nil {
		t.Fatal(err)
	}
	if matches(0, source.uid) || matches(1, source.uid) || r.box.Network().WIFIState().SSID != "" ||
		r.box.Network().DefaultNetworkInterface().Type != C.InterfaceTypeWIFI {
		t.Fatal("unnamed Wi-Fi matched a trusted SSID or changed transport")
	}
	source.state = "cellular"
	if err = r.UpdateNetwork("third", 3); err != nil {
		t.Fatal(err)
	}
	if matches(0, source.uid) || !matches(1, source.uid) || r.box.Network().WIFIState().SSID != "" {
		t.Fatal("Wi-Fi identity crossed handover")
	}
	ownerRequest.IpProtocol = syscall.IPPROTO_UDP
	if _, err = r.platform.FindConnectionOwner(ownerRequest); err != nil {
		t.Fatal("UDP owner lookup failed")
	}
	source.uid = -1
	if _, err = r.platform.FindConnectionOwner(ownerRequest); err == nil {
		t.Fatal("unknown owner accepted")
	}
	ownerRequest.DestinationPort = 65536
	if _, err = r.platform.FindConnectionOwner(ownerRequest); err == nil || source.owners != 3 {
		t.Fatal("invalid tuple reached Android")
	}
}

func TestWifiExceptionRevokesOnlyConnectionsOfTheAffectedLocalRuntime(t *testing.T) {
	const config = `{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"out"}],
		"route":{"auto_detect_interface":true,"final":"out","rules":[
			{"network_type":"wifi","wifi_ssid":["Office","Backup"],"outbound":"out"}]},
		"dns":{"servers":[{"type":"local","tag":"physical"}],"final":"physical"}}`
	for _, tc := range []struct {
		name, initial, next           string
		unavailable, handover, revoke bool
	}{
		{"same name", "wifi\nOffice", "wifi\nOffice", false, false, false},
		{"same unnamed network", "wifi", "wifi", false, false, false},
		{"new exception", "wifi", "wifi\nOffice", false, false, false},
		{"permission lost", "wifi\nOffice", "wifi", false, false, true},
		{"unrecognized name", "wifi\nOffice", "wifi\nGuest", false, false, true},
		{"other exception", "wifi\nOffice", "wifi\nBackup", false, false, true},
		{"lookup unavailable", "wifi\nOffice", "", true, false, true},
		{"failed handover", "wifi\nOffice", "", true, true, true},
		{"cellular handover", "wifi\nOffice", "cellular", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allowed, resolver := netbird.DiagnosticsAllowed, netbird.PhysicalResolver
			t.Cleanup(func() { netbird.DiagnosticsAllowed, netbird.PhysicalResolver = allowed, resolver })
			source := &syntheticRoutingPlatform{state: tc.initial}
			track := func(localProfile bool) (*Runtime, net.Conn) {
				t.Helper()
				r, err := NewRoutedRuntime(config, "", 0, &testProtector{}, source, "first", 1, 0, localProfile)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = r.Close() })
				if err := r.Start(); err != nil {
					t.Fatal(err)
				}
				manager := service.FromContext[adapter.ConnectionManager](r.routes.ctx)
				a, b := net.Pipe()
				t.Cleanup(func() { _ = b.Close() })
				return r, manager.TrackConn(a)
			}
			subject, connection := track(true)
			other, unaffected := track(false)
			source.state, source.unavailable = tc.next, tc.unavailable
			if tc.handover {
				if err := subject.UpdateNetwork("second", 2); (err != nil) != tc.unavailable {
					t.Fatal("unexpected handover result")
				}
			} else {
				subject.RefreshRouteIdentity()
			}
			other.RefreshRouteIdentity()
			if closed := connection.SetDeadline(time.Time{}) != nil; closed != tc.revoke {
				t.Fatal("unexpected local connection lifetime")
			}
			if unaffected.SetDeadline(time.Time{}) != nil {
				t.Fatal("unrelated connection interrupted")
			}
			if tc.revoke && tc.next != "wifi\nBackup" && subject.box.Network().WIFIState().SSID != "" {
				t.Fatal("revoked SSID retained")
			}
		})
	}
}

func TestRoutingPlatformRequestsOnlyDeclaredConditions(t *testing.T) {
	const base = `{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"out"}],
        "route":{"auto_detect_interface":true,"final":"out"},
        "dns":{"servers":[{"type":"local","tag":"physical"}],"final":"physical"}}`
	source := &syntheticRoutingPlatform{state: "ethernet"}
	r := syntheticRoutedRuntime(t, base, source)
	if r.platform.UsePlatformConnectionOwnerFinder() || r.platform.UsePlatformWIFIMonitor() || source.snapshots != 0 {
		t.Fatal("unconditional route queried Android identity")
	}
	dnsOnly := strings.Replace(base, `"final":"physical"`, `"rules":[{"network_type":"ethernet","user_id":20001,"server":"physical"}],"final":"physical"`, 1)
	scoped := syntheticRoutedRuntime(t, dnsOnly, source)
	if source.snapshots != 1 || source.names != 0 || !scoped.platform.UsePlatformConnectionOwnerFinder() ||
		scoped.box.Network().DefaultNetworkInterface().Type != C.InterfaceTypeEthernet {
		t.Fatal("DNS predicates did not select the correct platform callbacks")
	}
	if got, err := NewRuntime(dnsOnly, "", 0, &testProtector{}, "first", 1, 0); got != nil || err == nil {
		t.Fatal("legacy constructor silently ignored required platform conditions")
	}
}
