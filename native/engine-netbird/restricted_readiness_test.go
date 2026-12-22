package netbird

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

func readinessFixture(t *testing.T) (*Deferred, map[string]adapter.Outbound, *reportTestURLGroup) {
	t.Helper()
	leaf := &graphOutbound{kind: "vless", networks: []string{"tcp"}}
	second := &graphOutbound{kind: "vless", networks: []string{"tcp"}}
	group := &reportTestURLGroup{
		reportTestSelector: reportTestSelector{
			graphGroup: graphGroup{graphOutbound: graphOutbound{kind: "urltest"}, members: []string{"chosen", "other"}},
			current:    "other",
		}, tcp: "chosen",
	}
	nodes := map[string]adapter.Outbound{"pool": group, "chosen": leaf, "other": second}
	settings := OutboundOptions{ConnectionMode: "direct", ManagedNamespace: "synthetic", ManagementURL: "https://" + probeHost}
	o := &Outbound{options: settings, manager: graphManager{nodes: nodes}, client: &pendingPeer{}, ready: true,
		identityEvidence: strings.Repeat("A", 43)}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &Deferred{current: o, options: settings, ctx: ctx, cancel: cancel}, nodes, group
}

func TestControlProbePinsTCPLeafAndRequiresSameOriginOwner(t *testing.T) {
	d, nodes, _ := readinessFixture(t)
	f := newManagementFixture(t, "valid")
	nodes["other"].(*graphOutbound).dial = func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		t.Error("used UDP or default member")
		return nil, errors.New("unexpected")
	}
	nodes["chosen"].(*graphOutbound).dial = func(ctx context.Context, n string, a M.Socksaddr) (net.Conn, error) {
		return f.transport(probeHost+":443").DialContext(ctx, n, a.String())
	}
	result := d.observeRestrictedControl(context.Background(), "pool", func(ctx context.Context, origin string, dial tcpDialer) bool {
		return probeManagementWithRoots(ctx, origin, dial, f.roots)
	})
	if result == nil || !result.current(d, "pool") || result.current(d, "chosen") || f.calls.Load() != 1 || f.dials.Load() != 1 ||
		f.closes.Load() != 1 || strings.Contains(fmt.Sprintf("%v %#v", result, result), "chosen") {
		t.Fatal("expected one authenticated probe of the declared TCP exit")
	}
	result.sampled = time.Now().Add(-30 * time.Second)
	if result.current(d, "pool") {
		t.Fatal("expired proof")
	}
}

func TestControlProbeRejectsUnsafeOrChangedSelection(t *testing.T) {
	for _, reason := range []string{"mixed", "udp", "unknown", "retired", "pending", "setup", "inactive", "failed", "replaced", "rotated", "moved", "lost", "closed", "unhealthy"} {
		t.Run(reason, func(t *testing.T) {
			d, nodes, group := readinessFixture(t)
			attempted := false
			switch reason {
			case "mixed":
				nodes["other"] = &graphOutbound{kind: "direct"}
			case "udp":
				nodes["other"] = &graphOutbound{kind: "vless", networks: []string{"udp"}}
			case "unknown":
				group.tcp = ""
			case "retired":
				d.cancel()
			case "pending":
				d.current.options.CredentialPending = true
			case "setup":
				d.current.options.SetupKey = "unused"
			case "inactive":
				d.current.ready = false
			default:
				attempted = true
			}
			calls := 0
			got := d.observeRestrictedControl(context.Background(), "pool", func(context.Context, string, tcpDialer) bool {
				calls++
				switch reason {
				case "replaced":
					nodes["chosen"] = &graphOutbound{kind: "vless", networks: []string{"tcp"}}
				case "rotated":
					group.tcp = "other"
				case "moved":
					d.reportEpoch++
				case "lost":
					d.current = nil
				case "closed":
					d.cancel()
				case "unhealthy":
					d.current.closed = true
				}
				return reason != "failed"
			})
			if got != nil || calls > 1 || (calls == 1) != attempted {
				t.Fatal("unexpected management readiness or dial")
			}
		})
	}
}

func TestControlProbeRetiresAcrossRealNetworkUpdate(t *testing.T) {
	d, _, _ := readinessFixture(t)
	start := make(chan struct{})
	done := make(chan *restrictedReadiness, 1)
	go func() {
		done <- d.observeRestrictedControl(context.Background(), "pool", func(ctx context.Context, _ string, _ tcpDialer) bool {
			close(start)
			<-ctx.Done()
			return true
		})
	}()
	select {
	case <-start:
	case <-time.After(2 * time.Second):
		t.Fatal("probe not started")
	}
	calls := 0
	probe := func(context.Context, string, tcpDialer) bool { calls++; return true }
	if d.observeRestrictedControl(context.Background(), "pool", probe) != nil || calls != 0 {
		t.Fatal("concurrent probe")
	}
	d.InterfaceUpdated()
	select {
	case result := <-done:
		if result != nil {
			t.Fatal("stale result")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("network update failed to interrupt probe")
	}
	result := d.observeRestrictedControl(context.Background(), "pool", probe)
	if result == nil || calls != 1 {
		t.Fatal("slot not released")
	}
	d.InterfaceUpdated()
	if result.current(d, "pool") {
		t.Fatal("late use after network update")
	}
}
