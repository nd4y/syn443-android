package bridge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxservice "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	proxyhttp "github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-box/protocol/socks"
	tunin "github.com/sagernet/sing-box/protocol/tun"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing/service"
	"golang.org/x/crypto/ssh"
)

// The expected object follows EngineConfig.renderChecked independently of
// the bridge constants. Compare every field and the order of every array.
func requireTrialRuntimeConfig(t *testing.T, raw []byte, final string, drop bool) {
	t.Helper()
	parse := func(data []byte) map[string]any {
		t.Helper()
		remaining := 4096
		value, ok := readPrivateAdaptiveJSON(data, &remaining, privateAdaptiveJSONLimits{
			rootMembers: 5, arrayItems: 16, maxBytes: 524288,
		})
		root, object := value.(map[string]any)
		if !ok || !object {
			t.Fatal("invalid or duplicate runtime fields")
		}
		return root
	}
	original := bytes.Clone(raw)
	defer clear(original)
	got, err := trialRuntimeConfig(raw, trialRouteDigest(raw))
	defer clear(got)
	if err != nil || !bytes.Equal(raw, original) {
		t.Fatal("verified trial was rejected or modified")
	}
	clear(raw) // Delivery may release its buffer before the engine parses the copy.
	want := parse([]byte(`{
		"log":{"disabled":true},
		"inbounds":[{"type":"tun","tag":"tun","address":["192.0.2.1/30","fd00:443::1/126"],
			"udp_timeout":"5m","mtu":1400,"auto_route":false,"stack":"gvisor"}],
		"dns":{"final":"syn443_dns_system","rules":[],"servers":[{"tag":"syn443_dns_system","type":"local"}],
			"strategy":"prefer_ipv4"},
		"route":{"auto_detect_interface":true,"rules":[{"port":53,"action":"hijack-dns"}]}
	}`))
	want["outbounds"] = parse(original)["outbounds"]
	route := want["route"].(map[string]any)
	route["final"] = final
	if drop {
		route["rules"] = append(route["rules"].([]any), map[string]any{
			"network": []any{"udp"}, "action": "reject", "method": "drop",
		})
	}
	if !reflect.DeepEqual(parse(got), want) {
		t.Fatal("render differs from Android static routing")
	}

	// Exercise the real options decoder without starting a box or touching a TUN.
	ir := inbound.NewRegistry()
	tunin.RegisterInbound(ir)
	registry := outbound.NewRegistry()
	direct.RegisterOutbound(registry)
	proxyhttp.RegisterOutbound(registry)
	socks.RegisterOutbound(registry)
	vless.RegisterOutbound(registry)
	registerPinnedSSHOutbound(registry)
	dr := dns.NewTransportRegistry()
	registerPhysicalDNS(dr, nil)
	ctx := box.Context(context.Background(), ir, registry, endpoint.NewRegistry(), dr, boxservice.NewRegistry())
	var options option.Options
	var probes routeProbeConfig
	if options.UnmarshalJSONContext(service.ContextWithDefaultRegistry(ctx), got) != nil ||
		json.Unmarshal(got, &probes) != nil || !probes.admit(nil) {
		t.Fatal("runtime decoder rejected the static trial")
	}
}

func TestTrialRuntimeConfigMatchesAndroid(t *testing.T) {
	requireTrialRuntimeConfig(t, []byte(trialKotlinCandidate), "proxy", true)
	full := append([]byte(trialKotlinCandidate), bytes.Repeat([]byte(" "), 262144-len(trialKotlinCandidate))...)
	requireTrialRuntimeConfig(t, full, "proxy", true)

	public, secret, err := ed25519.GenerateKey(rand.Reader)
	clear(secret)
	if err != nil {
		t.Fatal("fixture key generation failed")
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal("fixture pin unavailable")
	}
	pin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	const node = `{"server":"proxy.example.invalid","server_port":443,"tag":"proxy",`
	for _, fields := range []string{
		`"type":"http","tls":{"enabled":true,"server_name":"edge.example.invalid"}`,
		`"type":"ssh","user":"fixture","password":"synthetic","host_key":["` + pin + `"]`,
		`"type":"socks","version":"5"`,
		`"type":"vless","network":"tcp","uuid":"92b27187-3112-4e00-b02b-062de943c221"`,
	} {
		raw := trialRouteCandidate(node+fields+"}", "proxy", "[]")
		requireTrialRuntimeConfig(t, raw, "proxy", false)
	}
}

func TestTrialRuntimeConfigPreservesDetours(t *testing.T) {
	const entry = `{"type":"socks","tag":"entry","server":"entry.example.invalid","server_port":1080}`
	const middle = `"type":"http","server":"192.0.2.7","server_port":443}`
	const exit = `"type":"http","server":"exit.example.invalid","server_port":80,"username":"fixture","password":"opaque<&>"}`
	const originals = `{"tag":"middle",` + middle + `,{"tag":"exit",` + exit + `,`
	const path = `{"tag":"syn443_hop_path_1","detour":"entry",` + middle +
		`,{"tag":"path","detour":"syn443_hop_path_1",` + exit
	for _, inventory := range []string{"", originals} {
		raw := trialRouteCandidate(entry+","+inventory+path, "path", trialServiceUDPDrop)
		requireTrialRuntimeConfig(t, raw, "path", true)
	}
}

func TestTrialRuntimeConfigRejectsAlteredCandidates(t *testing.T) {
	deny := func(raw []byte, digest string) {
		t.Helper()
		before := bytes.Clone(raw)
		defer clear(before)
		got, err := trialRuntimeConfig(raw, digest)
		defer clear(got)
		if got != nil || err != errPrivatePath || !bytes.Equal(raw, before) {
			t.Fatal("invalid trial changed its input or returned a non-opaque result")
		}
	}
	raw := []byte(trialKotlinCandidate)
	digest := trialRouteDigest(raw)
	for _, invalid := range []string{"", digest[1:], strings.ToUpper(digest), strings.Repeat("0", 64)} {
		deny(raw, invalid)
	}
	deny(append(bytes.Clone(raw), ' '), digest)
	deny(bytes.Replace(raw, []byte("proxy.example.invalid"), []byte("other.example.invalid"), 1), digest)

	// A matching digest does not authorize SDK options or a different graph.
	for _, edit := range [][2]string{
		{`"dns":`, `"log":{"disabled":false},"dns":`},
		{`"dns":`, `"inbounds":[],"dns":`},
		{`"dns":`, `"dns":{},"dns":`},
		{`"outbounds":`, `"out\u0062ounds":[],"outbounds":`},
		{`"route":`, `"Route":{},"route":`},
		{`"final":"proxy"`, `"final":"direct"`},
		{`"final":"proxy"`, `"final":"direct","f\u0069nal":"proxy"`},
		{`"rules":[{`, `"auto_detect_interface":false,"rules":[{`},
		{`"rules":[{`, `"rules":[{"outbound":"direct"},{`},
		{`"network":["udp"]`, `"network":["tcp"]`},
		{`"type":"local"`, `"type":"local","detour":"direct"`},
		{`"type":"http"`, `"type":"http","detour":"direct"`},
		{`"type":"http"`, `"type":"http","SERVER":"other.example.invalid"`},
		{`"type":"http"`, `"type":"socks","version":"4a"`},
	} {
		changed := bytes.Replace(raw, []byte(edit[0]), []byte(edit[1]), 1)
		if bytes.Equal(raw, changed) {
			t.Fatal("fixture mutation did not apply")
		}
		deny(changed, trialRouteDigest(changed))
	}
	tooLarge := append(bytes.Clone(raw), bytes.Repeat([]byte(" "), 262145-len(raw))...)
	for _, invalid := range [][]byte{nil, tooLarge, []byte("{"), []byte(trialKotlinCandidate + "{}"),
		bytes.Replace(raw, []byte("proxy.example.invalid"), []byte{0xff}, 1)} {
		deny(invalid, trialRouteDigest(invalid))
	}
}
