package bridge

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Byte-for-byte LocalTrialSessionTest.Fixture candidate from CompileNetwork.
// The raw direct definition is intentionally in the compiler's field order.
const trialKotlinCandidate = `{"dns":{"final":"syn443_dns_system","rules":[],"servers":[{"tag":"syn443_dns_system","type":"local"}],` +
	`"strategy":"prefer_ipv4"},"outbounds":[{"type":"direct","tag":"direct"},` +
	`{"server":"proxy.example.invalid","server_port":443,"tag":"proxy","type":"http"}],` +
	`"route":{"final":"proxy","rules":[{"action":"reject","method":"drop","network":["udp"]}]}}`

func trialRouteDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func requireTrialRouteDenied(t *testing.T, raw []byte, digest string) {
	t.Helper()
	profiles, hops, err := trialServiceRoute(raw, digest)
	if err != errPrivatePath || profiles != nil || hops != nil {
		t.Fatal("invalid candidate returned route material or a non-opaque failure")
	}
}

func TestTrialServiceRouteKotlinCandidate(t *testing.T) {
	raw := []byte(trialKotlinCandidate)
	profiles, hops, err := trialServiceRoute(raw, trialRouteDigest(raw))
	if err != nil || !slices.Equal(hops, []string{"proxy"}) || len(profiles) != 1 || string(raw) != trialKotlinCandidate {
		t.Fatal("compiled HTTP route was not preserved")
	}
	clear(raw)
	if string(profiles["proxy"]) != `{"server":"proxy.example.invalid","server_port":443,"tag":"proxy","type":"http"}` {
		t.Fatal("profile is not owned canonical JSON")
	}
	instance, parent := wireNetworkBox(t, nil, []map[string]any{{"type": "direct", "tag": "existing"}}, nil)
	catalogue, err := newPrivatePathCatalogue(parent, instance.Router(), profiles)
	if err != nil {
		t.Fatal("catalogue did not accept the normalized candidate")
	}
	path, retained, err := buildPrivatePath(catalogue.ctx, hops, catalogue.create)
	if err != nil || retained != nil || path == nil || !slices.Equal(path.hops, hops) || path.Close() != nil {
		t.Fatal("private HTTP adapter construction or retirement failed")
	}
}

func trialRouteCandidate(nodes, final, rules string) []byte {
	return []byte(`{"dns":` + trialServiceDNS + `,"outbounds":[` + nodes + `],"route":{"final":"` + final + `","rules":` + rules + `}}`)
}

func TestTrialServiceRouteCompiledDetours(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("synthetic host key")
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal("synthetic host pin")
	}
	pin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	const direct = `{"type":"direct","tag":"direct"}`
	const first = `{"server":"entry.example.invalid","server_port":1,"tag":"entry","type":"socks","version":"5"}`
	const http = `"server":"192.0.2.7","server_port":65535,`
	const vless = `"network":"tcp","server":"2001:db8::1","server_port":443,`
	const vlessEnd = `"tls":{"enabled":true,"server_name":"edge.example.invalid"},"type":"vless","uuid":"92b27187-3112-4e00-b02b-062de943c221"}`
	last := `"host_key":["` + pin + `"],"password":"synthetic","server":"exit.example.invalid","server_port":22,`
	const sshEnd = `"type":"ssh","user":"fixture"}`
	leaves := []string{
		`{` + http + `"tag":"http","type":"http"}`,
		`{` + last + `"tag":"ssh",` + sshEnd,
		`{` + vless + `"tag":"vless",` + vlessEnd,
	}
	detours := []string{
		`{"detour":"entry",` + http + `"tag":"syn443_hop_path_1","type":"http"}`,
		`{"detour":"syn443_hop_path_1",` + vless + `"tag":"syn443_hop_path_2",` + vlessEnd,
		`{"detour":"syn443_hop_path_2",` + last + `"tag":"path",` + sshEnd,
	}
	compiled := func(originals []string) []byte {
		nodes := slices.Concat([]string{direct, first}, originals, detours)
		return trialRouteCandidate(strings.Join(nodes, ","), "path", trialServiceUDPDrop)
	}
	for _, originals := range [][]string{leaves, nil} {
		raw := compiled(originals)
		profiles, hops, err := trialServiceRoute(raw, trialRouteDigest(raw))
		want := []string{"entry", "syn443_hop_path_1", "syn443_hop_path_2", "path"}
		if err != nil || !slices.Equal(hops, want) || len(profiles) != 4 {
			t.Fatal("detour order or ownership changed")
		}
		for i, id := range want {
			expected := first
			if i != 0 {
				expected = "{" + strings.SplitN(detours[i-1], ",", 2)[1]
			}
			if string(profiles[id]) != expected {
				t.Fatal("detour removal changed the concrete profile")
			}
		}
		instance, parent := wireNetworkBox(t, nil, []map[string]any{{"type": "direct", "tag": "existing"}}, nil)
		if _, err := newPrivatePathCatalogue(parent, instance.Router(), profiles); err != nil {
			t.Fatal("catalogue rejected the compiled chain")
		}
	}
	for _, originals := range [][]string{
		leaves[:2], {strings.Replace(first, `"tag":"entry"`, `"tag":"copy"`, 1), leaves[1], leaves[2]},
		{strings.Replace(leaves[0], "192.0.2.7", "192.0.2.8", 1), leaves[1], leaves[2]},
		{strings.Replace(leaves[0], "65535", "443", 1), leaves[1], leaves[2]},
		{leaves[0], strings.Replace(leaves[1], "synthetic", "other", 1), leaves[2]},
		{leaves[0], strings.Replace(leaves[0], `"tag":"http"`, `"tag":"copy"`, 1), leaves[2]},
	} {
		raw := compiled(originals)
		requireTrialRouteDenied(t, raw, trialRouteDigest(raw))
	}
}

func TestTrialServiceRouteRejectsAmbiguousPaths(t *testing.T) {
	const entry = `{"server":"entry.example.invalid","server_port":80,"tag":"entry","type":"http"}`
	const exit = `{"detour":"entry","server":"exit.example.invalid","server_port":443,"tag":"exit","type":"http"}`
	const direct = `{"type":"direct","tag":"direct"}`
	const proxy = `{"server":"exit.example.invalid","server_port":443,"tag":"exit","type":"socks"}`
	for name, nodes := range map[string]string{
		"missing":        exit,
		"direct":         direct + "," + strings.Replace(exit, `"entry"`, `"direct"`, 1),
		"direct-options": `{"tag":"direct","type":"direct","override_port":443},` + proxy,
		"direct-alias":   `{"tag":"other","type":"direct"},` + proxy,
		"two-direct":     direct + "," + direct + "," + proxy,
		"unused":         entry + "," + proxy,
		"selector":       entry + `,{"tag":"exit","type":"selector","outbounds":["entry"]}`,
		"urltest":        entry + `,{"tag":"exit","type":"urltest","outbounds":["entry"]}`,
		"itself":         strings.Replace(exit, `"entry"`, `"exit"`, 1),
		"cycle":          strings.Replace(entry, "{", `{"detour":"exit",`, 1) + "," + exit,
		"duplicate-id":   entry + "," + exit + "," + proxy,
		"same-profile":   entry + `,{"detour":"entry","server":"entry.example.invalid","server_port":80,"tag":"exit","type":"http"}`,
		"empty":          strings.Replace(exit, `"entry"`, `""`, 1),
		"non-string":     strings.Replace(exit, `"entry"`, `false`, 1),
		"fifth": entry +
			`,{"detour":"entry","server":"192.0.2.1","server_port":1,"tag":"a","type":"socks"}` +
			`,{"detour":"a","server":"192.0.2.2","server_port":2,"tag":"b","type":"http"}` +
			`,{"detour":"b","server":"192.0.2.3","server_port":3,"tag":"c","type":"socks"}` +
			"," + strings.Replace(exit, `"entry"`, `"c"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			raw := trialRouteCandidate(nodes, "exit", trialServiceUDPDrop)
			requireTrialRouteDenied(t, raw, trialRouteDigest(raw))
		})
	}
	raw := trialRouteCandidate(proxy, "exit", "[]")
	if _, hops, err := trialServiceRoute(raw, trialRouteDigest(raw)); err != nil || !slices.Equal(hops, []string{"exit"}) {
		t.Fatal("SOCKS5 route without a UDP drop was lost")
	}
	for name, edit := range map[string][2]string{
		"default-direct":   {`"final":"proxy"`, `"final":"direct"`},
		"missing-final":    {`"final":"proxy"`, `"final":"missing"`},
		"blank-final":      {`"final":"proxy"`, `"final":""`},
		"duplicate-final":  {`"final":"proxy"`, `"final":"direct","final":"proxy"`},
		"duplicate-root":   {`"route":`, `"route":{},"route":`},
		"duplicate-dns":    {`"type":"local"`, `"type":"https","type":"local"`},
		"extra-root":       {`"dns":`, `"route_failover":{},"dns":`},
		"extra-route":      {`"final":"proxy"`, `"final":"proxy","auto_detect_interface":true`},
		"dns-strategy":     {"prefer_ipv4", "ipv6_only"},
		"dns-detour":       {`"type":"local"`, `"type":"local","detour":"direct"`},
		"dns-rule":         {`"rules":[]`, `"rules":[{"action":"reject"}]`},
		"alternate-dns":    {`"type":"local"`, `"type":"https"`},
		"intercept":        {trialServiceUDPDrop, `[{"action":"hijack-dns"}]`},
		"tcp-drop":         {`["udp"]`, `["tcp"]`},
		"rule-before-drop": {`"action":"reject"`, `"action":"route","outbound":"direct"},{"action":"reject"`},
		"drop-condition":   {`"method":"drop"`, `"method":"drop","port":443`},
		"null-rule":        {trialServiceUDPDrop, "null"},
	} {
		t.Run(name, func(t *testing.T) {
			raw := []byte(strings.Replace(trialKotlinCandidate, edit[0], edit[1], 1))
			requireTrialRouteDenied(t, raw, trialRouteDigest(raw))
		})
	}
}

func TestTrialServiceRouteRejectsProfileSubstitution(t *testing.T) {
	const common = `"server":"edge.example.invalid","server_port":443,"tag":"proxy",`
	const vless = `"type":"vless","uuid":"92b27187-3112-4e00-b02b-062de943c221"`
	for name, fields := range map[string]string{
		"escaped-server": `"type":"http","s\u0065rver":"other.example.invalid"`,
		"port-override":  `"type":"http","server_port":444`,
		"case-alias":     `"type":"http","SERVER":"other.example.invalid"`,
		"legacy-port":    `"type":"http","port":443`,
		"resolver":       `"type":"http","domain_resolver":"foreign"`,
		"extra":          `"type":"http","bind_interface":"other"`,
		"empty-secret":   `"type":"http","username":"fixture","password":""`,
		"empty-tls-name": `"type":"http","tls":{"enabled":true,"server_name":""}`,
		"insecure":       `"type":"http","tls":{"enabled":true,"insecure":true}`,
		"tls-override":   `"type":"http","tls":{"enabled":true,"server_port":80}`,
		"bad-ssh-pin":    `"type":"ssh","user":"fixture","password":"synthetic","host_key":["not-a-pin"]`,
		"unbound-ssh":    `"type":"ssh","user":"fixture","password":"synthetic"`,
		"socks-version":  `"type":"socks","version":"4a"`,
		"invalid-uuid":   `"type":"vless","uuid":"bogus"`,
		"udp-only":       vless + `,"network":"udp"`,
		"split":          vless + `,"transport":{"type":"xhttp","download":{"detour":"direct"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			raw := trialRouteCandidate("{"+common+fields+"}", "proxy", "[]")
			requireTrialRouteDenied(t, raw, trialRouteDigest(raw))
		})
	}
	for _, server := range []string{"", " ", "proxy.example.invalid:443", "https://proxy.example.invalid", "host@other.example.invalid", "proxy.example.invalid.", "127.1", "127.00.00.1", "[2001:db8::1]", "fe80::1%scope", "bad..host"} {
		raw := []byte(strings.Replace(trialKotlinCandidate, "proxy.example.invalid", server, 1))
		requireTrialRouteDenied(t, raw, trialRouteDigest(raw))
	}
	for _, port := range []string{"0", "-1", "65536", "4.43e2", "443.0", `"443"`, "null", "{}"} {
		raw := []byte(strings.Replace(trialKotlinCandidate, ":443,", ":"+port+",", 1))
		requireTrialRouteDenied(t, raw, trialRouteDigest(raw))
	}
}

func TestTrialServiceRouteBindsExactBytesAndBounds(t *testing.T) {
	raw := []byte(trialKotlinCandidate)
	digest := trialRouteDigest(raw)
	for _, wrong := range []string{"", digest[1:], strings.ToUpper(digest), strings.Repeat("0", 64)} {
		requireTrialRouteDenied(t, raw, wrong)
	}
	for _, change := range []string{
		strings.Replace(trialKotlinCandidate, "proxy.example.invalid", "other.example.invalid", 1),
		strings.Replace(trialKotlinCandidate, ":443,", ":444,", 1), trialKotlinCandidate + " ",
	} {
		requireTrialRouteDenied(t, []byte(change), digest)
	}
	const limit = 262144
	full := append(raw, bytes.Repeat([]byte(" "), limit-len(raw))...)
	if _, _, err := trialServiceRoute(full, trialRouteDigest(full)); err != nil {
		t.Fatal("exactly bounded candidate rejected")
	}
	for _, invalid := range [][]byte{nil, append(full, ' '), []byte(trialKotlinCandidate + "{}"),
		bytes.Replace(raw, []byte("proxy.example.invalid"), []byte{0xff}, 1), []byte("{"), []byte("null")} {
		requireTrialRouteDenied(t, invalid, trialRouteDigest(invalid))
	}
}
