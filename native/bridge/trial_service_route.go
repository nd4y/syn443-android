package bridge

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// This is the system resolver and the sole transport guard emitted by
// CompileNetwork for the supported trial subset. Neither can reroute TCP.
const trialServiceDNS = `{"final":"syn443_dns_system","rules":[],"servers":[{"tag":"syn443_dns_system","type":"local"}],"strategy":"prefer_ipv4"}`
const trialServiceUDPDrop = `[{"action":"reject","method":"drop","network":["udp"]}]`

var trialServiceUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// expectedHash is the candidateContentHash of an independently verified
// permit. No dial, policy installation or authorization is performed here.
func trialServiceRoute(raw []byte, expectedHash string) (map[string]json.RawMessage, []string, error) {
	bad := func() (map[string]json.RawMessage, []string, error) { return nil, nil, errPrivatePath }
	if len(raw) < 1 || len(raw) > 262144 || len(expectedHash) != sha256.Size*2 {
		return bad()
	}
	// Hash and parse the same owned snapshot even at a mutable bridge boundary.
	raw = slices.Clone(raw)
	defer clear(raw)
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != expectedHash {
		return bad()
	}
	remaining := 2048
	value, ok := readPrivateAdaptiveJSON(raw, &remaining, privateAdaptiveJSONLimits{rootMembers: 3, arrayItems: 16})
	root, object := value.(map[string]any)
	if !ok || !object || len(root) != 3 {
		return bad()
	}
	dns, err := json.Marshal(root["dns"])
	route, ok := root["route"].(map[string]any)
	if err != nil || string(dns) != trialServiceDNS || !ok || len(route) != 2 {
		return bad()
	}
	rules, err := json.Marshal(route["rules"])
	final, _ := route["final"].(string)
	nodes, ok := root["outbounds"].([]any)
	if err != nil || string(rules) != "[]" && string(rules) != trialServiceUDPDrop ||
		!privateAdaptiveManagedTag(final) || !ok || len(nodes) == 0 || len(nodes) > 8 {
		return bad()
	}

	// At most four hops, three original definitions cloned by CompileGraph
	// with a detour, and the unused direct definition.
	type hop struct {
		previous string
		profile  json.RawMessage
		identity [sha256.Size]byte
	}
	byTag := make(map[string]hop)
	direct := false
	for _, item := range nodes {
		node, _ := item.(map[string]any)
		tag, _ := node["tag"].(string)
		if tag == "direct" {
			if direct || len(node) != 2 || node["type"] != "direct" {
				return bad()
			}
			direct = true
			continue
		}
		if _, exists := byTag[tag]; exists || !privateHopID.MatchString(tag) || strings.Contains(tag, ".") {
			return bad()
		}
		previous := ""
		if detour, exists := node["detour"]; exists {
			previous, _ = detour.(string)
			if !privateHopID.MatchString(previous) || previous == "direct" {
				return bad()
			}
			delete(node, "detour")
		}
		if !privateAdaptiveManagedTag(tag) && (previous == "" ||
			!strings.HasPrefix(tag, "syn443_hop_"+final+"_") && !strings.HasPrefix(tag, "syn443_mid_")) {
			return bad()
		}
		if !trialServiceProxy(tag, node) {
			return bad()
		}
		profile, err := json.Marshal(node)
		if err != nil || len(profile) > 65536 {
			return bad()
		}
		delete(node, "tag")
		identity, err := json.Marshal(node)
		if err != nil {
			return bad()
		}
		byTag[tag] = hop{previous, profile, sha256.Sum256(identity)}
		clear(identity)
	}

	profiles := make(map[string]json.RawMessage)
	var hops []string
	// Every visited profile must be unique. Only downstream profiles can
	// have a matching standalone definition in the compiler's inventory.
	seen := make(map[[sha256.Size]byte]bool)
	catalogueSize := 2 // enclosing braces
	for id := final; id != ""; {
		node, exists := byTag[id]
		if _, duplicate := seen[node.identity]; !exists || len(hops) == 4 || duplicate {
			return bad()
		}
		// Hop IDs need no JSON escaping. Count the key, quotes, colon and
		// separators exactly as in the final private catalogue.
		catalogueSize += len(id) + 3 + len(node.profile)
		if len(hops) != 0 {
			catalogueSize++
		}
		if catalogueSize > privateAdaptiveDecodedLimit {
			return bad()
		}
		seen[node.identity] = node.previous != ""
		profiles[id] = node.profile
		hops = append(hops, id)
		delete(byTag, id)
		id = node.previous
	}
	slices.Reverse(hops)
	// CP keeps all original leaves before emitting each downstream copy.
	// Permit either the path alone or its complete one-to-one set of originals.
	if len(byTag) != 0 && len(byTag) != len(hops)-1 {
		return bad()
	}
	for id, other := range byTag {
		if !privateAdaptiveManagedTag(id) || other.previous != "" || !seen[other.identity] {
			return bad()
		}
		delete(seen, other.identity)
		clear(other.profile)
	}
	return profiles, hops, nil
}

func trialServiceHost(value any) bool {
	host, ok := value.(string)
	if !ok {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && !ip.Is4In6() && ip.String() == host
	}
	// No search suffix, alternate spelling of an IPv4 address, URL,
	// bracketed literal, embedded port or zone selector.
	last := strings.LastIndexByte(host, '.')
	return last > 0 && last+1 < len(host) && host[last+1] >= 'a' && routeTargetHost(host, false)
}

func trialServiceText(value any, limit int) bool {
	s, ok := value.(string)
	return ok && len(s) > 0 && len(s) <= limit && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\x00\r\n\ufffd")
}

// Accept only simple TCP carriers. In particular there is no split download,
// transport-specific resolver, file-sourced authentication or unpinned SSH.
func trialServiceProxy(tag string, node map[string]any) bool {
	if !privateCatalogueNode(tag, node) || !trialServiceHost(node["server"]) {
		return false
	}
	if value, present := node["tls"]; present {
		tls, ok := value.(map[string]any)
		if !ok || !privateCatalogueFields(tls, "enabled server_name insecure") {
			return false
		}
		if name, present := tls["server_name"]; present && !trialServiceHost(name) {
			return false
		}
	}
	const base = "type tag server server_port "
	switch node["type"] {
	case "http", "socks":
		if version, present := node["version"]; present && version != "5" {
			return false
		}
		name, user := node["username"]
		pass, password := node["password"]
		return !user && !password || trialServiceText(name, 255) && trialServiceText(pass, 255)
	case "vless":
		id, _ := node["uuid"].(string)
		return privateCatalogueFields(node, base+"uuid network tls") && trialServiceUUID.MatchString(id) &&
			(node["network"] == nil || node["network"] == "tcp")
	case "ssh":
		if !privateCatalogueFields(node, base+"user password host_key") ||
			!trialServiceText(node["user"], 256) || !trialServiceText(node["password"], 8192) {
			return false
		}
		// Shape and per-line bounds were checked by privateCatalogueNode.
		for _, key := range node["host_key"].([]any) {
			_, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(key.(string)))
			if err != nil || len(options) != 0 || len(rest) != 0 {
				return false
			}
		}
		return true
	}
	return false
}
