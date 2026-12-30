"""Convert a verified running NekoBox snapshot to a reviewed, device-local route plan.

Call prepare() with in-memory data. CLI input is the same mapping as JSON over stdin.
Default output contains only counters and hashes. --recipient and --output create
an encrypted, receiver-bound file. No public SDK configuration or plaintext file.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import sys


def require(condition):
    if not condition:
        raise ValueError("unverified local route input")


def distinct(items):
    values = {}
    seen = set()
    for name, value in items:
        require(name.casefold() not in seen)
        seen.add(name.casefold())
        values[name] = value
    return values


def fingerprint(config):
    # NekoBox emits the checked document with Gson pretty-printing and without HTML escaping.
    raw = json.dumps(config, ensure_ascii=False, indent=2, allow_nan=False)
    return hashlib.sha256(raw.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029").encode()).hexdigest()


def encode(payload):
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def _mapping(bindings, resolved, rules):
    source = {}
    for i, row in enumerate(rules):
        if "user_id" in row:
            ids = row["user_id"]
            require(isinstance(ids, list) and 1 <= len(ids) <= 128 and len(ids) == len(set(ids)) and
                    all(type(uid) is int and 0 < uid <= 2_147_483_647 for uid in ids))
            source[i] = set(ids)
    require(isinstance(bindings, list) and len(bindings) <= 128 and isinstance(resolved, dict))
    out = []
    packages = set()
    for group in bindings:
        require(isinstance(group, list) and 1 <= len(group) <= 128 and len(set(group)) == len(group))
        require(all(len(name) <= 255 and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+", name) for name in group))
        packages.update(group)
        owners = {resolved[name] for name in group if name in resolved}
        match = [i for i in source if owners == source[i]]
        require(len(match) == 1)
        out.append({"index": match[0], "packages": group[:]})
    require(set(resolved) <= packages and all(type(v) is int and 0 < v <= 2_147_483_647 for v in resolved.values()))
    require(len(out) == len(source) == len(set(item["index"] for item in out)))
    return sorted(out, key=lambda group: group["index"])


def _subscriptions(values, outputs):
    import base64
    import ipaddress
    from urllib.parse import urlsplit

    def inspect_endpoint(spec):
        target = urlsplit(spec["url"])
        require(target.scheme == "https" and target.hostname and "." in target.hostname)
        require(target.username is None and target.password is None and target.port in (None, 443))
        require(not target.fragment and all(33 <= ord(c) <= 126 for c in spec["url"]))
        if "networks" in spec:
            networks = spec["networks"]
            require(type(networks) is list and 1 <= len(networks) <= 4 and len(set(networks)) == len(networks))
            for network in networks:
                ip = ipaddress.ip_network(network)
                require(ip.num_addresses == 1 and str(ip) == network and
                        any(ip.subnet_of(space) for space in private if space.version == ip.version))
        return target

    # Only RFC 1918 private space and IPv6 unique-local addresses are eligible.
    private = (ipaddress.IPv4Network((10 << 24, 8)), ipaddress.IPv4Network(((172 << 24) + (16 << 16), 12)),
               ipaddress.IPv4Network(((192 << 24) + (168 << 16), 16)), ipaddress.IPv6Network("fc00::/7"))
    require(type(values) is list and 1 <= len(values) <= 16)
    keys, positions, readers, providers, clients = set(), set(), set(), set(), set()
    for entry in values:
        require(set(entry) == {"minutes", "panel", "direct", "slots"})
        require(type(entry["minutes"]) is int and 60 <= entry["minutes"] <= 10080)
        panel, owner = entry["panel"], entry["direct"]
        require(set(panel) <= {"url", "networks", "token"} and set(owner) <= {"url", "networks", "clientId"})
        endpoint, provider = inspect_endpoint(panel), inspect_endpoint(owner)
        require(endpoint.path == "/v1/local/addresses" and not endpoint.query and endpoint.hostname != provider.hostname)
        require(owner["url"] not in providers)
        providers.add(owner["url"])
        token = panel["token"]
        require(re.fullmatch(r"[a-zA-Z0-9_-]{43}", token) and token not in readers)
        require(base64.urlsafe_b64encode(base64.urlsafe_b64decode(token + "=")).decode() == token + "=")
        readers.add(token)
        if "clientId" in owner:
            uid = owner["clientId"]
            require(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", uid))
            require(uid not in clients)
            clients.add(uid)
        require(type(entry["slots"]) is list and 1 <= len(entry["slots"]) <= 64)
        for binding in entry["slots"]:
            require(set(binding) == {"index", "key"})
            i, key = binding["index"], binding["key"]
            require(type(i) is int and 0 <= i < len(outputs) and outputs[i]["type"] == "vless" and i not in positions)
            require(re.fullmatch("[0-9a-f]{64}", key) and key not in keys)
            keys.add(key)
            positions.add(i)
    return copy.deepcopy(values)


def _tag(value):
    require(type(value) is str and value.strip() and len(value.encode()) <= 256)
    require(all(ord(ch) >= 32 and not 127 <= ord(ch) <= 159 for ch in value))
    return value


def _tun(inbounds):
    # LocalTun reserves the adjacent /30 address for DNS. IPv4Address.is_private
    # also includes documentation and other non-routable ranges on some hosts.
    import ipaddress

    require(type(inbounds) is list and len(inbounds) == 1 and type(inbounds[0]) is dict)
    tun = inbounds[0].copy()
    require(set(tun) == {"type", "tag", "mtu", "address", "stack", "auto_route", "strict_route",
                         "endpoint_independent_nat", "interface_name"})
    tun.pop("interface_name")
    _tag(tun["tag"])
    require(tun["type"] == "tun" and tun["stack"] == "gvisor" and tun["auto_route"] is True and
            tun["strict_route"] is True and tun["endpoint_independent_nat"] is True)
    require(type(tun["mtu"]) is int and 1280 <= tun["mtu"] <= 9000)
    require(type(tun["address"]) is list and len(tun["address"]) == 1)
    address, prefix = tun["address"][0].split("/")
    require(re.fullmatch(r"2[4-9]|30", prefix))
    ip = ipaddress.IPv4Address(address)
    a, b, _, d = ip.packed
    require(str(ip) == address and (a == 10 or a == 172 and 16 <= b <= 31 or a == 192 and b == 168))
    require(d & 3 == 1)
    return tun


def _envelope(document, tun):
    # Refuse incompatible capture modes before offering a transfer. The app
    # remains authoritative for engine-specific options and graph validation.
    route, dns = document["route"], document["dns"]
    require(set(route) <= {"rules", "rule_set", "final", "auto_detect_interface", "concurrent_dial",
                           "override_android_vpn"})
    require(route["auto_detect_interface"] is True and route["concurrent_dial"] is False and
            route["override_android_vpn"] is True)
    require(set(dns) == {"final", "independent_cache", "reverse_mapping", "rules", "servers"})
    require(dns["independent_cache"] is True and dns["reverse_mapping"] is True)
    for items, minimum, limit in ((route["rules"], 1, 512), (dns["rules"], 1, 256), (dns["servers"], 1, 64),
                                  (document["outbounds"], 1, 64), (document["endpoints"], 0, 1)):
        require(type(items) is list and minimum <= len(items) <= limit and all(type(item) is dict for item in items))
    nodes = document["outbounds"] + document["endpoints"]
    tags = {_tag(node["tag"]): node["type"] for node in nodes}
    require(len(nodes) == len(tags) <= 64 and tun["tag"] not in tags)
    require(all(endpoint["type"] == "wireguard" for endpoint in document["endpoints"]))
    if "final" in route:
        require(route["final"] in tags)
    servers = {_tag(node["tag"]): node for node in dns["servers"]}
    require(len(servers) == len(dns["servers"]) and dns["final"] in servers)
    require(servers[dns["final"]].get("address") != "rcode://success")
    require(all(row["server"] in servers for row in dns["rules"]))
    for rule in route["rules"]:
        if "outbound" in rule:
            require(rule["outbound"] in tags)
        if rule.get("action") == "sniff":
            require(rule["inbound"] == [tun["tag"]])
    for node in document["outbounds"]:
        require(node["type"] in ("direct", "vless", "urltest", "selector", "netbird"))
        if node["type"] == "direct":
            require(set(node) == {"type", "tag"})
        if node["type"] in ("selector", "urltest"):
            members = node["outbounds"]
            require(type(members) is list and 1 <= len(members) <= 64 and len(set(members)) == len(members))
            require(node["tag"] not in members and all(member in tags for member in members))
    return tags


def _mesh_routes(mesh, rules, tags):
    require(mesh["connection_mode"] == "routing")
    flows = [row for row in rules if row.get("protocol") == ["netbird"]]
    require(len(flows) == 2 and mesh["routing_rules"] == flows)
    networks = {}
    for row in flows:
        require(set(row) == {"network_type", "protocol", "outbound"})
        require(type(row["network_type"]) is list and len(row["network_type"]) == 1)
        networks[row["network_type"][0]] = tags[row["outbound"]]
    require(networks.get("wifi") == "direct" and networks.get("cellular") in ("vless", "urltest"))


def prepare(*, render, status, event, selected, groups, resolved, preferences, metered, registration,
            home_mode, proof=None, subscriptions=None, peer_service=None):
    """No network access and no mutation of the caller's input. Return (bytes, safe preview)."""
    try:
        require(status["state"] == "Connected" and status["desiredConnected"] is True)
        require(render["revision"] and render["revision"] == status["runningRevision"] == event["revision"])
        require(render["profileId"] == status["runningProfile"] == event["profileId"])
        config = render["config"]
        sha = fingerprint(config)
        require(sha == event["configSha256"])
        require(set(config) == {"log", "inbounds", "outbounds", "endpoints", "experimental", "route", "dns"})
        require(set(config["experimental"]) <= {"cache_file", "clash_api"})
        cache = config["experimental"]["cache_file"]
        require(set(cache) <= {"enabled", "path", "store_fakeip"} and cache["enabled"] is True)
        tun = _tun(config["inbounds"])
        require(type(metered) is bool)
        flags = {"bypassLan": False, "proxyApps": False, "ipv6Mode": "0", "mtu": str(tun["mtu"]),
                 "strictRoute": True, "appendHttpProxy": False, "requireProxyInVPN": False}
        require(all(type(preferences[k]) is type(v) and preferences[k] == v for k, v in flags.items()))
        copied = copy.deepcopy({k: config[k] for k in ("outbounds", "endpoints", "route", "dns")})
        tags = _envelope(copied, tun)
        rules = copied["route"]["rules"]
        outputs = copied["outbounds"]
        require(len(rules) == event["ruleCount"] and len(outputs) == event["outboundCount"] and
                len(copied["dns"]["servers"]) == event["dnsServerCount"])
        require(isinstance(selected, dict))
        for node in outputs:
            if node["type"] == "selector":
                choice = selected[node["tag"]]
                require(choice in node["outbounds"])
                node["default"] = choice
        # The old peer's state directory, registration and local API are not portable.
        overlays = [node for node in outputs if node["type"] == "netbird"]
        require(len(overlays) == 1 and set(registration) == {"hostname", "setup_key", "management_url"})
        mesh = overlays[0]
        _mesh_routes(mesh, rules, tags)
        require("local_peer_service" not in mesh and "peer_service" not in mesh)
        require(mesh["management_url"] == registration["management_url"])
        require(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", registration["hostname"]))
        require(mesh["hostname"].casefold() != registration["hostname"].casefold())
        require(re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", registration["setup_key"]))
        require(mesh["setup_key"].casefold() != registration["setup_key"].casefold())
        mesh.pop("state_directory")
        mesh.update(registration)
        applications = _mapping(groups, resolved, rules)
        require(home_mode in {"ssid", "tls"} and (home_mode != "tls" or proof is not None))
        options = {"version": 1, "source_sha256": sha, "tun": tun, "metered": metered,
                   "applications": applications, "home_mode": home_mode, "block_inbound": True}
        if proof is not None:
            require(set(proof) == {"address", "port", "hostname", "spkiSha256"})
            options["proof"] = proof
        if subscriptions is not None:
            options["subscriptions"] = _subscriptions(subscriptions, outputs)
        if peer_service is not None:
            # Only the owner can add a single endpoint. Never copy it from a
            # provider, an outbound or a previous service discovery result.
            import ipaddress
            require(type(peer_service) is str and 9 <= len(peer_service) <= 21)
            address, port = peer_service.split(":")
            ip = ipaddress.IPv4Address(address)
            require(str(ip) == address and 1 <= ip.packed[0] <= 223 and
                    not ip.is_loopback and not ip.is_link_local)
            require(re.fullmatch(r"[1-9][0-9]{0,4}", port) and int(port) <= 65535)
            options["peer_service"] = peer_service
        copied["local_routes"] = options
        raw = encode(copied)
        require(0 < len(raw) <= 262144)
        sizes = [len(source["slots"]) for source in options.get("subscriptions", [])]
        return raw, {
            **({"peerService": True} if peer_service is not None else {}),
            **({"vlessTotal": sum(node["type"] == "vless" for node in outputs),
                "vlessCovered": sum(sizes), "vlessPerSource": sizes} if sizes else {}),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "source": sha, "routeRules": len(rules), "dnsRules": len(copied["dns"]["rules"]),
            "dnsServers": len(copied["dns"]["servers"]), "outbounds": len(outputs),
            "endpoints": len(copied["endpoints"]), "selectors": sum(n["type"] == "selector" for n in outputs),
            "apps": len({name for group in groups for name in group}), "installed": len(resolved),
            "subscriptions": len(options.get("subscriptions", [])), "homeMode": home_mode, "tlsAvailable": proof is not None, "blockInbound": True,
        }
    except Exception:
        pass
    raise ValueError("unverified local route input")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--recipient", help="Public recipient SPKI from the client")
    group.add_argument("--recipient-file", type=Path, help="Local recipient public key exported by the client")
    parser.add_argument("--recipient-sha256", help="Compare the DER fingerprint shown by the receiving device")
    parser.add_argument("--output", type=Path, help="New encrypted file outside any checkout")
    args = parser.parse_args()
    try:
        recipient = args.recipient
        if args.recipient_file is not None:
            require(args.recipient_file.is_file())
            with args.recipient_file.open("rb") as stream:
                encoded = stream.read(601)
            require(0 < len(encoded) <= 600)
            recipient = encoded.decode("ascii")
        if recipient is not None:
            from seal_local_routes import recipient_fingerprint
            observed = recipient_fingerprint(recipient)
            if args.recipient_sha256 is not None:
                require(args.recipient_sha256.lower() == observed)
            if args.output is None:
                print(json.dumps({"recipientSha256": observed}, separators=(",", ":")))
                return 0
        else:
            require(args.output is None and args.recipient_sha256 is None)
        data = sys.stdin.buffer.read(1_048_577)
        require(len(data) <= 1_048_576)
        raw, report = prepare(**json.loads(data.decode("utf-8"), object_pairs_hook=distinct))
        if args.output is not None:
            from seal_local_routes import seal
            parent = args.output.parent.resolve(strict=True)
            require(not any((path / ".git").exists() for path in (parent, *parent.parents)))
            require(args.output.name not in ("", ".", ".."))
            blob = seal(recipient, raw)
            with (parent / args.output.name).open("xb") as stream:
                stream.write(blob)
        print(json.dumps(report, separators=(",", ":")))
    except Exception:
        print("Input, recipient, or destination rejected. No route details logged.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
