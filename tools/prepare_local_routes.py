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
            require(isinstance(ids, list) and ids and len(ids) == len(set(ids)) and
                    all(type(uid) is int and uid > 0 for uid in ids))
            source[i] = set(ids)
    require(isinstance(bindings, list) and isinstance(resolved, dict))
    out = []
    packages = set()
    for group in bindings:
        require(isinstance(group, list) and group and len(set(group)) == len(group))
        require(all(re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+", name) for name in group))
        packages.update(group)
        owners = {resolved[name] for name in group if name in resolved}
        match = [i for i in source if owners == source[i]]
        require(len(match) == 1)
        out.append({"index": match[0], "packages": group[:]})
    require(set(resolved) <= packages and all(type(v) is int and v > 0 for v in resolved.values()))
    require(len(out) == len(source) == len(set(item["index"] for item in out)))
    return sorted(out, key=lambda group: group["index"])


def prepare(*, render, status, event, selected, groups, resolved, preferences, metered, registration,
            home_mode, proof=None):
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
        require(len(config["inbounds"]) == 1)
        tun = dict(config["inbounds"][0])
        require(tun["type"] == "tun" and tun["stack"] == "gvisor" and tun["strict_route"] is True)
        tun.pop("interface_name")
        require(type(metered) is bool and type(tun["mtu"]) is int)
        flags = {"bypassLan": False, "proxyApps": False, "ipv6Mode": "0", "mtu": str(tun["mtu"]),
                 "strictRoute": True, "appendHttpProxy": False, "requireProxyInVPN": False}
        require(all(type(preferences[k]) is type(v) and preferences[k] == v for k, v in flags.items()))
        copied = copy.deepcopy({k: config[k] for k in ("outbounds", "endpoints", "route", "dns")})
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
        copied["local_routes"] = options
        raw = encode(copied)
        require(0 < len(raw) <= 262144)
        return raw, {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "source": sha, "routeRules": len(rules), "dnsRules": len(copied["dns"]["rules"]),
            "dnsServers": len(copied["dns"]["servers"]), "outbounds": len(outputs),
            "endpoints": len(copied["endpoints"]), "selectors": sum(n["type"] == "selector" for n in outputs),
            "apps": len({name for group in groups for name in group}), "installed": len(resolved),
            "homeMode": home_mode, "tlsAvailable": proof is not None, "blockInbound": True,
        }
    except Exception:
        pass
    raise ValueError("unverified local route input")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recipient", help="Public recipient SPKI from the client")
    parser.add_argument("--output", type=Path, help="New encrypted file outside any checkout")
    args = parser.parse_args()
    try:
        require((args.recipient is None) == (args.output is None))
        data = sys.stdin.buffer.read(1_048_577)
        require(len(data) <= 1_048_576)
        raw, report = prepare(**json.loads(data.decode("utf-8"), object_pairs_hook=distinct))
        if args.output is not None:
            from seal_local_routes import seal
            blob = seal(args.recipient, raw)
            with args.output.open("xb") as stream:
                stream.write(blob)
        print(json.dumps(report, separators=(",", ":")))
    except Exception:
        print("Input, recipient, or destination rejected. No route details logged.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
