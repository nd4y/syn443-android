"""The offline, deterministic host and emulator example. Never reads a device or a file."""
import base64
import copy
from uuid import UUID

from prepare_local_routes import fingerprint, prepare


def example():
    def hop(index):
        return {"type": "vless", "tag": "hop" + str(index), "server": "192.0.2." + str(index), "server_port": 443,
                "tls": {"enabled": True, "server_name": "proxy.example.invalid"},
                "uuid": str(UUID(int=(2 << 64) + index)), "packet_encoding": ""}

    def wire_key(seed):
        return base64.b64encode(bytes(range(seed, seed + 32))).decode("ascii")

    wifi = {"network_type": ["wifi"], "protocol": ["netbird"], "outbound": "lan"}
    mobile = {"network_type": ["cellular"], "protocol": ["netbird"], "outbound": "pool"}
    outer = {**hop(1), "detour": "pool", "transport": {
        "type": "ws", "path": "/example", "headers": {"Host": "ws.example.invalid"}}}
    pool = {"type": "urltest", "tag": "pool", "outbounds": ["hop2", "hop3"],
            "url": "https://probe.example.invalid/ok", "udp_url": "udp://192.0.2.53:53?name=probe.example.invalid",
            "interval": "3m", "idle_timeout": "3m", "tolerance": 100}
    mesh = {"type": "netbird", "tag": "mesh", "hostname": "old-peer", "state_directory": "old-path",
            "management_url": "https://management.example.invalid", "setup_key": "", "connection_mode": "routing",
            "routing_rules": copy.deepcopy([wifi, mobile])}
    pick = {"type": "selector", "tag": "pick", "outbounds": ["pool", "lan"], "default": "pool"}
    final = {"type": "selector", "tag": "exit", "outbounds": ["hop1", "pick"], "default": "hop1"}
    peer = {"address": "192.0.2.98", "port": 51820, "public_key": wire_key(2), "pre_shared_key": wire_key(3),
            "persistent_keepalive_interval": 25, "allowed_ips": ["0.0.0.0/0", "::/0"]}
    tunnel = {"type": "wireguard", "tag": "home", "detour": "pool", "private_key": wire_key(1),
              "mtu": 1420, "address": ["198.51.100.1/24"], "peers": [peer]}
    tun = {"type": "tun", "tag": "tun-in", "stack": "gvisor", "auto_route": True, "strict_route": True,
           "endpoint_independent_nat": True, "interface_name": "t0", "mtu": 1500,
           "address": [".".join(map(str, (10, 250, 0, 1))) + "/28"]}
    host = {"domain": ["device.example.invalid"]}
    home = {**host, "network_type": ["wifi"], "wifi_ssid": ["Example"]}
    suffix = {"domain_suffix": ["mesh.example.invalid"]}
    config = {
        "inbounds": [tun], "log": {"disabled": True},
        "outbounds": [outer, pool, hop(2), hop(3), mesh, {"type": "direct", "tag": "lan"}, pick, final],
        "endpoints": [tunnel],
        "experimental": {"cache_file": {"enabled": True}, "clash_api": {"secret": "excluded"}},
        "route": {"final": "exit", "auto_detect_interface": True, "concurrent_dial": False,
                  "override_android_vpn": True, "rules": [
                      {"action": "sniff", "inbound": ["tun-in"]}, {"action": "hijack-dns", "port": [53]},
                      wifi, mobile, {**home, "outbound": "lan"}, {**host, "outbound": "home"},
                      {"user_id": [12000, 12001], "outbound": "pick"}, {**suffix, "outbound": "mesh"}]},
        "dns": {"servers": [{"tag": "physical", "address": "local", "detour": "lan"},
                            {"type": "udp", "tag": "inner", "server": "198.51.100.53", "server_port": 53,
                             "detour": "home"},
                            {"type": "netbird", "tag": "overlay", "outbound": "mesh"}],
                "rules": [{**home, "server": "physical"}, {**host, "server": "inner"},
                          {**suffix, "server": "overlay"}],
                "independent_cache": True, "reverse_mapping": True, "final": "physical"},
    }
    return {
        "render": {"revision": "reference", "profileId": 4, "config": config},
        "status": {"state": "Connected", "desiredConnected": True, "runningRevision": "reference",
                   "savedRevision": "unrelated", "runningProfile": 4},
        "event": {"profileId": 4, "revision": "reference", "configSha256": fingerprint(config),
                  "ruleCount": 8, "outboundCount": 8, "dnsServerCount": 3},
        "selected": {"pick": "lan", "exit": "pick"}, "groups": [["example.app", "example.game", "example.absent"]],
        "resolved": {"example.app": 12000, "example.game": 12001},
        "preferences": {"strictRoute": True, "ipv6Mode": "0", "proxyApps": False, "bypassLan": False,
                        "mtu": "1500", "appendHttpProxy": False, "requireProxyInVPN": False},
        "registration": {"hostname": "new-peer", "setup_key": str(UUID(int=1)), "management_url": mesh["management_url"]},
        "metered": False, "home_mode": "ssid",
    }


def instrumentation_arguments():
    # Keep the byte-for-byte contract in memory. Only the local route
    # phase of the disposable AVD receives this deterministic example.
    raw, report = prepare(**example())
    if not 0 < len(raw) <= 8192:
        raise ValueError("Invalid synthetic route size")
    return ["-e", "syn443PreparedRoute", base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="),
            "-e", "syn443PreparedRouteDigest", report["sha256"]]
