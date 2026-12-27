import copy
import json
import unittest
from uuid import UUID

from prepare_local_routes import distinct, fingerprint, prepare


def example():
    group = {"type": "selector", "tag": "pick", "outbounds": ["path", "lan"], "default": "path"}
    mesh = {"type": "netbird", "tag": "mesh", "hostname": "old-peer", "state_directory": "old-path",
            "management_url": "https://management.example.invalid", "setup_key": ""}
    config = {
        "inbounds": [{"type": "tun", "stack": "gvisor", "strict_route": True, "interface_name": "t0", "mtu": 1500}],
        "outbounds": [group, {"type": "direct", "tag": "lan"}, {"type": "direct", "tag": "path"}, mesh],
        "endpoints": [], "log": {"disabled": True},
        "experimental": {"cache_file": {"enabled": True}, "clash_api": {"secret": "excluded"}},
        "route": {"rules": [{"domain": ["test.example.invalid"], "outbound": "path"},
                            {"user_id": [12000, 12001], "outbound": "pick"}]},
        "dns": {"servers": [{"address": "local"}], "rules": []},
    }
    return {
        "render": {"revision": "reference", "profileId": 4, "config": config},
        "status": {"state": "Connected", "desiredConnected": True, "runningRevision": "reference",
                   "savedRevision": "unrelated", "runningProfile": 4},
        "event": {"profileId": 4, "revision": "reference", "configSha256": fingerprint(config),
                  "ruleCount": 2, "outboundCount": 4, "dnsServerCount": 1},
        "selected": {"pick": "lan"}, "groups": [["example.app", "example.game", "example.absent"]],
        "resolved": {"example.app": 12000, "example.game": 12001},
        "preferences": {"strictRoute": True, "ipv6Mode": "0", "proxyApps": False, "bypassLan": False,
                        "mtu": "1500", "appendHttpProxy": False, "requireProxyInVPN": False},
        "registration": {"hostname": "new-peer", "setup_key": str(UUID(int=1)), "management_url": mesh["management_url"]},
        "metered": False, "home_mode": "ssid",
    }


class PreparedTransfer(unittest.TestCase):
    def test_running_not_saved_preserves_order_selection_and_absent_packages(self):
        value = example()
        baseline = copy.deepcopy(value)
        raw, preview = prepare(**value)
        self.assertEqual(value, baseline)
        migrated = json.loads(raw)
        for key in ("route", "dns", "endpoints"):
            self.assertEqual(migrated[key], value["render"]["config"][key])
        self.assertEqual(migrated["outbounds"][0]["default"], "lan")
        self.assertEqual(migrated["outbounds"][-1]["hostname"], "new-peer")
        self.assertEqual(migrated["local_routes"]["applications"], [{"index": 1, "packages": value["groups"][0]}])
        self.assertFalse(any(word in raw for word in (b"old-peer", b"old-path", b"excluded", b"interface_name", b"clash_api")))
        self.assertFalse(any(word in json.dumps(preview) for word in ("example", "new-peer", value["registration"]["setup_key"])))
        self.assertEqual((preview["apps"], preview["installed"]), (3, 2))

    def test_wrong_owner_digest_generation_and_ambiguous_mappings_fail_closed(self):
        for mutation in (
            lambda v: v["render"]["config"]["route"]["rules"].reverse(),
            lambda v: v["status"].update(runningRevision="other"),
            lambda v: v["status"].update(runningProfile=5),
            lambda v: v["event"].update(configSha256="a" * 64),
            lambda v: v["status"].update(state="Stopped"),
            lambda v: v["selected"].update(pick="absent"),
            lambda v: v["registration"].update(hostname="OLD-peer"),
            lambda v: v["registration"].update(management_url="https://other.example.invalid"),
            lambda v: v["groups"].append(v["groups"][0]),
            lambda v: v["resolved"].update({"example.game": 12002}),
            lambda v: v["preferences"].update(proxyApps=True),
            lambda v: v.update(home_mode="tls"),
        ):
            value = example()
            mutation(value)
            with self.assertRaisesRegex(ValueError, "^unverified local route input$") as caught:
                prepare(**value)
            self.assertIsNone(caught.exception.__context__)

    def test_address_sources_are_panel_first_scoped_and_hidden_from_report(self):
        value = example()
        config = value["render"]["config"]
        config["outbounds"][2]["type"] = "vless"
        value["event"]["configSha256"] = fingerprint(config)
        row = {"panel": {"url": "https://panel.example/v1/local/addresses", "token": "A" * 43},
               "direct": {"url": "https://source.example/test", "clientId": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
               "minutes": 60, "slots": [{"index": 2, "key": "b" * 64}]}
        raw, report = prepare(**value, subscriptions=[row])
        self.assertEqual(json.loads(raw)["local_routes"]["subscriptions"], [row])
        self.assertEqual(report["subscriptions"], 1)
        self.assertFalse(any(s in json.dumps(report) for s in ("example", "A" * 43, "aaaa-", "b" * 64)))
        for mutation in (
                lambda r: r.update(mode="direct"),
                lambda r: r["panel"].update(url="https://panel.example/other"),
                lambda r: r["panel"].update(networks=[".".join(map(str, (10, 0, 0, 0))) + "/8"]),
                lambda r: r["direct"].update(clientId=""),
                lambda r: r["direct"].update(url="http://source.example"),
                lambda r: r["slots"][0].update(index=1),
                lambda r: r["slots"].append(r["slots"][0])):
            item = copy.deepcopy(row)
            mutation(item)
            with self.assertRaisesRegex(ValueError, "^unverified local route input$"):
                prepare(**value, subscriptions=[item])

    def test_rejects_duplicate_names_and_non_finite_values(self):
        with self.assertRaises(ValueError):
            json.loads('{"key":1,"KEY":2}', object_pairs_hook=distinct)
        with self.assertRaises(ValueError):
            fingerprint({"number": float("inf")})
