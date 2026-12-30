import copy
import json
import unittest
from local_route_fixture import example
from prepare_local_routes import distinct, fingerprint, prepare


class PreparedTransfer(unittest.TestCase):
    def test_running_not_saved_preserves_order_selection_and_absent_packages(self):
        value = example()
        baseline = copy.deepcopy(value)
        raw, preview = prepare(**value)
        self.assertEqual(value, baseline)
        migrated = json.loads(raw)
        for key in ("route", "dns", "endpoints"):
            self.assertEqual(migrated[key], value["render"]["config"][key])
        self.assertEqual(migrated["outbounds"][6]["default"], "lan")
        self.assertEqual(migrated["outbounds"][7]["default"], "pick")
        self.assertEqual(migrated["outbounds"][4]["hostname"], "new-peer")
        self.assertEqual(migrated["local_routes"]["applications"], [{"index": 6, "packages": value["groups"][0]}])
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

    def test_invalid_engine_envelopes_fail_even_with_a_matching_live_digest(self):
        def rejects(mutate):
            value = example()
            config = value["render"]["config"]
            mutate(config)
            value["event"].update(configSha256=fingerprint(config), ruleCount=len(config["route"]["rules"]),
                                  dnsServerCount=len(config["dns"]["servers"]), outboundCount=len(config["outbounds"]))
            with self.assertRaisesRegex(ValueError, "^unverified local route input$") as caught:
                prepare(**value)
            self.assertIsNone(caught.exception.__context__)

        for field in ("tag", "address", "mtu", "type", "stack", "strict_route", "auto_route",
                      "endpoint_independent_nat", "interface_name"):
            rejects(lambda c: c["inbounds"][0].pop(field))
        for key, wrong in (("tag", "lan"), ("tag", " "), ("tag", "a" * 257), ("tag", "a\nb"),
                           ("type", "mixed"), ("stack", "system"), ("extra", True), ("strict_route", 1),
                           ("auto_route", False), ("endpoint_independent_nat", 1), ("mtu", "1500"),
                           ("mtu", True), ("mtu", 1279), ("mtu", 9001)):
            rejects(lambda c: c["inbounds"][0].update({key: wrong}))

        def cidr(a, b, d, length):
            return ".".join(map(str, (a, b, 0, d))) + "/" + str(length)

        for bad in ([], "x", ["::1/28"], [cidr(10, 0, 1, 24)] * 2, ["198.51.100.1/28"],
                    [cidr(10, 0, 1, prefix) for prefix in (24, 28)],
                    *([cidr(*parts)] for parts in ((10, 0, 1, 23), (10, 0, 1, 31), (10, 0, 0, 28), (10, 0, 2, 28),
                                                   (10, 0, 3, 28), (10, 0, 1, "024"), (10, 0, "01", 28),
                                                   (172, 15, 1, 28), (172, 32, 1, 28), (192, 169, 1, 28)))):
            rejects(lambda c: c["inbounds"][0].update(address=bad))
        for parts, mtu in (((10, 0, 1, 24), 1280), ((172, 16, 5, 28), 1500), ((172, 31, 1, 30), 9000),
                           ((192, 168, 253, 30), 9000)):
            value = example()
            config = value["render"]["config"]
            config["inbounds"][0].update(address=[cidr(*parts)], mtu=mtu)
            value["preferences"]["mtu"] = str(mtu)
            value["event"]["configSha256"] = fingerprint(config)
            raw, _ = prepare(**value)
            self.assertEqual(json.loads(raw)["local_routes"]["tun"]["address"], [cidr(*parts)])
        for section, flags in (("route", {"auto_detect_interface": True, "override_android_vpn": True,
                                           "concurrent_dial": False}),
                               ("dns", {"reverse_mapping": True, "independent_cache": True})):
            for field, expected in flags.items():
                rejects(lambda c: c[section].pop(field))
                for wrong in (not expected, int(expected)):
                    rejects(lambda c: c[section].update({field: wrong}))
        for invalid in (
            lambda c: c["route"].update(final="missing"),
            lambda c: c["route"]["rules"][0].update(inbound=["foreign"]),
            lambda c: c["route"]["rules"][3].update(outbound="hop2"),
            lambda c: c["outbounds"][4]["routing_rules"].reverse(),
            lambda c: c["outbounds"][0].update(type="http"),
            lambda c: c["outbounds"][5].update(detour="hop1"),
            lambda c: c["outbounds"][4].update(connection_mode="direct"),
            lambda c: c["outbounds"][4]["routing_rules"][0].update(outbound="pick"),
            lambda c: c["outbounds"][7]["outbounds"].append("exit"),
            lambda c: c["outbounds"][1]["outbounds"].append("missing"),
            lambda c: c["outbounds"][1]["outbounds"].append("hop2"),
            lambda c: c["outbounds"][3].update(tag="hop2"),
            lambda c: c["dns"]["servers"][0].update(tag="inner"),
            lambda c: c["dns"]["rules"][0].update(server="missing"),
            lambda c: c["dns"]["rules"].clear(),
            lambda c: c["dns"].update(final="missing"),
            lambda c: c["endpoints"].append(c["endpoints"][0]),
        ):
            rejects(invalid)
        for network, outbound in ((0, "pick"), (1, "lan")):
            def divert(config):
                config["route"]["rules"][network + 2].update(outbound=outbound)
                config["outbounds"][4]["routing_rules"][network].update(outbound=outbound)
            rejects(divert)

    def test_capture_obeys_the_android_package_and_uid_limits(self):
        def bind(group_sizes, longest=255, last_uid=2_147_483_647):
            item = example()
            config = item["render"]["config"]
            rules = config["route"]["rules"]
            del rules[6]
            groups, owners = [], {}
            for group, size in enumerate(group_sizes):
                packages = ["example.g" + str(group) + ".p" + str(index) for index in range(size)]
                if group == 0:
                    packages[0] = "x." + "a" * (longest - 2)
                ids = list(range(1 + group * 256, 1 + group * 256 + size))
                if group == 0:
                    ids[-1] = last_uid
                rules.append({"user_id": ids, "outbound": "pick"})
                groups.append(packages)
                owners.update(zip(packages, ids))
            item.update(groups=groups, resolved=owners)
            item["event"].update(configSha256=fingerprint(config), ruleCount=len(rules))
            return prepare(**item)[1]

        self.assertEqual(bind([128])["installed"], 128)
        self.assertEqual(bind([1] * 128)["apps"], 128)
        for sizes, extra in (([129], {}), ([1] * 129, {}), ([1], {"longest": 256}),
                             ([1], {"last_uid": 2_147_483_648}), ([1], {"last_uid": True})):
            with self.assertRaisesRegex(ValueError, "^unverified local route input$"):
                bind(sizes, **extra)
        value = example()
        value["groups"][0].extend("example.placeholder" + str(i) for i in range(125))
        self.assertEqual(prepare(**value)[1]["installed"], 2)
        value["groups"][0].append("example.toomany")
        with self.assertRaisesRegex(ValueError, "^unverified local route input$"):
            prepare(**value)

    def test_one_peer_service_has_explicit_consent_and_no_public_target(self):
        value = example()
        original = copy.deepcopy(value)
        default, old_report = prepare(**value)
        self.assertNotIn("peerService", old_report)
        self.assertNotIn("peer_service", json.loads(default)["local_routes"])
        for endpoint in ("192.0.2.21:8443", "198.51.100.2:1", "192.0.2.255:65535"):
            raw, report = prepare(**value, peer_service=endpoint)
            route = json.loads(raw)
            self.assertEqual(route["local_routes"].pop("peer_service"), endpoint)
            self.assertEqual(route, json.loads(default))
            self.assertTrue(report.pop("peerService"))
            self.assertNotIn(endpoint.split(":")[0], json.dumps(report))
            self.assertNotEqual(report.pop("sha256"), old_report["sha256"])
            self.assertEqual(report, {k: v for k, v in old_report.items() if k != "sha256"})
        self.assertEqual(value, original)

    def test_malformed_and_implicit_service_targets_are_refused(self):
        import ipaddress
        link_local = ipaddress.IPv4Address(bytes((169, 254, 0, 1)))
        broadcast = ipaddress.IPv4Address(2**32 - 1)
        for endpoint in ("", "peer.example.invalid:443", "127.0.0.1:1", "224.0.0.1:1", "0.0.0.0:1",
                         f"{link_local}:2", f"{broadcast}:65535", "192.0.02.1:1", "192.0.2.1:01",
                         "192.0.2.1:65536", "192.0.2.1:0", "192.0.2.1:1 ", "192.0.2.1:1\n",
                         "192.0.2.1/32:443", "[::ffff:192.0.2.1]:80", {}, ["192.0.2.1:1"], 1):
            with self.subTest(kind=type(endpoint).__name__):
                with self.assertRaisesRegex(ValueError, "^unverified local route input$") as caught:
                    prepare(**example(), peer_service=endpoint)
                self.assertIsNone(caught.exception.__context__)
        for key in ("peer_service", "local_peer_service"):
            value = example()
            config = value["render"]["config"]
            config["outbounds"][4][key] = "192.0.2.1:1"
            value["event"]["configSha256"] = fingerprint(config)
            with self.assertRaisesRegex(ValueError, "^unverified local route input$"):
                prepare(**value)

    def test_address_sources_are_panel_first_scoped_and_hidden_from_report(self):
        value = example()
        config = value["render"]["config"]
        self.assertEqual(config["outbounds"][2]["type"], "vless")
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

    def test_two_sources_report_distinct_vless_coverage_and_partial_slots(self):
        value = example()
        config = value["render"]["config"]
        outputs = config["outbounds"]
        for number in range(4, 8):
            node = copy.deepcopy(outputs[2])
            node.update(tag=f"hop{number}", server=f"192.0.2.{number}",
                        uuid=node["uuid"][:-1] + str(number))
            outputs.append(node)
            outputs[1]["outbounds"].append(node["tag"])
        value["event"].update(configSha256=fingerprint(config), outboundCount=len(outputs))

        def source(number, positions):
            return {"minutes": 60,
                    "panel": {"url": "https://panel.example/v1/local/addresses", "token": ("A" if number == 1 else "Q") * 43},
                    "direct": {"url": f"https://source{number}.example/feed"},
                    "slots": [{"index": i, "key": f"{i:064x}"} for i in positions]}

        fields = {"vlessTotal", "vlessCovered", "vlessPerSource"}
        _, without = prepare(**value)
        self.assertTrue(fields.isdisjoint(without))
        first = source(1, [8, 0])
        second = source(2, [2, 3, 9, 10, 11])
        for rows, sizes in (([first, second], [2, 5]), ([second, first], [5, 2]),
                            ([first, source(2, [2, 3, 9, 10])], [2, 4])):
            raw, report = prepare(**value, subscriptions=rows)
            self.assertEqual(set(report), set(without) | fields)
            self.assertEqual(report["subscriptions"], 2)
            self.assertEqual(report["vlessTotal"], 7)
            self.assertEqual(report["vlessCovered"], sum(sizes))
            self.assertEqual(report["vlessPerSource"], sizes)
            self.assertTrue(all(type(count) is int for count in
                                [report["vlessTotal"], report["vlessCovered"], *report["vlessPerSource"]]))
            self.assertTrue(json.loads(raw)["local_routes"]["subscriptions"] == rows)
            self.assertFalse(any(text in json.dumps(report) for text in
                                 ("example", "hop", "Q" * 43, first["slots"][0]["key"])))
        for patch in ({"index": 8}, {"index": 1}, {"key": first["slots"][0]["key"]}):
            invalid = copy.deepcopy(second)
            invalid["slots"][0].update(patch)
            with self.assertRaisesRegex(ValueError, "^unverified local route input$"):
                prepare(**value, subscriptions=[first, invalid])

    def test_rejects_duplicate_names_and_non_finite_values(self):
        with self.assertRaises(ValueError):
            json.loads('{"key":1,"KEY":2}', object_pairs_hook=distinct)
        with self.assertRaises(ValueError):
            fingerprint({"number": float("inf")})
