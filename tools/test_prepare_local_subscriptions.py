import base64
import copy
import hashlib
import unittest
from urllib.parse import quote

from prepare_local_subscriptions import select


# Shared with SubscriptionProjectionTest.kt and internal/subscriptions/projection_test.go.
UUID = "01234567-89ab-" + "4def-8123-456789abcdef"
VECTOR_SHA256 = "35bad21a0a8e9c9994b173c859f086111fdffa340aaa17f2d9c458dcee16f6d0"
KEY = VECTOR_SHA256
TAIL = "?security=tls&path=%2Fa#Lab%20X"


def line(host="edge.example", suffix=TAIL, port=443, user=UUID):
    return ("vless://" + user + "@" + host + ":" + str(port) + suffix).encode("utf-8")


def node(**changes):
    return {"type": "vless", "uuid": UUID, "server_port": 443, "server": "edge.example",
            "tag": "Lab X", "tls": {"enabled": True}, **changes}


class SubscriptionSelection(unittest.TestCase):
    def rejected(self, feed, entries, rotate=False):
        with self.assertRaises(ValueError) as failure:
            select(feed, entries, allow_address_rotation=rotate)
        self.assertEqual(failure.exception.args, ("invalid_subscription_selection",))
        self.assertIsNone(failure.exception.__cause__)
        self.assertIsNone(failure.exception.__context__)

    def test_shared_vector_and_both_base64_alphabets(self):
        raw = b"~~~???\r\n" + line("localhost", "#ignored", 22) + b"\r" + line() + "\nДругое".encode()
        raw += b"\n" * ((1 - len(raw)) % 3)
        expected = [{"index": 4, "key": KEY}]
        self.assertEqual(select(raw, {4: node()}), expected)
        for encoder in (base64.b64encode, base64.urlsafe_b64encode):
            wire = encoder(raw)
            self.assertTrue(wire.endswith(b"=="))
            for value in (wire, wire.rstrip(b"=")):
                wrapped = b"\r\n".join(value[i:i + 17] for i in range(0, len(value), 17))
                self.assertEqual(select(wrapped, {4: node()}), expected)
            dirty = wire[:-3] + bytes([wire[-3] + 1]) + b"=="
            for broken in (wire + b"=", wire[:-1], wire + b"!", b" " + wire, dirty, dirty.rstrip(b"=")):
                self.rejected(broken, {4: node()})
        mixed = base64.b64encode(raw).replace(b"+", b"-")
        self.assertTrue(b"-" in mixed and b"/" in mixed)
        self.rejected(mixed, {4: node()})

    def test_preserves_unicode_plus_order_and_exact_wire_bytes(self):
        label = "Точка + 🚀"
        suffix = "/next?a=b+c&d=3#" + quote(label, safe="+")
        other = line("other.example", suffix, 65535, UUID.upper())
        second = node(tag=label, server="other.example", server_port=65535, uuid=UUID.upper())
        entries = {63: second, 0: node()}
        before = copy.deepcopy(entries)
        second_key = hashlib.sha256(line("_", suffix, 65535, UUID.upper())).hexdigest()
        self.assertEqual(select(other + b"\r\n" + line(), entries),
                         [{"index": 0, "key": KEY}, {"index": 63, "key": second_key}])
        self.assertEqual(entries, before)
        self.rejected(line(suffix="#Lab+X"), {0: node()})
        self.assertEqual(len(select(line(suffix="#Lab+X"), {0: node(tag="Lab+X")})), 1)
        self.rejected(line(suffix="#Lab%2520X"), {0: node()})
        self.rejected(line(suffix="#Lab%20X%20"), {0: node()})
        for changed in ("?path=%2Fa&security=tls#Lab%20X", TAIL.replace("%2F", "%2f"), TAIL.replace("%2F", "/")):
            self.assertNotEqual(select(line(suffix=changed), {0: node()})[0]["key"], KEY)

    def test_requires_unique_complete_bindings(self):
        for duplicate in (line(), line("other.example"), line("localhost"), line(""), line("[::1]"),
                          line(port="0443"), line(suffix="#Lab%20X"), line(suffix="#%4Cab%20X")):
            self.rejected(line() + b"\n" + duplicate, {0: node()}, True)
            self.rejected(duplicate + b"\r" + line(), {0: node()})
        self.rejected(line(), {0: node(), 1: node()})
        self.rejected(line(), {0: node(), 1: node(tag="absent")})
        for changed in (line(user=UUID.upper()), line(port=8443), line(suffix="#lab%20X"), line(suffix="?x=1")):
            self.rejected(changed, {0: node()}, True)
        self.assertEqual(select(line(port=8443) + b"\n" + line(), {0: node()}), [{"index": 0, "key": KEY}])

    def test_requires_explicit_same_kind_address_rotation(self):
        for old, new in (("edge.example", "new.example"), ("8.8.8.8", "1.1.1.1")):
            entries = {2: node(server=old)}
            self.rejected(line(new), entries)
            self.assertEqual(select(line(new), entries, allow_address_rotation=True), [{"index": 2, "key": KEY}])
            self.assertEqual(entries[2]["server"], old)
        self.rejected(line("8.8.8.8"), {0: node()}, True)
        self.rejected(line(), {0: node(server="8.8.8.8")}, True)
        for non_boolean in ("yes", 1, None):
            self.rejected(line(), {0: node()}, non_boolean)

    def test_rejects_reserved_and_ambiguous_hosts(self):
        reserved = [(0, 0, 0, 1), (10, 0, 0, 1), (100, 64, 0, 1), (127, 0, 0, 1),
                    (169, 254, 0, 1), (172, 31, 0, 1), (192, 0, 0, 9), (192, 0, 2, 1),
                    (192, 88, 99, 1), (192, 168, 0, 1), (198, 19, 0, 1), (198, 51, 100, 1),
                    (203, 0, 113, 1), (224, 0, 0, 1), (255, 255, 255, 255)]
        for octets in reserved:
            bad = ".".join(map(str, octets))
            self.rejected(line(bad), {0: node(server=bad)})
            self.rejected(line(bad), {0: node(server="8.8.8.8")}, True)
            self.rejected(line("8.8.8.8"), {0: node(server=bad)}, True)
        for bad in ("", "localhost", "sub.example.com", "host.invalid", "host.onion", "host.private", ".".join(("host", "lan")),
                    "dns.ARPA", ".".join(("dns", "local")), "a..example", "upper.EXAMPLE", "host.example.", "host.x",
                    "008.8.8.8", "256.1.1.1", "1.2.3", "[::1]", "name%2Eexample", "private@host.example",
                    "_edge.example", "-bad.example", "a" * 64 + ".example", "edge space.example"):
            self.rejected(line(bad), {0: node(server=bad)})
            self.rejected(line(bad), {0: node()}, True)

    def test_rejects_malformed_input_without_disclosure(self):
        for broken in (b"", None, "private", bytearray(line()), b"\xff\n" + line(),
                       base64.b64encode(b"\xff\n" + line()), b" " + line(), line() + b" ",
                       line(port=0), line(port="0443"), line(port=65536), line(suffix="#"),
                       line(suffix="#Lab%2"), line(suffix="#Lab%ff"), line(suffix="#Lab%20X#other"),
                       line(suffix="?bad=%zz#Lab%20X"), b'{"exits":[]}'):
            self.rejected(broken, {0: node()})
        for changes in ({"type": "direct"}, {"type": "VLESS"}, {"type": "selector"}, {"uuid": "private"},
                        {"server_port": True}, {"server_port": "443"}, {"server_port": 0},
                        {"server_port": 65536}, {"tag": ""}, {"tag": " "}, {"tag": "Lab\nX"}, {"tag": "ю" * 129}):
            self.rejected(line(), {0: node(**changes)})
        for bad in (None, [], {}, {1: None}, {1: {}}, {True: node()}, {"0": node()}, {-1: node()}, {64: node()}):
            self.rejected(line(), bad)

    def test_entrypoint_and_feed_limits(self):
        entries = {i: node(tag="exit" + str(i)) for i in range(64)}
        body = b"\n".join(line(suffix="#exit" + str(i)) for i in entries)
        self.assertEqual(len(select(body, entries)), 64)
        entries[64] = node(tag="extra")
        self.rejected(body + b"\n" + line(suffix="#extra"), entries)
        bounded = line() + b"\n" * (8 * 1024 * 1024 - len(line()))
        self.assertEqual(select(bounded, {0: node()}), [{"index": 0, "key": KEY}])
        self.rejected(bounded + b"\n", {0: node()})
