import struct
import unittest

from local_datagram_wire import reply


NONCE = b"0123456789abcdef" * 2
PLAIN = b"SYN443 datagram " + NONCE + b"\n"
NAME = b"\x22" + NONCE + b"-u\x07example\x07invalid\x00"
A = NAME + b"\x00\x01\x00\x01"
AAAA = NAME.replace(b"-u", b"-t") + b"\x00\x1c\x00\x01"
ANSWER = bytes.fromhex("c0 0c 00 01 00 01 00 00 00 3c 00 04 c0 00 02 7b")


def query(question=A, *, txid=7, flags=0x0100, counts=(1, 0, 0, 0)):
    return struct.pack("!6H", txid, flags, *counts) + question


def opt(data=b"", *, kind=41, ttl=0, size=None):
    length = len(data) if size is None else size
    return struct.pack("!BHHIH", 0, kind, 1232, ttl, length) + data


class LocalDatagramWireTest(unittest.TestCase):
    def reject(self, packet, nonce=NONCE, step=1):
        with self.assertRaises(ValueError) as raised:
            reply(packet, nonce, step)
        self.assertEqual(raised.exception.args, ("invalid local datagram",))
        self.assertIsNone(raised.exception.__cause__)
        self.assertIsNone(raised.exception.__context__)

    def test_exact_plain_datagram(self):
        self.assertEqual(reply(PLAIN, NONCE, 0), b"SYN443 received " + NONCE + b"\n")
        for packet in (PLAIN.upper(), PLAIN[:-1] + b"\r\n", PLAIN + b"\x00", query()):
            self.reject(packet, step=0)
        self.reject(PLAIN, b"0" * 32, 0)
        self.reject(PLAIN)

    def test_strict_nonce_step_and_packet_types(self):
        for nonce in (b"", NONCE[:-1], NONCE + b"0", NONCE.upper(), b"g" * 32, b"\xff" * 32):
            self.reject(b"SYN443 datagram " + nonce + b"\n", nonce, 0)
        for nonce in (None, NONCE.decode(), bytearray(NONCE)):
            self.reject(PLAIN, nonce, 0)
        for packet in (None, PLAIN.decode(), bytearray(PLAIN), memoryview(PLAIN)):
            self.reject(packet, step=0)
        for step in (None, -1, 3, 1.0, True, "1"):
            self.reject(query(), step=step)
        self.reject(PLAIN, step=False)

    def test_dns_preserves_id_rd_and_original_question(self):
        for step, question, answer in ((1, A, ANSWER), (2, AAAA, b"")):
            for txid, flags in ((0, 0), (0x1234, 0x0100), (65535, 0)):
                for original in (question, question.upper().replace(b"EXAMPLE", b"eXample")):
                    packet = query(original, txid=txid, flags=flags)
                    header = struct.pack("!6H", txid, 0x8080 | flags, 1, int(bool(answer)), 0, 0)
                    self.assertEqual(reply(packet, NONCE, step), header + original + answer)

    def test_edns0_options_are_checked_and_never_echoed(self):
        data = struct.pack("!HHHH", 12, 0, 65001, 4) + b"data"
        for step, question in ((1, A), (2, AAAA)):
            expected = reply(query(question), NONCE, step)
            for record in (opt(), opt(data, ttl=0x8000)):
                packet = query(question, counts=(1, 0, 0, 1)) + record
                self.assertEqual(reply(packet, NONCE, step), expected)

    def test_wrong_flags_counts_and_question(self):
        for bit in range(16):
            if bit != 8:
                self.reject(query(flags=1 << bit))
        for counts in ((0, 0, 0, 0), (2, 0, 0, 0), (1, 1, 0, 0), (1, 0, 1, 0), (1, 0, 0, 1)):
            self.reject(query(counts=counts))
        self.reject(query(AAAA))
        self.reject(query(), step=2)
        self.reject(query(), nonce=b"0" * 32)
        for bad in (
            A.replace(b"-u", b"-t"), A.replace(b"example", b"examp1e"),
            A.replace(b"invalid", b"invalidx"), A.replace(b"\x22", b"\x21"),
            A[:-4] + AAAA[-4:], A[:-2] + b"\x00\x03", A[:-2] + b"\x00\xff",
        ):
            self.reject(query(bad))

    def test_no_compression_pointers_in_query(self):
        for prefix in (b"\xc0\x0c", b"\xc0\x0e\xc0\x0c", b"\xff\xff", b"\xc0\x00", b"\x40"):
            self.reject(query(prefix + A[len(prefix):]))
        self.reject(query(A.replace(b"\x07example", b"\xc0\x0c")))
        self.reject(query(counts=(1, 0, 0, 1)) + b"\xc0\x0c" + opt()[1:])

    def test_truncation_and_trailing_data(self):
        extra = opt(struct.pack("!HH", 12, 4) + b"\x00" * 4)
        edns = query(counts=(1, 0, 0, 1)) + extra
        for step, packet in ((0, PLAIN), (1, query()), (2, query(AAAA)), (1, edns)):
            for end in range(len(packet)):
                self.reject(packet[:end], step=step)
            self.reject(packet + b"\x00", step=step)

    def test_rejects_non_opt_duplicate_and_malformed_edns(self):
        prefix = query(counts=(1, 0, 0, 1))
        for bad in (
            opt(kind=1), opt(kind=250), opt(ttl=1), opt(ttl=1 << 16), opt(ttl=1 << 24),
            opt(size=65535), opt(b"abc"), opt(b"\x00\x0c\xff\xff"),
            opt(b"\x00\x0c\x00\x00x"), opt() + opt(),
        ):
            self.reject(prefix + bad)
        self.reject(query(counts=(1, 0, 0, 2)) + opt() + opt())
        self.reject(query() + opt())

    def test_ipv4_udp_payload_boundary(self):
        prefix = query(counts=(1, 0, 0, 1))
        length = 65507 - len(prefix) - len(opt()) - 4
        maximum = prefix + opt(struct.pack("!HH", 12, length) + bytes(length))
        self.assertEqual(reply(maximum, NONCE, 1), reply(query(), NONCE, 1))
        self.reject(prefix + opt(struct.pack("!HH", 12, length + 1) + bytes(length + 1)))


if __name__ == "__main__":
    unittest.main()
