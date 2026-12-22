import subprocess
import unittest
from unittest.mock import patch
from check_public_data import findings, scan_files, scan_history
from pathlib import Path
import tempfile, zipfile
import io


class PublicDataTest(unittest.TestCase):
    def test_private_addresses(self):
        for octets in ((10, 2, 3, 4), (192, 168, 5, 6), (172, 16, 2, 3), (100, 106, 1, 2)):
            self.assertIn("private-address", findings(".".join(map(str, octets)).encode()))

    def test_documentation_and_loopback(self):
        self.assertFalse(findings(b"100.64.0.0/10"))
        for address in (b"127.0.0.1", b"0.0.0.0", b"192.0.2.4", b"198.51.100.8", b"203.0.113.9"):
            self.assertFalse(findings(address))

    def test_private_domains_and_paths(self):
        self.assertIn("private-domain", findings(("server." + "local").encode()))
        self.assertIn("personal-path", findings(("C:/" + "Users/person/").encode()))
        self.assertFalse(findings(b"/home/runner/work/syn443"))
        self.assertFalse(findings(b"https://example.invalid/path"))
        self.assertFalse(findings(b"kotlinx.coroutines.internal.MainDispatcherFactory"))

    @staticmethod
    def native_image(code, *, flags=6, cpu=62, segment=5, name=b".text", extra=b""):
        import struct
        strings = b"\0" + name + b"\0.shstrtab\0"
        start = 120
        offset = start + len(code)
        table = (offset + len(strings) + 7) & ~7
        data = bytearray(table + 3 * 64)
        struct.pack_into("<16sHHIQQQIHHHHHH", data, 0, b"\x7fELF\x02\x01\x01",
                         3, cpu, 1, 0, 64, table, 0, 64, 56, 1, 64, 3, 2)
        struct.pack_into("<IIQQQQQQ", data, 64, 1, segment, 0, 0, 0, offset, offset, 4096)
        data[start:offset] = code
        data[offset:offset + len(strings)] = strings
        struct.pack_into("<IIQQQQIIQQ", data, table + 64, 1, 1, flags, start, start, len(code), 0, 0, 1, 0)
        struct.pack_into("<IIQQQQIIQQ", data, table + 128, len(name) + 2, 3, 0, 0, offset, len(strings), 0, 0, 1, 0)
        return bytes(data) + extra

    def test_native_instruction_boundary_requires_text_in_an_executable_segment(self):
        from check_public_data import scan_payload
        code = b"\x48\xbfhttps://" + b"\x48\x39\x3a" + b"\x75\x01\0\x48\x40"
        payload = self.native_image(code)
        self.assertIn("credential-url", findings(payload))
        self.assertEqual(scan_payload(payload, "engine"), [])
        for bad in (payload[:140], payload[:-1], self.native_image(code, cpu=183),
                    self.native_image(code, flags=2), self.native_image(code, flags=7),
                    self.native_image(code, name=b".data"), self.native_image(code, segment=4),
                    self.native_image(code.replace(b"\xbf", b"\xbe")),
                    self.native_image(code.replace(b"\x39", b"\x38")),
                    self.native_image(code.replace(b"\0", b"%00")),
                    self.native_image(code.replace(b"\0", b"@\0")),
                    self.native_image(code[:13], extra=code), self.native_image(code[:-1], extra=b"@")):
            self.assertIn(("engine", "credential-url"), scan_payload(bad, "engine"))

    def test_native_instruction_never_conceals_a_second_match(self):
        from check_public_data import scan_payload
        op = b"\x48\xbfhttps://" + b"\x48\x39\x3a"
        code = op + b"\x75\x01\0\x48\x40"
        secret = b"https://" + b"fixture:synthetic@" + b"example.invalid"
        for candidate in (secret, secret + b"\0@", secret.replace(b"fixture", "тест".encode()),
                          secret.replace(b"synthetic", b"a\0b"), op + b"synthetic@example.invalid"):
            for blob in (self.native_image(code + candidate), self.native_image(candidate + code),
                         self.native_image(code, extra=candidate)):
                result = scan_payload(blob, "module")
                self.assertIn(("module", "credential-url"), result)
                self.assertNotIn("synthetic", repr(result))
        data = self.native_image(code, extra=b" server." + b"local ")
        self.assertEqual(scan_payload(data, "module"), [("module", "private-domain")])
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("lib/x86_64/test.so", self.native_image(code, extra=secret))
        self.assertIn(("native.aar:entry-1", "credential-url"), scan_payload(archive.getvalue(), "native.aar"))

    def test_credential_url(self):
        self.assertIn("credential-url", findings(("https://" + "synthetic:placeholder@" + "example.invalid").encode()))
        self.assertFalse(findings(b"https://example.invalid:443/path"))

    def test_native_url_diagnostics_never_clear_a_match_or_print_any_values(self):
        from check_public_data import scan_payload
        prefix = b"\x7fELF\0https://" + b"synthetic:"
        for fragment, shape in ((b"placeholder", "text"), (b"p\0b", "nul-boundary"), (b"p\xffb", "nontext")):
            data = prefix + fragment + b"@example.invalid"
            self.assertEqual(scan_payload(data, "module"), [
                ("module", "credential-url"), ("module", "elf-url-" + shape)])
            self.assertEqual(scan_payload(data[4:], "asset"), [("asset", "credential-url")])
        self.assertEqual(scan_payload(prefix + b"443/path", "module"), [])

    def test_history_scans_deleted_blobs_and_binary_bytes_on_other_refs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.check_output(["git", "-C", str(root), *args])

            git("init", "--quiet", "--initial-branch=main")
            git("config", "user.name", "Synthetic Test")
            git("config", "user.email", "fixture@users.noreply.github.com")
            git("config", "commit.gpgsign", "false")
            sample = root / "probe.txt"
            sample.write_bytes(b"first\nserver." + b"local\nlast\n")
            git("add", "probe.txt")
            git("commit", "--quiet", "-m", "Synthetic history fixture")
            old = git("rev-parse", "HEAD:probe.txt").decode().strip()
            git("rm", "--quiet", "probe.txt")
            git("commit", "--quiet", "-m", "Remove synthetic history fixture")
            git("switch", "--quiet", "-c", "other")
            (root / "probe.bin").write_bytes(b"line\n\0bytes\n")
            git("add", "probe.bin")
            git("commit", "--quiet", "-m", "Synthetic binary fixture")
            binary = git("rev-parse", "HEAD:probe.bin").decode().strip()
            git("switch", "--quiet", "main")
            with patch("check_public_data.ROOT", root):
                self.assertEqual(set(scan_history()), {
                    (old[:12] + ":probe.txt", "private-domain"),
                    (binary[:12] + ":probe.bin", "unreviewed-binary"),
                })

    def test_payload_reports_keep_private_entry_names_out_of_diagnostics(self):
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as child:
            child.writestr("ordinary", "https://" + "fixture:synthetic@" + "example.invalid")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ("sensitive." + "local")
            with zipfile.ZipFile(path, "w") as parent:
                parent.writestr("name\nartifact." + "local", inner.getvalue())
            self.assertEqual(scan_files([path]), [
                ("input-1:file-1", "private-domain"),
                ("input-1:file-1:entry-1", "private-domain"),
                ("input-1:file-1:entry-1:entry-1", "credential-url"),
            ])

    def test_compressed_android_archive_members_are_scanned(self):
        with tempfile.TemporaryDirectory() as directory:
            for suffix in ('.apk', '.aar', '.zip'):
                path = Path(directory) / ('synthetic' + suffix)
                with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
                    archive.writestr('assets/config.txt', 'server.' + 'local')
                self.assertTrue(any(rule == 'private-domain' for _, rule in scan_files([path])))

    def test_elf_symbol_syntax_does_not_hide_real_domains(self):
        symbols = (b'\x7fELF\0type:.eq.' + b'internal/abi.RegArgs\0type:.hash.' + b'internal/profile.functionKey\0'
                   b'time.Time.' + b'Local\0crypto/x509.' + b'local string; crypto/x509.domain string')
        self.assertFalse(findings(symbols))
        self.assertIn('private-domain', findings(symbols + b'\0https://server.' + b'local/path'))
        self.assertIn('private-domain', findings(b'https://time.Time.' + b'Local/path'))

    def test_nested_jar_is_scanned_and_excess_depth_fails_closed(self):
        from check_public_data import scan_payload
        data = b'server.' + b'local'
        for depth in range(4):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
                archive.writestr('payload', data)
            data = buffer.getvalue()
            rules = {rule for _, rule in scan_payload(data, 'synthetic.aar')}
            self.assertIn('archive-depth-exceeded' if depth == 3 else 'private-domain', rules)

    def test_pinned_sdk_help_and_go_metadata_do_not_hide_real_endpoints(self):
        diagnostic = ("Cumulative sum of memory allocated to the heap by the application." +
                      "internal error: attempted to parse unknown event (please report):")
        helpers = ("link-local (169.254." + "0.0/16, fe80::/10) addresses are anonymized too.\n" +
                   "Internal IPv4 addresses are replaced with addresses starting from " +
                   "198.18." + "0.0 and internal IPv6 addresses with addresses starting from 2001:db8:1::")
        symbols = b'tcp.EndpointState.' + b'internal\0github.com/golang-jwt/jwt/v5.NumericDate.' + b'Local\0'
        elf = b'\x7fELF\0' + diagnostic.encode() + helpers.encode() + symbols
        self.assertFalse(findings(elf))
        # Same-looking user configuration/assets still fail, including when
        # appended to an otherwise reviewed ELF containing public SDK help.
        private_ip = '.'.join(map(str, (100,106,1,2))).encode()
        for domain in (b'application.'+b'internal', b'tcp.EndpointState.'+b'internal', b'v5.NumericDate.'+b'Local'):
            self.assertIn('private-domain', findings(elf+b'\0https://'+domain+b'/path'))
        self.assertIn('private-address', findings(elf+b'\0endpoint='+private_ip))
        self.assertIn('private-address', findings(helpers.encode()))
