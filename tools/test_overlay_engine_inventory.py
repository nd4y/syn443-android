import io
from pathlib import Path
import struct
import unittest
from unittest.mock import patch
import warnings
import zipfile

from check_apk import check_apk, native_inventory
from check_native import check_go_modules, check_native
from test_check_apk import elf


GO = "go1.26.12"
ADAPTER = "\tdep\tio.syn443/engine-netbird\tv0.0.0\n\t=>\t../engine-netbird\t(devel)\n"
SDK = "\tdep\tgithub.com/netbirdio/netbird\tv0.0.0\n\t=>\t../netbird\t(devel)\n"
INFO = "libgojni.so: " + GO + "\n\tpath\tgobind\n\tmod\tgobind\t(devel)\n" + SDK + ADAPTER


def library(machine):
    data = elf()
    struct.pack_into("<H", data, 18, machine)
    return bytes(data)


ARM, X86 = library(183), library(62)
AAR = [("classes.jar", b"fixture"), ("jni/arm64-v8a/libgojni.so", ARM), ("jni/x86_64/libgojni.so", X86)]
APK = [("lib/arm64-v8a/libgojni.so", ARM), ("lib/x86_64/libgojni.so", X86)]
GRAPHICS = [(f"lib/{abi}/libandroidx.graphics.path.so", data) for abi, data in (
    ("arm64-v8a", ARM), ("x86_64", X86), ("armeabi-v7a", b"arm32"), ("x86", b"x86"))]


def package(entries):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive, warnings.catch_warnings():
        warnings.filterwarnings("ignore", "Duplicate name:", UserWarning)
        for name, data in entries:
            archive.writestr(name, data)
    stream.seek(0)
    return stream


class OverlayInventoryTest(unittest.TestCase):
    def test_real_member_bytes_reach_go_for_both_abis_and_apk_does_not_require_go(self):
        inspected = []

        def metadata(cmd, *, text):
            self.assertEqual(cmd[:3], ["go", "version", "-m"])
            self.assertTrue(text)
            inspected.append(Path(cmd[3]).read_bytes())
            return INFO

        with patch("check_native.subprocess.check_output", side_effect=metadata):
            check_native(package(AAR), GO)
            self.assertEqual(check_apk(package(APK + GRAPHICS)), 4)
            self.assertEqual(check_apk(package(APK)), 2)
        self.assertEqual(inspected, [ARM, X86])

    def test_shared_libraries_and_build_flags_are_not_overlay_engines(self):
        check_go_modules(INFO +
                         "\tdep\tgithub.com/tailscale/wireguard-go\tv0.1.0\n"
                         "\tdep\tgithub.com/tailscale/hujson\tv0.2.0\n"
                         "\tdep\tgithub.com/zerotier/go-ztcentral\tv0.2.0\n"
                         "\tbuild\t-tags=netbird,tailscale.com\n", GO)
        check_go_modules(INFO.replace("../netbird", "/build path/netbird"), GO)

    def test_development_replacement_cannot_mask_missing_or_unreleased_engines(self):
        for alias in ("../libzt", "/build path/Tailscale", r"..\engine-zerotier"):
            with self.subTest(alias=alias), self.assertRaises(ValueError):
                check_go_modules(INFO + "\tdep\texample.invalid/sdk\tv1.0.0\n"
                                 f"\t=>\t{alias}\t(devel)\t\n", GO)
        for replacement in ("../other", "example.invalid/other"):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                check_go_modules(INFO.replace("../netbird", replacement), GO)

    def test_module_or_remote_replacement_cannot_enable_another_engine(self):
        for name in ("tailscale.com", "github.com/tailscale/tailscale", "github.com/sagernet/tailscale",
                     "github.com/zerotier/ZeroTierOne", "github.com/zerotier/libzt/v2",
                     "io.syn443/engine-tailscale", "io.syn443/engine-zerotier"):
            for kind in ("dep", "=>", "mod"):
                with self.subTest(name=name, kind=kind), self.assertRaises(ValueError):
                    check_go_modules(INFO + f"\t{kind}\t{name}\tv0.1.0\n", GO)

    def test_missing_or_ambiguous_dependency_on_either_abi_is_blocking(self):
        for invalid in ("", INFO.replace(GO, "go1.25.0"), INFO.replace(ADAPTER, ""),
                        INFO.replace(SDK, ""), INFO.replace(SDK, "\tbuild\tgithub.com/netbirdio/netbird\n"),
                        INFO + SDK, INFO + "\tdep\tunversioned\n", INFO + "\tdep\ttailscale.com\tv1.0.0\n"):
            for rows in ((invalid, INFO), (INFO, invalid)):
                with self.subTest(first=rows[0] == invalid), patch(
                    "check_native.subprocess.check_output", side_effect=rows
                ), self.assertRaises(ValueError):
                    check_native(package(AAR), GO)

    def test_missing_duplicate_and_unexpected_native_members_are_blocking(self):
        for entries in (AAR[1:], AAR + [AAR[0]], AAR[:-1], AAR + [AAR[1]],
                        AAR + [("jni/arm64-v8a/libother.so", ARM)], AAR + [GRAPHICS[0]],
                        AAR + [("jni/x86/libgojni.so", X86)]):
            with self.subTest(entries=[n for n, _ in entries]), patch(
                "check_native.subprocess.check_output"
            ) as command, self.assertRaises(ValueError):
                check_native(package(entries), GO)
            command.assert_not_called()
        for entries in (APK[:1] + GRAPHICS, APK + [APK[0]], APK + [GRAPHICS[0]] * 2,
                        APK + [("lib/x86/libgojni.so", X86)], APK + [("assets/other.so", ARM)],
                        APK + [("lib/arm64-v8a/libother.so", ARM)], APK + [("lib/x86_64/foreign.so.1", X86)],
                        APK + [("lib/armeabi-v7a/libandroidx.graphics.path.so", b"")]):
            with self.subTest(entries=[n for n, _ in entries]), self.assertRaises(ValueError):
                check_apk(package(entries))

    def test_member_size_checked_before_extraction(self):
        with zipfile.ZipFile(package(AAR)) as archive:
            entry = archive.getinfo(AAR[1][0])
            entry.file_size = 128 * 1024 * 1024
            self.assertIn(entry.filename, native_inventory(archive, aar=True))
            entry.file_size += 1
            with self.assertRaises(ValueError):
                native_inventory(archive, aar=True)


if __name__ == "__main__":
    unittest.main()
