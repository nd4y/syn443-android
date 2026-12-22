import io
from pathlib import Path
import struct
import unittest
from unittest.mock import patch
import warnings
import zipfile

from check_apk import check_apk, native_inventory
from check_native import LOCAL_MODULES, check_go_modules, check_native
from test_check_apk import elf


GO = "go1.26.12"
ADAPTER = "\tdep\tio.syn443/engine-netbird\tv0.0.0\n\t=>\t../engine-netbird\t(devel)\n"
SDK = "\tdep\tgithub.com/netbirdio/netbird\tv0.0.0\n\t=>\t../netbird\t(devel)\n"
BRIDGE = "\tmod\tio.syn443/bridge\t(devel)\n"
BOX = "\tdep\tgithub.com/sagernet/sing-box\tv1.0.0\n\t=>\t../sing-box\t(devel)\n"
SING = "\tdep\tgithub.com/sagernet/sing\tv0.8.10\n\t=>\t../sing\t(devel)\n"
GRAPH = "\tdep\tio.syn443/routegraph\tv0.0.0\n\t=>\t../routegraph\t(devel)\n"
UTLS = "\tdep\tgithub.com/metacubex/utls\tv1.8.4\n\t=>\t../utls\t(devel)\n"
NET = "\tdep\tgolang.org/x/net\tv0.58.0\n\t=>\t../net\t(devel)\n"
INFO = ("libgojni.so: " + GO + "\n\tpath\tio.syn443/bridge/build/arm64/libgojni\n" +
        BRIDGE + SDK + ADAPTER + BOX + SING + GRAPH + UTLS + NET)
X86_INFO = INFO.replace("/arm64/", "/amd64/")


def library(machine):
    data = elf()
    struct.pack_into("<H", data, 18, machine)
    return bytes(data)


ARM, X86 = library(183), library(62)
AAR = [("classes.jar", b"fixture"), ("jni/arm64-v8a/libgojni.so", ARM), ("jni/x86_64/libgojni.so", X86)]
APK = [("lib/arm64-v8a/libgojni.so", ARM), ("lib/x86_64/libgojni.so", X86)]
GRAPHICS = [(f"lib/{abi}/libandroidx.graphics.path.so", data) for abi, data in (
    ("arm64-v8a", ARM), ("x86_64", X86))]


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
            return INFO if inspected[-1] == ARM else X86_INFO

        with patch("check_native.subprocess.check_output", side_effect=metadata):
            inventory = check_native(package(AAR), GO)
            for abi in ("arm64-v8a", "x86_64"):
                self.assertEqual(set(inventory[abi]["modules"]), set(LOCAL_MODULES))
            self.assertNotEqual(inventory["arm64-v8a"]["sha256"], inventory["x86_64"]["sha256"])
            self.assertEqual(check_apk(package(APK + GRAPHICS)), 4)
            self.assertEqual(check_apk(package(APK)), 2)
        self.assertEqual(inspected, [ARM, X86])

    def test_apk_rejects_graphics_only_abis_and_unapproved_engine_targets(self):
        # Older APKs exposed two 32-bit AndroidX directories without a Go runtime.
        # Check inventory rejection before ELF parsing, even with valid ELF64 bytes.
        legacy = [(f"lib/{abi}/libandroidx.graphics.path.so", data)
                  for abi, data in (("armeabi-v7a", ARM), ("x86", X86))]
        for extras in (legacy, [legacy[0]], [legacy[1]],
                       [("lib/riscv64/libandroidx.graphics.path.so", ARM)],
                       legacy + [("lib/x86/libgojni.so", X86)]):
            with self.subTest(entries=[name for name, _ in extras]), self.assertRaisesRegex(
                ValueError, "Unexpected or duplicate native library"
            ):
                check_apk(package(APK + GRAPHICS + extras))

    def test_apk_checks_machine_and_alignment_of_both_graphics_libraries(self):
        for index, (name, data) in enumerate(GRAPHICS):
            misaligned = bytearray(data)
            struct.pack_into("<Q", misaligned, 112, 4096)
            for invalid in (GRAPHICS[1 - index][1], bytes(misaligned)):
                entries = GRAPHICS.copy()
                entries[index] = (name, invalid)
                with self.subTest(name=name), self.assertRaises(ValueError):
                    check_apk(package(APK + entries))

    def test_shared_libraries_and_build_flags_are_not_overlay_engines(self):
        check_go_modules(INFO +
                         "\tdep\tgithub.com/tailscale/wireguard-go\tv0.1.0\n"
                         "\tdep\tgithub.com/tailscale/hujson\tv0.2.0\n"
                         "\tdep\tgithub.com/zerotier/go-ztcentral\tv0.2.0\n"
                         "\tbuild\t-tags=netbird,tailscale.com\n", GO)
        with self.assertRaises(ValueError):
            check_go_modules(INFO.replace("../netbird", "/build path/netbird"), GO)

    def test_all_components_use_the_expected_sources_on_both_abis(self):
        for part in (BRIDGE, BOX, SING, GRAPH, ADAPTER, SDK, UTLS, NET):
            for change in ("", part + part, part.split("\t=>")[0], part.replace("../", "../other/")):
                if part == change:
                    continue
                for index in (0, 1):
                    records = [INFO, X86_INFO]
                    records[index] = records[index].replace(part, change)
                    with self.subTest(part=part, change=change, index=index), patch(
                        "check_native.subprocess.check_output", side_effect=records
                    ), self.assertRaises(ValueError):
                        check_native(package(AAR), GO)

    def test_bridge_target_and_replacement_identity_cannot_be_substituted(self):
        for records in ((X86_INFO, INFO), (INFO, INFO), (X86_INFO, X86_INFO)):
            with patch("check_native.subprocess.check_output", side_effect=records), self.assertRaises(ValueError):
                check_native(package(AAR), GO)
        for bad in (INFO.replace("../sing-box\t(devel)", "github.com/sagernet/sing-box\tv1.0.0"),
                    INFO.replace("../sing\t(devel)", "github.com/sagernet/sing\tv0.8.10"),
                    INFO.replace("v0.8.10", "v0.8.11"),
                    INFO.replace("../netbird", "../sing-box"), INFO.replace("io.syn443/bridge", "gobind"),
                    INFO + "\t=>\t../net\t(devel)\n", INFO + "\tdep\tio.syn443/bridge\tv0.0.0\n"):
            with self.assertRaises(ValueError):
                check_go_modules(bad, GO)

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
            for rows in ((invalid, X86_INFO), (INFO, invalid.replace("/arm64/", "/amd64/"))):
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
                        APK + [("lib/arm64-v8a/libandroidx.graphics.path.so", b"")],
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
