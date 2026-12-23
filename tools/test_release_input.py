from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import xml.etree.ElementTree as ET

from release_input import ANDROID, PACKAGE, inspect_manifest, inspect_vpn_service, main


class ReleaseInputTests(unittest.TestCase):
    def setUp(self):
        self.metadata = {"versionCode": 17, "versionName": "0.2.1"}
        self.manifest = ET.fromstring("""<manifest xmlns:android="http://schemas.android.com/apk/res/android"
            package="io.syn443.android" android:versionCode="17" android:versionName="0.2.1">
          <uses-sdk android:minSdkVersion="29" android:targetSdkVersion="37"/>
          <application android:allowBackup="false">
            <provider android:name=".vpn.ControlProvider" android:authorities="io.syn443.control" android:exported="false"/>
            <provider android:name=".vpn.OperatorReadProvider" android:authorities="io.syn443.operator.read" android:permission="android.permission.DUMP"
              android:process=":controller" android:grantUriPermissions="false" android:exported="true"/>
            <service android:name=".vpn.TunnelService" android:permission="android.permission.BIND_VPN_SERVICE"
              android:exported="true" android:process=":controller">
              <intent-filter><action android:name="android.net.VpnService"/></intent-filter>
            </service>
            <service android:name=".vpn.EngineHostService" android:exported="false" android:process=":engine"/>
            <service android:name=".vpn.VpnTileService" android:permission="android.permission.BIND_QUICK_SETTINGS_TILE"
              android:exported="true">
              <intent-filter><action android:name="android.service.quicksettings.action.QS_TILE"/></intent-filter>
            </service>
          </application></manifest>""")

    def inspect(self):
        return inspect_manifest(ET.tostring(self.manifest), self.metadata)

    def test_inspects_packaged_versions_and_private_control_provider(self):
        self.assertEqual({"minSdk": 29, "targetSdk": 37}, self.inspect())
        self.manifest.find("application/provider").set(ANDROID+"name", PACKAGE+".vpn.ControlProvider")
        self.assertEqual(29, self.inspect()["minSdk"])

    def test_single_vpn_owner_uses_exact_component_name(self):
        vpn = self.manifest.find("application/service")
        vpn.set(ANDROID + "enabled", "true")
        for name in (".vpn.TunnelService", PACKAGE + ".vpn.TunnelService"):
            vpn.set(ANDROID + "name", name)
            with self.subTest(name=name):
                self.assertEqual(29, self.inspect()["minSdk"])
        for name in ("TunnelService", "vpn.TunnelService", ".TunnelService", "other.vpn.TunnelService", ""):
            vpn.set(ANDROID + "name", name)
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.inspect()

    def test_vpn_owner_requires_system_binding_action_and_availability(self):
        app = self.manifest.find("application")
        vpn = app.find("service")
        action = vpn.find("intent-filter/action")
        for node, key, value in (
                (app, "enabled", "false"), (vpn, "enabled", "false"), (vpn, "enabled", "@bool/enabled"),
                (vpn, "exported", "false"), (vpn, "exported", None), (vpn, "permission", None),
                (action, "name", "android.net.OtherService")):
            original = dict(node.attrib)
            if value is None:
                del node.attrib[ANDROID + key]
            else:
                node.set(ANDROID + key, value)
            with self.subTest(node=node.tag, key=key, value=value), self.assertRaises(ValueError):
                self.inspect()
            node.attrib.clear()
            node.attrib.update(original)
        vpn.remove(vpn.find("intent-filter"))
        with self.assertRaises(ValueError):
            self.inspect()
        app.remove(vpn)
        with self.assertRaises(ValueError):
            self.inspect()

    def test_other_vpn_declarations_are_rejected_even_if_disabled_or_incomplete(self):
        app = self.manifest.find("application")
        for name, permission, action, enabled in (
                (".Other", True, True, "true"), ("Other", True, False, "true"),
                ("external.Other", False, True, "true"), (".Other", True, True, "false"),
                (PACKAGE + ".vpn.TunnelService", False, False, "false")):
            service = ET.SubElement(app, "service", {
                ANDROID + "name": name, ANDROID + "enabled": enabled,
                ANDROID + "exported": "true" if permission and action else "false",
            })
            if permission:
                service.set(ANDROID + "permission", "android.permission.BIND_VPN_SERVICE")
            if action:
                ET.SubElement(ET.SubElement(service, "intent-filter"), "action",
                              {ANDROID + "name": "android.net.VpnService"})
            with self.subTest(name=name, permission=permission, action=action, enabled=enabled):
                with self.assertRaises(ValueError):
                    self.inspect()
                with self.assertRaises(ValueError):
                    inspect_vpn_service(ET.tostring(self.manifest))
            app.remove(service)
        app.set(ANDROID + "permission", "android.permission.BIND_VPN_SERVICE")
        with self.assertRaises(ValueError):
            self.inspect()

    def test_debug_vpn_check_cannot_produce_release_inventory(self):
        app = self.manifest.find("application")
        app.set(ANDROID + "debuggable", "true")
        ET.SubElement(app, "service", {ANDROID + "name": ".HostProbeService"})
        with self.assertRaises(ValueError):
            self.inspect()
        with TemporaryDirectory() as directory:
            path = Path(directory) / "debug.xml"
            path.write_bytes(ET.tostring(self.manifest))
            main(["--check-vpn-service", str(path)])
            output = Path(directory) / "inventory.json"
            for args in ([str(path)], [str(path), "a" * 40],
                         ["--check-vpn-service", str(path), "a" * 40, str(output)]):
                with self.subTest(args=args), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
                    main(args)
                self.assertEqual(2, error.exception.code)
            self.assertFalse(output.exists())
            app.find("service").set(ANDROID + "exported", "false")
            path.write_bytes(ET.tostring(self.manifest))
            with self.assertRaises(ValueError):
                main(["--check-vpn-service", str(path)])

    def test_release_shell_diagnostics_cannot_expand_its_manifest_permissions(self):
        provider = self.manifest.findall("application/provider")[1]
        for key, value in (("permission", ""), ("readPermission", "android.permission.INTERNET"),
                           ("writePermission", "android.permission.INTERNET"), ("grantUriPermissions", "true"),
                           ("process", ":engine"), ("authorities", "extra;io.syn443.operator.read")):
            previous = dict(provider.attrib)
            provider.set(ANDROID + key, value)
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.inspect()
            provider.attrib.clear()
            provider.attrib.update(previous)
        for name in ("path-permission", "grant-uri-permission"):
            child = ET.SubElement(provider, name)
            with self.assertRaises(ValueError):
                self.inspect()
            provider.remove(child)

    def test_rejects_debug_backup_test_or_cleartext_flags(self):
        app = self.manifest.find("application")
        for name in ("allowBackup", "debuggable", "testOnly", "usesCleartextTraffic"):
            with self.subTest(name=name):
                app.set(ANDROID+name, "true")
                with self.assertRaises(ValueError):
                    self.inspect()
                app.set(ANDROID+name, "false")

    def test_rejects_debug_providers_services_and_instrumentation(self):
        app = self.manifest.find("application")
        for component, attributes in (
                ("service", {"name": ".HostProbeService"}),
                ("service", {"name": ".EarlyEngineProbeService"}),
                ("service", {"name": "HostProbeService"}),
                ("provider", {"name": ".Fixture", "authorities": "extra;io.syn443.chat.fixture"})):
            node = ET.SubElement(app, component, {ANDROID+k: v for k,v in attributes.items()})
            with self.assertRaises(ValueError):
                self.inspect()
            app.remove(node)
        ET.SubElement(self.manifest, "instrumentation")
        with self.assertRaises(ValueError):
            self.inspect()

    def test_rejects_mismatched_output_and_weakened_component_boundaries(self):
        changes = [(self.manifest, "versionCode", "18"), (self.manifest, "versionName", "other"),
                   (self.manifest.find("uses-sdk"), "minSdkVersion", "30"),
                   (self.manifest.find("uses-sdk"), "targetSdkVersion", "28"),
                   (self.manifest.find("application/provider"), "exported", "true"),
                   (self.manifest.find("application/service"), "permission", "wrong")]
        for element, key, replacement in changes:
            with self.subTest(key=key):
                name = ANDROID + key
                original = element.attrib[name]
                element.set(name, replacement)
                with self.assertRaises(ValueError):
                    self.inspect()
                element.set(name, original)
