"""Small in-memory JVM class fixtures, with no compiler or Android SDK dependency."""

from pathlib import Path
import struct
import tempfile
import unittest

from check_engine_class_boundary import APP, CORE, DEBUG, HOST, UI, core_modules, inspect_class, verify


def u2(*values):
    return struct.pack(">" + "H" * len(values), *values)


def binary(owner, *, classes=(), descriptor=None, signature=None, pair=None, enclosing=None,
           annotation=None, literal=None, service=False):
    pool = []

    def add(tag, payload):
        pool.append(bytes([tag]) + payload)
        return len(pool)

    def text(value):
        raw = value.encode()
        return add(1, u2(len(raw)) + raw)

    def cls(name):
        return add(7, u2(text(name)))

    def attribute(name, body):
        return u2(text(name)) + struct.pack(">I", len(body)) + body

    this = cls(owner)
    parent = cls("android/app/Service" if service else "java/lang/Object")
    for name in classes:
        cls(name)
    if literal:
        add(8, u2(text(literal)))
    if pair:
        add(12, u2(text("callback"), text(pair)))
    attrs = []
    if enclosing:
        attrs.append(attribute("EnclosingMethod", u2(cls(enclosing), 0)))
    if annotation:
        body = u2(1, text("Lfixture/Marker;"), 1, text("value")) + b"c" + u2(text(annotation))
        attrs.append(attribute("RuntimeInvisibleAnnotations", body))
    fields = u2(0)
    if descriptor or signature:
        field = u2(2, text("bridge"), text(descriptor or "Ljava/util/List;"))
        extra = attribute("Signature", u2(text(signature))) if signature else b""
        fields = u2(1) + field + u2(int(bool(extra))) + extra
    return (b"\xca\xfe\xba\xbe" + u2(0, 61, len(pool) + 1) + b"".join(pool)
            + u2(0x21, this, parent, 0) + fields + u2(0, len(attrs)) + b"".join(attrs))


class EngineClassBoundaryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.settings = self.root / "settings.gradle.kts"
        self.settings.write_text('include(":core:decision", ":core:host-lifecycle", ":core:recovery", '
                                 '":core:policy", ":core:observability", ":core:health", ":core:identity", ":app")')
        self.app = self.root / "app/build/engine-boundary/debug"
        for name in UI | DEBUG:
            self.put(self.app, name)
        self.host = self.put(self.app, HOST, service=True, descriptor="Lbridge/Runtime;")
        self.binder = self.put(self.app, HOST + "$binder$1", enclosing=HOST,
                               classes=["bridge/Bridge", "bridge/Protector"])
        for module, marker in CORE.items():
            self.put(self.root / "core" / module / "build/classes/kotlin/main", "io/syn443/" + marker)

    @staticmethod
    def put(root, owner, **options):
        path = root / (owner + ".class")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(binary(owner, **options))
        return path

    def test_host_and_nested_synthetic_are_allowed_in_the_matching_variant(self):
        self.put(self.app, HOST + "$binder$1$start$1", enclosing=HOST + "$binder$1", classes=["go/Seq"])
        self.put(self.app, APP + "R$drawable")
        self.put(self.app, APP + "vpn/IPlatform$Stub$Proxy")
        total = verify(self.root, "debug")
        release = self.app.with_name("release")
        self.app.rename(release)
        with self.assertRaisesRegex(ValueError, "variant"):
            verify(self.root, "release")
        for marker in DEBUG:
            (release / (marker + ".class")).unlink()
        self.assertEqual(total - len(DEBUG), verify(self.root, "release"))
        release.rename(self.app)
        with self.assertRaisesRegex(ValueError, "variant"):
            verify(self.root, "debug")

    def test_generated_resource_class_only_ignores_its_own_identity_in_the_app(self):
        owner = "go/bridge/gojni/R"
        resource = self.put(self.app, owner)
        verify(self.root, "debug")
        for options in (dict(classes=["go/Seq"]), dict(descriptor="Lbridge/Runtime;")):
            self.put(self.app, owner, **options)
            with self.assertRaisesRegex(ValueError, "outside engine host"):
                verify(self.root, "debug")
        self.put(self.app, owner)
        for other in (APP + "ResourceReader", owner + "Other", "go/bridge/gojni/Other"):
            path = self.put(self.app, other, classes=[owner])
            with self.assertRaisesRegex(ValueError, "outside engine host"):
                verify(self.root, "debug")
            path.unlink()
        resource.unlink()
        self.put(self.root / "core/health/build/classes/kotlin/main", owner)
        with self.assertRaisesRegex(ValueError, "outside engine host"):
            verify(self.root, "debug")

    def test_ui_rejects_owners_descriptors_arrays_generics_and_annotation_class_values(self):
        for options in (dict(classes=["bridge/Bridge"]), dict(classes=["[Lgo/Seq;"]),
                        dict(descriptor="[[Lbridge/Runtime;"), dict(pair="(I[Lgo/Seq;)V"),
                        dict(signature="Ljava/util/List<+Lbridge/Protector;>;"),
                        dict(annotation="Lgo/Universe;")):
            with self.subTest(options=options):
                self.put(self.app, APP + "MainActivity", **options)
                with self.assertRaisesRegex(ValueError, "outside engine host"):
                    verify(self.root, "debug")

    def test_strings_field_names_and_unrelated_packages_are_not_dependencies(self):
        for literal in ("bridge/Runtime", "Lgo/Seq;", "bridge.Bridge", "([Lbridge/Protector;)V"):
            self.put(self.app, APP + "admin/AdminActivity", literal=literal,
                     classes=["bridgework/Mode", "google/Feature"], descriptor="Linternal/bridge/Runtime;")
            verify(self.root, "debug")

    def test_host_name_prefix_and_unrelated_nested_classes_cannot_acquire_access(self):
        for name, parent in ((HOST + "Fake", None), (HOST + "Kt", None), (HOST + "$Fake", None),
                             (HOST + "$Fake", APP + "MainActivity"), ("other/EngineHostService", None)):
            with self.subTest(name=name, parent=parent):
                path = self.put(self.app, name, classes=["bridge/Runtime"], enclosing=parent)
                with self.assertRaisesRegex(ValueError, "outside engine host"):
                    verify(self.root, "debug")
                path.unlink()

    def test_missing_host_service_and_empty_or_substituted_inputs_fail_closed(self):
        for options in (dict(service=True), dict(classes=["bridge/Runtime"])):
            self.host.write_bytes(binary(HOST, **options))
            with self.assertRaisesRegex(ValueError, "engine host|Android service"):
                verify(self.root, "debug")
        self.host.write_bytes(binary(HOST, service=True, classes=["bridge/Runtime"]))
        self.binder.unlink()
        with self.assertRaisesRegex(ValueError, "host references"):
            verify(self.root, "debug")
        self.app.rename(self.app.with_name("debugAndroidTest"))
        self.app.mkdir()
        with self.assertRaisesRegex(ValueError, "Empty"):
            verify(self.root, "debug")
        with self.assertRaisesRegex(ValueError, "variant"):
            verify(self.root, "debugAndroidTest")

    def test_all_core_outputs_are_checked_and_test_outputs_cannot_replace_main(self):
        module = self.root / "core/identity/build/classes"
        for language in ("kotlin", "java"):
            rogue = self.put(module / language / "main", "io/syn443/identity/Bad", descriptor="Lgo/Seq;")
            with self.assertRaisesRegex(ValueError, "outside engine host"):
                verify(self.root, "debug")
            rogue.unlink()
        (module / "kotlin/main").rename(module / "kotlin/test")
        self.put(module / "kotlin/main", "io/syn443/identity/Stub")
        with self.assertRaisesRegex(ValueError, "core module: identity"):
            verify(self.root, "debug")

    def test_gradle_module_changes_cannot_silently_skip_production_classes(self):
        baseline = self.settings.read_text()
        for changed in ("", baseline.replace('":core:policy", ', ''), baseline + '\ninclude(":core:future")',
                        baseline.replace('":app"', '":core:future", ":app"')):
            with self.assertRaises(ValueError):
                core_modules(changed)

    def test_truncated_invalid_or_misnamed_classes_are_rejected(self):
        valid = self.host.read_bytes()
        for bad in (b"", b"bad!" + valid[4:], valid + b"extra", valid[:10] + b"\xff" + valid[11:],
                    binary(APP + "Other"), valid[:-1], valid[:19], valid[:8]):
            with self.assertRaises(ValueError):
                inspect_class(bad, HOST)


if __name__ == "__main__":
    unittest.main()
