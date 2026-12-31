"""Verify the gomobile boundary on pre-D8 production classes, never on test outputs."""

import argparse
from pathlib import Path
import re
import struct


APP = "io/syn443/android/"
HOST = APP + "vpn/EngineHostService"
UI = {APP + name for name in ("MainActivity", "admin/AdminActivity", "vpn/EngineConfig", "vpn/TunnelService")}
DEBUG = {APP + name for name in ("HostProbeService", "EarlyEngineProbeService", "TrialFixtureVpnService")}
CORE = {
    "decision": "decision/Decision",
    "host-lifecycle": "host/HostFence",
    "health": "health/NetworkProbe",
    "recovery": "recovery/RouteScope",
    "observability": "observability/EventClock",
    "policy": "policy/Policy",
    "identity": "identity/LoginRecovery",
}


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, size):
        start = self.pos
        self.pos += size
        if self.pos > len(self.data):
            raise ValueError("Truncated class")
        return self.data[start:self.pos]

    def u1(self):
        return self.take(1)[0]

    def u2(self):
        return int.from_bytes(self.take(2), "big")

    def u4(self):
        return int.from_bytes(self.take(4), "big")

    def finish(self):
        if self.pos != len(self.data):
            raise ValueError("Trailing class data")


def inspect_class(data, owner):
    """JVMS 4.4-4.7. Follow typed indexes, never search arbitrary Utf8/string constants."""
    reader = Reader(data)
    if reader.u4() != 0xCAFEBABE:
        raise ValueError("Invalid class magic")
    reader.u2()  # minor
    if reader.u2() < 45:
        raise ValueError("Invalid class version")
    count = reader.u2()
    pool = [None]
    widths = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4,
              15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}
    while len(pool) < count:
        tag = reader.u1()
        if tag != 1 and tag not in widths:
            raise ValueError("Unknown constant pool tag")
        pool.append((tag, reader.take(reader.u2() if tag == 1 else widths[tag])))
        if tag in (5, 6):
            pool.append(None)
    if len(pool) != count:
        raise ValueError("Invalid constant pool size")

    def get(index, tag):
        if not 0 < index < count or not pool[index] or pool[index][0] != tag:
            raise ValueError("Invalid constant pool reference")
        return pool[index][1]

    def class_name(index):
        return get(int.from_bytes(get(index, 7), "big"), 1)

    refs = set()
    parents = set()

    def descriptor(index):
        # Include arrays, method parameters/returns, generic arguments and bounds.
        refs.update(re.findall(rb"L([^;<.:()]+)", get(index, 1)))

    for index, item in enumerate(pool):
        if not item:
            continue
        tag, value = item
        if tag == 7:  # Class, including class literals and instruction owners
            name = class_name(index)
            if name.startswith(b"["):
                descriptor(int.from_bytes(value, "big"))
            else:
                refs.add(name)
        elif tag in (12, 16):  # NameAndType, MethodType
            descriptor(int.from_bytes(value[-2:], "big"))
        elif tag in (9, 10, 11):
            cls, pair = struct.unpack(">HH", value)
            get(cls, 7)
            get(pair, 12)

    reader.u2()  # access
    this = reader.u2()
    if class_name(this) != owner.encode("utf-8"):
        raise ValueError("Class/path mismatch")
    superclass = class_name(reader.u2())
    if owner == HOST and superclass != b"android/app/Service":
        raise ValueError("Engine host is not an Android service")
    for _ in range(reader.u2()):
        class_name(reader.u2())

    def annotation(r):
        descriptor(r.u2())
        for _ in range(r.u2()):
            get(r.u2(), 1)
            element(r)

    def element(r):
        kind = r.take(1)
        if kind == b"@":
            annotation(r)
        elif kind == b"[":
            for _ in range(r.u2()):
                element(r)
        elif kind in (b"c", b"e"):
            descriptor(r.u2())
            if kind == b"e":
                get(r.u2(), 1)
        elif kind in b"BCDFIJSZs":
            r.u2()  # Includes Kotlin metadata strings and user text.
        else:
            raise ValueError("Invalid annotation element")

    def type_annotation(r):
        # JVMS 4.7.20: skip the typed target and its path, then read the annotation.
        target = r.u1()
        if target in (0, 1, 0x16):
            r.take(1)
        elif target in (0x10, 0x11, 0x12, 0x17) or 0x42 <= target <= 0x46:
            r.take(2)
        elif target in (0x40, 0x41):
            r.take(6 * r.u2())
        elif 0x47 <= target <= 0x4B:
            r.take(3)
        elif target not in (0x13, 0x14, 0x15):
            raise ValueError("Invalid type annotation target")
        r.take(2 * r.u1())
        annotation(r)

    def attributes(r):
        for _ in range(r.u2()):
            kind = get(r.u2(), 1)
            part = Reader(r.take(r.u4()))
            if kind == b"Signature":
                descriptor(part.u2())
            elif kind == b"Code":
                part.take(4)
                part.take(part.u4())
                part.take(8 * part.u2())
                attributes(part)
            elif kind in (b"LocalVariableTable", b"LocalVariableTypeTable"):
                for _ in range(part.u2()):
                    part.take(6)
                    descriptor(part.u2())
                    part.u2()
            elif kind == b"Record":
                members(part)
            elif kind in (b"RuntimeVisibleAnnotations", b"RuntimeInvisibleAnnotations"):
                for _ in range(part.u2()):
                    annotation(part)
            elif kind in (b"RuntimeVisibleParameterAnnotations", b"RuntimeInvisibleParameterAnnotations"):
                for _ in range(part.u1()):
                    for _ in range(part.u2()):
                        annotation(part)
            elif kind in (b"RuntimeVisibleTypeAnnotations", b"RuntimeInvisibleTypeAnnotations"):
                for _ in range(part.u2()):
                    type_annotation(part)
            elif kind == b"AnnotationDefault":
                element(part)
            elif kind in (b"NestHost", b"EnclosingMethod"):
                parents.add(class_name(part.u2()))
                if kind == b"EnclosingMethod":
                    part.u2()
            elif kind == b"InnerClasses":
                for _ in range(part.u2()):
                    inner, outer = part.u2(), part.u2()
                    part.take(4)
                    if inner == this and outer:
                        parents.add(class_name(outer))
            else:
                continue  # Other attributes are length-delimited; class indexes already covered.
            part.finish()

    def members(r):
        for _ in range(r.u2()):
            if r is reader:
                r.u2()  # access flags absent on record components
            get(r.u2(), 1)
            descriptor(r.u2())
            attributes(r)

    members(reader)  # fields
    members(reader)  # methods
    attributes(reader)
    reader.finish()
    return {ref for ref in refs if ref.startswith((b"bridge/", b"go/"))}, parents


def core_modules(settings):
    includes = re.findall(r"^\s*include\b(.*)$", settings, re.MULTILINE)
    if len(includes) != 1 or not re.fullmatch(r'\(\s*":[\w:-]+"(?:\s*,\s*":[\w:-]+")*\s*,?\s*\)\s*', includes[0]):
        raise ValueError("Review changed Gradle module declarations")
    modules = re.findall(r'"([^"]+)"', includes[0])
    if len(set(modules)) != len(modules) or set(modules) != {":app", *(":core:" + m for m in CORE)}:
        raise ValueError("Review production class markers for changed Gradle modules")
    return CORE


def verify(root, variant):
    if variant not in ("debug", "release"):
        raise ValueError("Expected a production variant")
    root = Path(root).resolve(strict=True)
    modules = core_modules((root / "settings.gradle.kts").read_text(encoding="utf-8"))
    seen = set()
    host_refs = set()

    def scan(directory, app=False, required=True):
        if not directory.is_dir() or directory.resolve() != directory:
            raise ValueError(f"Missing or redirected class directory: {directory}")
        found = set()
        for path in directory.rglob("*"):
            if path.is_symlink() or path.suffix in (".jar", ".aar"):
                raise ValueError(f"Expected unpacked production classes: {path}")
            if path.suffix != ".class":
                continue
            owner = path.relative_to(directory).as_posix()[:-6]
            if owner in seen or not path.is_file():
                raise ValueError(f"Duplicate or invalid class: {owner}")
            seen.add(owner)
            found.add(owner)
            try:
                refs, parents = inspect_class(path.read_bytes(), owner)
            except ValueError as exc:
                raise ValueError(f"{owner}: {exc}") from exc
            # AGP contributes the empty AAR resource class to PROJECT.
            # Its own CONSTANT_Class names the resource package, not a call
            # into gomobile. Retain every other reference, including from R.
            if app and owner == "go/bridge/gojni/R":
                refs.discard(owner.encode("ascii"))
            if owner == HOST and b"bridge/Runtime" not in refs:
                raise ValueError("Missing engine host runtime")
            if not refs:
                continue
            nested = owner.startswith(HOST + "$") and any(
                (parent == HOST.encode() or parent.startswith((HOST + "$").encode()))
                and owner.encode().startswith(parent + b"$") for parent in parents)
            if not app or not (owner == HOST or nested):
                raise ValueError(f"Gomobile reference outside engine host: {owner}")
            host_refs.update(refs)
        if required and not found:
            raise ValueError(f"Empty class directory: {directory}")
        return found

    app = scan(root / "app/build/engine-boundary" / variant, app=True)
    if not (UI | {HOST}) <= app or (app & DEBUG) != (DEBUG if variant == "debug" else set()):
        raise ValueError("Missing app classes or incorrect production variant")
    if not {b"bridge/Runtime", b"bridge/Bridge", b"bridge/Protector"} <= host_refs:
        raise ValueError("Missing engine host references")
    for name, marker in modules.items():
        module = root / "core" / name
        classes = module / "build/classes"
        kotlin = scan(classes / "kotlin/main")
        if "io/syn443/" + marker not in kotlin:
            raise ValueError(f"Missing compiled core module: {name}")
        java = classes / "java/main"
        java_sources = any((module / "src/main").rglob("*.java"))
        if java.is_symlink() or java.exists() or java_sources:
            scan(java, required=java_sources)
    return len(seen)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant", choices=("debug", "release"))
    variant = parser.parse_args().variant
    total = verify(Path(__file__).resolve().parents[1], variant)
    print(f"Checked {total} production classes for {variant} engine host isolation")
