"""Conservative privacy gate. Findings contain locations/rule names, never values.

This supplements secret scanning and human review; it cannot prove absence of PII.
Run before committing and before every public artifact upload.
"""
import argparse
import ipaddress
from pathlib import Path
import re
import struct
import subprocess
import zipfile
import io

ROOT = Path(__file__).resolve().parent.parent
PATTERNS = {
    "private-domain": re.compile(r"\b(?:[\w-]+\.)+(?:local|lan|internal)(?![\w.-])", re.I),
    "personal-path": re.compile(r"(?:[A-Z]:[\\/](?:Users|SynologyDrive)[\\/]|/home/(?!runner(?:/|\b))[a-z][\w-]+/)", re.I),
    "credential-url": re.compile(r"[a-z][a-z0-9+.-]*://[^\s/\"<>]+:[^\s/\"<>]+@", re.I),
}
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
TEST_NETS = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
FORBIDDEN = re.compile(r"(?:^|/)(?:\.env(?:\..*)?|local\.properties|[^/]*\.(?:jks|keystore|pem|key)|(?:bugreport|logcat|backup|diagnostic-bundle)[^/]*)$", re.I)


def findings(data):
    text = data.decode("utf-8", errors="replace")
    if data.startswith(b"\x7fELF"):
        # Reviewed Go symbol/field spellings, not DNS names. Limit normalization
        # to ELF and exact compiler syntax; ordinary domains in ELF still fail.
        text = text.replace("type:.eq." + "internal/", "type:.eq.<go-internal>/")
        text = text.replace("type:.hash." + "internal/", "type:.hash.<go-internal>/")
        text = text.replace("\0time.Time." + "Local\0", "\0<go-time-method>\0")
        text = text.replace("crypto/x509." + "local string; crypto/x509.domain string", "<go-x509-struct-fields>")
        text = text.replace("tcp.EndpointState." + "internal\0", "tcp.EndpointState.<go-method>\0")
        text = text.replace("github.com/golang-jwt/jwt/v5.NumericDate." + "Local\0", "<go-jwt-time-method>\0")
        # Go/linker rodata concatenates independent public diagnostic strings.
        # Match both sentences, never the hostname-like fragment on its own.
        text = text.replace("Cumulative sum of memory allocated to the heap by the application." +
                            "internal error: attempted to parse unknown event (please report):",
                            "<public-runtime-metric-and-parser-diagnostics>")
        # Exact help text from pinned NetBird client/internal/debug/debug.go;
        # these are public allocation/anonymization descriptions, not endpoints.
        text = text.replace("link-local (169.254." + "0.0/16, fe80::/10) addresses are anonymized too.",
                            "<public-netbird-link-local-help>")
        text = text.replace("Internal IPv4 addresses are replaced with addresses starting from " +
                            "198.18." + "0.0 and internal IPv6 addresses with addresses starting from 2001:db8:1::",
                            "<public-netbird-anonymization-help>")
    result = {name for name, pattern in PATTERNS.items() if pattern.search(text)}
    for match in IPV4.finditer(text):
        # The standard shared-address allocation itself is public documentation.
        # Individual addresses in that range remain forbidden.
        if text[match.start():match.end() + 3] == "100.64.0.0/10":
            continue
        try:
            address = ipaddress.ip_address(match[0])
        except ValueError:
            continue
        if (address.is_private or address in ipaddress.ip_network("100.64.0.0/10")) and not (
            address.is_loopback or address.is_unspecified or any(address in net for net in TEST_NETS)
        ):
            result.add("private-address")
    return result


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def reachable_blobs():
    rows = git("rev-list", "--objects", "--all").decode().splitlines()
    command = ["git", "-C", str(ROOT), "cat-file", "--batch-command"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as batch:
        def request(verb, oid):
            batch.stdin.write(verb + b" " + oid + b"\n")
            batch.stdin.flush()
            header = batch.stdout.readline().split()
            if len(header) != 3 or header[0] != oid:
                raise RuntimeError("Git history object is missing or returned invalid metadata")
            return header[1], int(header[2])

        for row in rows:
            oid, _, name = row.partition(" ")
            reference = oid.encode("ascii")
            kind, size = request(b"info", reference)
            if kind != b"blob":
                continue
            if request(b"contents", reference) != (kind, size):
                raise RuntimeError("Git history blob changed during scan")
            data = batch.stdout.read(size)
            if len(data) != size or batch.stdout.read(1) != b"\n":
                raise RuntimeError("Git history blob was truncated")
            yield oid, name, data
        batch.stdin.close()
        if batch.wait():
            raise RuntimeError("Git history object scan failed")


def scan_history():
    problems = []
    # Every reachable blob, including deleted files and other fetched branches.
    for oid, name, data in reachable_blobs():
        rules = findings(data)
        if FORBIDDEN.search(name) and name != ".env.example":
            rules.add("private-file")
        if b"\0" in data and name != "gradle/wrapper/gradle-wrapper.jar":
            rules.add("unreviewed-binary")
        problems.extend((oid[:12] + ":" + name, rule) for rule in sorted(rules))
    for email in git("log", "--all", "--format=%ae%n%ce").decode().splitlines():
        if email and email != "noreply@github.com" and not email.endswith("@users.noreply.github.com"):
            problems.append(("commit-metadata", "personal-email"))
    problems.extend(("commit-message", rule) for rule in sorted(findings(git("log", "--all", "--format=%B"))))
    return problems


def executable_text(data):
    """Locate a unique file-backed x86-64 .text section in a shared library."""
    if len(data) < 64 or not data.startswith(b"\x7fELF\x02\x01\x01"):
        return None
    kind, cpu, version, _, po, so, _, hs, ps, pn, ss, sn, names = struct.unpack_from(
        "<HHIQQQIHHHHHH", data, 16)
    if ((kind, cpu, version, hs, ps, ss) != (3, 62, 1, 64, 56, 64)
            or not 0 < pn < 65535 or not 0 < names < sn < 65280
            or po < hs or so < hs or po + pn * ps > len(data) or so + sn * ss > len(data)):
        return None

    def section(i):
        return struct.unpack_from("<IIQQQQ", data, so + i * ss)

    _, typ, _, _, strings, size = section(names)
    if typ != 3 or strings + size > len(data) or size < 7:
        return None
    found = []
    for i in range(1, sn):
        name, typ, flags, addr, start, count = section(i)
        if name >= size:
            return None
        if data.startswith(b".text\0", strings + name, strings + size):
            if typ != 1 or flags != 6 or not count or start + count > len(data):
                return None
            found.append((start, count, addr))
    if len(found) != 1:
        return None
    start, count, addr = found[0]
    for table, length in ((0, hs), (po, ps * pn), (so, ss * sn), (strings, size)):
        if start < table + length and start + count > table:
            return None
    for i in range(pn):
        typ, flags, off, va, _, length, mem = struct.unpack_from("<IIQQQQQ", data, po + i * ps)
        if (typ == 1 and flags == 5 and off <= start and start + count <= off + length <= len(data)
                and length <= mem and addr - va == start - off):
            return start, start + count
    return None


def only_instruction_urls(data):
    """Distinguish the Go HTTPS scheme comparison from credentials in native payloads."""
    bounds = executable_text(data)
    if bounds is None:
        return False
    first, last = bounds
    pattern = PATTERNS["credential-url"]
    # A greedy cross-field match must never conceal a second, complete URL.
    if pattern.search(data.decode("utf-8", errors="replace").replace("\0", " ")):
        return False
    # movabs $<eight-byte scheme>, %rdi followed by cmp %rdi, (%rdx).
    # The ModR/M byte 0x3a happens to be an ASCII colon. Only split these
    # instructions when a binary zero precedes any @ in that same field.
    op = b"\x48\xbfhttps://" + b"\x48\x39\x3a"
    split = bytearray(data)
    changed = False
    cursor = first
    while (pos := data.find(op, cursor, last)) != -1:
        cursor = pos + len(op)
        stop = data.find(b"\0", cursor, min(last, cursor + 64))
        if stop < 0 or b"@" in data[cursor:stop]:
            continue
        end = data.find(b"@", stop, min(last, cursor + 96))
        if end < 0 or not pattern.fullmatch(data[pos + 2:end + 1].decode("utf-8", errors="replace")):
            continue
        split[cursor - 3] = 32
        changed = True
    # Re-run the unmodified rule over the entire payload, including .text.
    return changed and not pattern.search(split.decode("utf-8", errors="replace"))


def elf_credential_shape(data):
    """Explain a blocked native library without emitting matched bytes or identifiers."""
    shapes = set()
    for match in PATTERNS["credential-url"].finditer(data.decode("utf-8", errors="replace")):
        value = match.group()
        if "\0" in value:
            shapes.add("nul-boundary")
        elif "\ufffd" in value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            shapes.add("nontext")
        else:
            shapes.add("text")
    return sorted(shapes)


def scan_payload(data, location, depth=0):
    if zipfile.is_zipfile(io.BytesIO(data)):
        if depth >= 3:
            return [(location, "archive-depth-exceeded")]
        problems = []
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            if len(members) > 4096 or sum(m.file_size for m in members) > 256 * 1024 * 1024:
                return [(location, "archive-budget-exceeded")]
            for index, member in enumerate(members, 1):
                # A nested failure must never echo an untrusted entry name in CI.
                child = f"{location}:entry-{index}"
                problems.extend((child, rule) for rule in sorted(findings(member.filename.encode())))
                if not member.is_dir():
                    problems.extend(scan_payload(archive.read(member), child, depth + 1))
        return problems
    rules = findings(data)
    if data.startswith(b"\x7fELF") and "credential-url" in rules:
        shapes = elf_credential_shape(data)
        if shapes == ["nul-boundary"] and only_instruction_urls(data):
            rules.remove("credential-url")
        else:
            rules.update("elf-url-" + shape for shape in shapes)
    return [(location, rule) for rule in sorted(rules)]


def scan_files(paths):
    problems = []
    for argument, path in enumerate(paths, 1):
        files = sorted(p for p in path.rglob("*") if p.is_file()) if path.is_dir() else [path]
        for index, file in enumerate(files, 1):
            location = f"input-{argument}:file-{index}"
            problems.extend((location, rule) for rule in sorted(findings(file.name.encode())))
            problems.extend(scan_payload(file.read_bytes(), location))
    return problems


def scan_staged():
    problems = []
    names = git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").decode().split("\0")
    for name in filter(None, names):
        data = git("show", ":" + name)
        rules = findings(data)
        if FORBIDDEN.search(name) and name != ".env.example":
            rules.add("private-file")
        if b"\0" in data and name != "gradle/wrapper/gradle-wrapper.jar":
            rules.add("unreviewed-binary")
        problems.extend((name, rule) for rule in sorted(rules))
    return problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--history", action="store_true")
    parser.add_argument("--staged", action="store_true")
    parser.add_argument("paths", nargs="*", type=Path)
    args = parser.parse_args()
    if not args.history and not args.staged and not args.paths:
        parser.error("select history or files to scan")
    problems = scan_history() if args.history else []
    if args.staged:
        problems += scan_staged()
    problems += scan_files(args.paths)
    for location, rule in problems:
        print(f"Privacy gate: {rule}: {location}")
    if problems:
        raise SystemExit(1)
    print("Public data privacy gate passed (supplemental heuristic, not a confidentiality guarantee)")


if __name__ == "__main__":
    main()
