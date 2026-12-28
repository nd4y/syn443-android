"""Use select(feed, entrypoints, *, allow_address_rotation=False) offline.

The owner must first review the selected provider lines against the active exits,
including TLS, transport and all other connection settings. Matching a label,
UUID, port and host cannot establish that the remaining options are approved.
Only slot indices and hashes leave this module. No files or network are used.
"""

import base64
import hashlib
import re
from ipaddress import IPv4Address
from urllib.parse import unquote_to_bytes


_LIMIT = 8 * 1024 * 1024
_UUID = rb"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}"
# Recognize an invalid authority before validating it: a second candidate with
# an empty/IPv6 host or a padded port must not be hidden by a valid first line.
_LINK = re.compile(rb"vless://(" + _UUID + rb")@([^/?#]*):([0-9]{1,5})[/?#][!-~]+")
_BAD_ESCAPE = re.compile(rb"%(?![0-9a-fA-F]{2})")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_RESERVED = {"localhost", "local", "internal", "lan", "home", "corp", "private",
             "localdomain", "arpa", "onion", "test", "invalid", "alt", "example.com",
             "example.net", "example.org"}


def _require(condition):
    if not condition:
        raise ValueError


def _body(feed):
    _require(type(feed) is bytes and 0 < len(feed) <= _LIMIT)
    if b"vless://" not in feed:
        compact = feed.replace(b"\r", b"").replace(b"\n", b"")
        alphabet = b"-_" if b"-" in compact or b"_" in compact else None
        padded = compact if b"=" in compact else compact + b"=" * (-len(compact) % 4)
        feed = base64.b64decode(padded, altchars=alphabet, validate=True)
        # Reject mixed alphabets, extra padding and non-zero unused bits.
        _require(feed and base64.b64encode(feed, altchars=alphabet) == padded)
    feed.decode("utf-8", errors="strict")
    return feed


def _host_kind(host):
    _require(type(host) is str and 0 < len(host) <= 253)
    if re.fullmatch(r"[0-9.]+", host):
        ip = IPv4Address(host)
        _require(str(ip) == host)
        # Match the fixed Android / Go projection policy across Python versions.
        a, b, c, _ = ip.packed
        _require(1 <= a <= 223 and a not in (10, 127) and not (
            a == 100 and 64 <= b <= 127 or a == 169 and b == 254 or a == 172 and 16 <= b <= 31 or
            a == 192 and (b == 0 and c in (0, 2) or b == 88 and c == 99 or b == 168) or
            a == 198 and (b in (18, 19) or b == 51 and c == 100) or a == 203 and b == 0 and c == 113
        ))
        return "ipv4"
    parts = host.split(".")
    _require(len(parts) >= 2 and re.fullmatch(r"[a-z]{2,63}", parts[-1]))
    _require(all(_LABEL.fullmatch(part) for part in parts))
    _require(parts[-1] not in _RESERVED and ".".join(parts[-2:]) not in _RESERVED)
    return "dns"


def _select(feed, entrypoints, rotate):
    _require(type(rotate) is bool and type(entrypoints) is dict and 1 <= len(entrypoints) <= 64)
    wanted = {}
    tags = set()
    for index, node in entrypoints.items():
        _require(type(index) is int and 0 <= index < 64 and type(node) is dict and node["type"] == "vless")
        tag, uuid, port, host = node["tag"], node["uuid"], node["server_port"], node["server"]
        _require(type(tag) is str and tag.strip() and len(tag.encode("utf-8")) <= 256 and tag not in tags)
        _require(not any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in tag))
        _require(type(uuid) is str and re.fullmatch(_UUID, uuid.encode("ascii")))
        _require(type(port) is int and 1 <= port <= 65535)
        tags.add(tag)
        wanted[uuid.encode("ascii"), port, tag] = (index, host, _host_kind(host))

    identities = {(uuid, port) for uuid, port, _ in wanted}
    found = {}
    keys = set()
    # Both readers split only on CR/LF. Do not normalize the URI or its query.
    for record in re.finditer(rb"[^\r\n]+", _body(feed)):
        line = record.group()
        match = _LINK.fullmatch(line)
        if not match:
            continue
        uuid, server, wire_port = match.groups()
        port = int(wire_port)
        if (uuid, port) not in identities:
            continue
        _, separator, fragment = line.partition(b"#")
        if not separator or not fragment:
            continue
        _require(b"#" not in fragment and len(fragment) <= 3 * 256 and not _BAD_ESCAPE.search(fragment))
        # Form decoding would incorrectly turn an unescaped plus into a space.
        tag = unquote_to_bytes(fragment).decode("utf-8", errors="strict")
        slot = wanted.get((uuid, port, tag))
        if slot is None:
            continue
        index, approved, kind = slot
        current = server.decode("ascii")
        _require(index not in found and not wire_port.startswith(b"0"))
        _require(_host_kind(current) == kind and (rotate or current == approved))
        _require(not _BAD_ESCAPE.search(line, match.end(3)))
        start, end = match.span(2)
        key = hashlib.sha256(line[:start] + b"_" + line[end:]).hexdigest()
        _require(key not in keys)
        keys.add(key)
        found[index] = key
    _require(found.keys() == entrypoints.keys())
    return [{"index": index, "key": found[index]} for index in sorted(found)]


def select(feed: bytes, entrypoints: dict[int, dict], *, allow_address_rotation: bool = False) -> list[dict]:
    """Return reviewed LocalSubscription slots in outbound-index order.

    Each selected VLESS exit needs exactly one matching line. Opting into
    rotation permits a different public IPv4 or a different eligible DNS name
    only within the original host class. It grants no other configuration change.
    """
    try:
        return _select(feed, entrypoints, allow_address_rotation)
    except Exception:
        # Decoding errors can include the original provider data. Leave the
        # handler before raising so neither cause nor context retains it.
        pass
    raise ValueError("invalid_subscription_selection")
