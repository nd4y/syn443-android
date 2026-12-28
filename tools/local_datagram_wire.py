"""Strict, socket-free replies for the synthetic IPv4 AVD datagram fixture."""

import struct as _struct


_HEADER = _struct.Struct("!6H")
_OPT = _struct.Struct("!BHHIH")
_OPTION = _struct.Struct("!HH")
_A_ANSWER = _struct.pack("!HHHIH4B", 0xC00C, 1, 1, 60, 4, 192, 0, 2, 123)


def _require(valid: bool) -> None:
    if not valid:
        raise ValueError("invalid local datagram")


def _check_opt(packet: bytes, pos: int) -> None:
    _require(len(packet) - pos >= _OPT.size)
    owner, kind, _, ttl, size = _OPT.unpack_from(packet, pos)
    pos += _OPT.size
    # Root OPT, EDNS version and extended RCODE zero, only DO allowed.
    _require(owner == 0 and kind == 41 and ttl in (0, 0x8000))
    _require(size == len(packet) - pos)
    # Options are opaque. Validate their framing without echoing any data.
    while pos < len(packet):
        _require(len(packet) - pos >= _OPTION.size)
        _, size = _OPTION.unpack_from(packet, pos)
        pos += _OPTION.size
        _require(size <= len(packet) - pos)
        pos += size


def reply(packet: bytes, nonce: bytes, step: int) -> bytes:
    """Reply to the expected probe or reject it without disclosing packet data."""
    _require(type(packet) is bytes and len(packet) <= 65507)
    _require(type(nonce) is bytes and len(nonce) == 32)
    _require(all(c in b"0123456789abcdef" for c in nonce))
    _require(type(step) is int and step in (0, 1, 2))
    if step == 0:
        _require(packet == b"SYN443 datagram " + nonce + b"\n")
        return b"SYN443 received " + nonce + b"\n"

    _require(len(packet) >= _HEADER.size)
    txid, flags, qd, an, ns, ar = _HEADER.unpack_from(packet)
    _require(flags in (0, 0x0100) and (qd, an, ns) == (1, 0, 0) and ar in (0, 1))

    # The sole question has no earlier name to reference. Compare the wire
    # labels directly, never following an untrusted compression pointer.
    label = nonce + (b"-u" if step == 1 else b"-t")
    name = bytes([len(label)]) + label + b"\x07example\x07invalid\x00"
    end = _HEADER.size + len(name) + 4
    question = packet[_HEADER.size:end]
    _require(question[:-4].lower() == name)
    _require(question[-4:] == _struct.pack("!HH", 1 if step == 1 else 28, 1))
    if ar:
        _check_opt(packet, end)
    else:
        _require(end == len(packet))

    header = _HEADER.pack(txid, 0x8080 | flags, 1, int(step == 1), 0, 0)
    return header + question + (_A_ANSWER if step == 1 else b"")
