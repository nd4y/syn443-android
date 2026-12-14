"""Validate one HTTPS observation from a private Android handover collector.

The caller verifies device, APK, TUN owner and probe UID, pins the signed
configuration independently, and runs a fresh TLS request without bypasses.
These predicates perform no I/O and do not compute campaign timing or p95.
"""
from ipaddress import IPv4Address, ip_network
import re


_MAX_SAFE = (1 << 53) - 1
_DENY = ("throw", "unreachable", "prohibit", "blackhole")


def _counter(value, minimum=0):
    return type(value) is int and minimum <= value <= _MAX_SAFE


def _matches(record, **fields):
    """JSON values must match in both type and value, including flags and counters."""
    return type(record) is dict and all(
        type(record.get(key)) is type(value) and record[key] == value
        for key, value in fields.items()
    )


def authorized(auth, revision) -> bool:
    """Require the committed, runtime-authorized assignment in auth-status."""
    return (
        _counter(revision, 1)
        and _matches(auth, phase="POLICY_CACHED")
        and _matches(auth.get("assignedPolicy"), phase="committed", revision=revision,
                     runtimeAuthorized=True, candidateValidated=False)
    )


def ready(status, *, generation, previous_epoch, transport, revision, expected_config) -> bool:
    """Check one status against the expected VPN intent, new link and signed config."""
    return (
        _counter(generation) and _counter(previous_epoch) and _counter(revision, 1)
        and type(transport) is str and transport in ("WIFI", "CELLULAR")
        and type(expected_config) is str and re.fullmatch(r"[0-9a-f]{64}", expected_config) is not None
        and _matches(status, phase="Online", generation=generation, desiredOn=True,
                     engineStateKnown=True, engineActive=True, configRevision=expected_config)
        and status.get("testHealth", False) is False
        and _counter(status.get("networkEpoch"), previous_epoch + 1)
        and _matches(status.get("physicalLink"), transport=transport, ipv4Default=True, ipv4Address=True)
        and _matches(status.get("policy"), phase="committed", activeRevision=revision)
        and status["policy"].get("candidateRevision") is None
        and _matches(status.get("routeHealth"), measurementRevision=expected_config)
    )


def _via_tun(tokens, interface):
    # LinkProperties can include a gateway and a trailing route MTU.
    if len(tokens) >= 2 and tokens[-2] == "mtu" and re.fullmatch(r"[0-9]{1,5}", tokens[-1]):
        tokens = tokens[:-2]
    if len(tokens) == 3 and tokens[0] == "->":
        IPv4Address(tokens[1])  # Reject an invalid gateway rather than guessing the interface.
        return tokens[2] == interface
    return tokens in ([interface], ["dev", interface], ["->", interface])


def _covers(routes, interface, address):
    # All equally specific winners must use the owned TUN. A broader default
    # cannot compensate for a more specific exclusion or conflicting route.
    best = -1
    covered = False
    for item in routes.split(","):
        tokens = item.split()
        denied = bool(tokens) and tokens[0] in _DENY
        if denied:
            tokens = tokens[1:]
        if not tokens or item.count("/") != 1 or not re.fullmatch(r"[^/]+/(0|[1-9][0-9]{0,2})", tokens[0]):
            return False
        network = ip_network(tokens[0])
        if address not in network:
            continue
        via = not denied and _via_tun(tokens[1:], interface)
        if network.prefixlen > best:
            best, covered = network.prefixlen, via
        elif network.prefixlen == best:
            covered = covered and via
    return covered


def _tun_pair(value):
    return (type(value) is tuple and len(value) == 2 and type(value[0]) is str
            and re.fullmatch(r"tun[0-9]{1,12}", value[0]) is not None and type(value[1]) is str)


def confirm_probe(*, before, after, auth, generation, previous_epoch, transport, revision,
                  expected_config, tun_before, tun_after, remote_ip, http_status, tls_verify,
                  curl_exit) -> bool:
    """Confirm one verified 204 from the same new epoch and owned IPv4 TUN.

    Pass two status snapshots around the request, fresh auth-status and two
    (interface, comma-separated LinkProperties Routes contents) tuples.
    The remote address is curl's actual remote_ip. Numeric inputs are integers.
    """
    if not (type(curl_exit) is int and curl_exit == 0 and type(tls_verify) is int and tls_verify == 0
            and type(http_status) is int and http_status == 204 and authorized(auth, revision)):
        return False
    for status in (before, after):
        if not ready(status, generation=generation, previous_epoch=previous_epoch, transport=transport,
                     revision=revision, expected_config=expected_config):
            return False
    if not (before["networkEpoch"] == after["networkEpoch"] and type(remote_ip) is str
            and _tun_pair(tun_before) and _tun_pair(tun_after) and tun_before[0] == tun_after[0]):
        return False
    try:
        address = IPv4Address(remote_ip)
        return (address.is_global and not address.is_multicast and not address.is_reserved
                and all(_covers(routes, name, address) for name, routes in (tun_before, tun_after)))
    except ValueError:
        return False
