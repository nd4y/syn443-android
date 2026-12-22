"""Read-only AC12 USB observations. Keep raw device data inside the collector."""

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import re
import secrets
import subprocess
from typing import NamedTuple

from check_endurance_receipt import reject_number, unique
from collect_endurance_receipt import PACKAGE, usb_transport


_CURL_TIMES = ("dns=%{time_namelookup}|tcp=%{time_connect}|tls=%{time_appconnect}|"
               "ttfb=%{time_starttransfer}|total=%{time_total}|")
_STAGES = ("dnsMs", "tcpMs", "tlsMs", "ttfbMs", "totalMs")


def _timings(frame, outcome):
    # curl reports cumulative seconds with six decimal places. Check ordering
    # before rounding so even sub-millisecond inversions remain invalid.
    fields = frame.split("|")
    if len(fields) != len(_STAGES):
        raise ValueError("probe")
    timings = {}
    previous = 0
    missing = False
    for key, field in zip(_STAGES, fields):
        name, _, raw = field.partition("=")
        if name != key[:-2] or not re.fullmatch(r"(?:[0-9]\.[0-9]{6}|10\.000000)", raw):
            raise ValueError("probe")
        # Bound the nine-second request plus one second of scheduling slack.
        micros = int(raw.replace(".", ""))
        if key != "totalMs":
            if micros == 0 and outcome["curl_exit"] != 0 and outcome["http_status"] == 0:
                missing = True
                timings[key] = None
                continue
            if not micros or missing:
                raise ValueError("probe")
        if micros < previous:
            raise ValueError("probe")
        timings[key] = (micros + 999) // 1000
        previous = micros
    return timings


class OwnedTun(NamedTuple):
    """Private witness for a single snapshot. Never export this raw value."""
    net_id: int
    uid: int
    interface: str
    routes: str
    underlay_id: int
    transport: str

    @property
    def identity(self) -> tuple[int, int, str, int, str]:
        return self.net_id, self.uid, self.interface, self.underlay_id, self.transport

    @property
    def tun(self) -> tuple[str, str]:
        return self.interface, self.routes


def _run(transport, *args, probe=False, framed=False):
    try:
        result = subprocess.run(["adb", "-t", transport, "shell", *args],
                                stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=15 if probe else 8, check=False)
        reply = result.stdout.decode("utf-8")
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ValueError("adb") from None
    if probe and result.returncode == 125:
        raise ValueError("probe_uid")
    if result.returncode or len(result.stdout) > 2_097_152 or (result.stderr and not probe):
        raise ValueError("adb")
    return reply if framed else reply.strip()


# Each command must succeed before the next marker is printed. The final
# marker also guards against a truncated stream from the device shell.
_OWNER_COMMAND = (
    r"printf '__SYN443_PM__\n' && "
    f"pm list packages -U --user 0 {PACKAGE} && "
    r"printf '\n__SYN443_VPN__\n' && dumpsys vpn_management && "
    r"printf '\n__SYN443_NET__\n' && dumpsys connectivity && "
    r"printf '\n__SYN443_END__'"
)


def _owner_sections(reply):
    text = reply.replace("\r\n", "\n")
    if "\r" in text or "\0" in text or text.count("__SYN443_") != 4:
        raise ValueError("adb")
    parts = re.split(r"(?m)^__SYN443_([A-Z]+)__$", text)
    if parts[1::2] != ["PM", "VPN", "NET", "END"] or parts[0] or parts[-1]:
        raise ValueError("adb")
    # Some dumpsys failures appear on stdout even when the tool exits zero.
    if re.search(r"(?im)^[ \t]*(?:\*{3} SERVICE [^\n]* DUMP (?:TIMEOUT|FAILED)|Can't find service:|"
                 r"Permission Denial:|Exception occurred while dumping|Error dumping service)", text):
        raise ValueError("adb")
    sections = [section.strip() for section in parts[2:-1:2]]
    if not all(sections):
        raise ValueError("adb")
    return sections


def _agents(connectivity):
    # Event logs may mention previously available networks. Read current rows only.
    return [line.strip() for line in connectivity.splitlines()
            if re.match(r"^\s*NetworkAgentInfo\b", line)]


def _transports(row):
    if row.count("Transports:") != 1:
        return []
    match = re.search(r"\bTransports:\s*([A-Z_]+(?:\|[A-Z_]+)*)\s+Capabilities:", row)
    return match[1].split("|") if match else []


def _networks(connectivity):
    networks = {}
    for row in _agents(connectivity):
        net = re.match(r"NetworkAgentInfo\{network\{([1-9][0-9]{0,4})\}", row)
        if not net or int(net[1]) > 65535 or net[1] in networks or not _transports(row):
            return {}
        networks[net[1]] = row
    return networks


def _connected(row, transport):
    # Only NetworkInfo supplies the state. Names, extras and old routes may
    # still mention a connected network while its agent is disconnecting.
    if row.count("ni{") != 1:
        return False
    header = re.split(r"\s(?:lp|nc)\{", row, maxsplit=1)[0]
    info = re.search(r"\sni\{(WIFI|MOBILE|CELLULAR|VPN)(?:\[[^\[\]{}]*\])?\s+"
                     r"CONNECTED(?:/CONNECTED)?(?:\s+extra:[^{}]*|\s*)\}", header)
    if not info:
        return False
    return ("CELLULAR" if info[1] == "MOBILE" else info[1]) == transport


def _underlay(row):
    if row.count("UnderlyingNetworks:") != 1:
        return None
    match = re.search(r"\bUnderlyingNetworks:\s*\[\s*([1-9][0-9]{0,4})\s*\]", row)
    return match[1] if match else None


def _physical(connectivity, transport):
    defaults = re.findall(r"(?m)^[ \t]*Active default network:[ \t]*(\d+)[ \t]*\r?$", connectivity)
    if len(defaults) != 1:
        return False
    networks = _networks(connectivity)
    active = networks.get(defaults[0], "")
    if "VPN" in _transports(active):
        # If Android reports a VPN default, require its single explicit underlay.
        underlay = _underlay(active)
        if not underlay or not _connected(active, "VPN"):
            return False
        active = networks.get(underlay, "")
    if _transports(active) != [transport] or not _connected(active, transport):
        return False
    # Old Wi-Fi rows can linger after the physical default has already moved to LTE.
    capabilities = re.search(r"\bCapabilities:\s*([A-Z0-9_&]+)\b", active)
    required = {"INTERNET", "NOT_VPN"}
    if transport == "WIFI":
        required.add("VALIDATED")
    return bool(capabilities and required.issubset(capabilities[1].split("&")))


def _covers_shell(value):
    covered = False
    for item in value.split(","):
        bounds = re.fullmatch(r"([0-9]{1,10})(?:-([0-9]{1,10}))?", item.strip())
        if not bounds:
            return False
        start, end = int(bounds[1]), int(bounds[2] or bounds[1])
        if not start <= end <= 2_147_483_647:
            return False
        covered |= start <= 2000 <= end
    return covered


def _owned(uid, management, connectivity):
    users = re.findall(r"(?m)^[ \t]*([0-9]+):[ \t]+(\S+)[ \t]*\r?$", management)
    if users != [("0", PACKAGE)]:
        return None
    section = re.split(r"(?m)^[ \t]*0:[ \t]+io\.syn443\.android[ \t]*\r?$", management)[-1]
    if re.findall(r"(?m)^[ \t]*Active package name:[ \t]*(\S+)[ \t]*\r?$", section) != [PACKAGE]:
        return None
    networks = _networks(connectivity)
    rows = [(net_id, row) for net_id, row in networks.items() if "VPN" in _transports(row)]
    if len(rows) != 1:
        return None
    net_id, row = rows[0]
    if not _connected(row, "VPN"):
        return None
    # A usable default starts the clock even when the VPN still uses the old
    # network. Only credit traffic once the VPN names the expected path.
    underlay = _underlay(row)
    link = networks.get(underlay, "")
    defaults = re.findall(r"(?m)^[ \t]*Active default network:[ \t]*(\d+)[ \t]*\r?$", connectivity)
    if not underlay or defaults not in ([underlay], [net_id]):
        return None
    kinds = _transports(link)
    if kinds not in (["WIFI"], ["CELLULAR"]) or not _connected(link, kinds[0]):
        return None
    transport = kinds[0]
    if set(_transports(row)) not in ({"VPN"}, {"VPN", transport}):
        return None
    for source in (section, row):
        if re.findall(r"\bOwnerUid:\s*(\d+)\b", source) != [uid]:
            return None
        ranges = re.findall(r"\bUids:\s*<\{([^}]+)\}>", source)
        if (source == section or "Uids:" in source) and (len(ranges) != 1 or not _covers_shell(ranges[0])):
            return None
    interfaces = re.findall(r"\bInterfaceName:\s*(\S+)", row)
    routes = re.findall(r"\bRoutes:\s*\[([^\[\]]+)\]", row)
    if (len(interfaces) != 1 or not re.fullmatch(r"tun[0-9]+", interfaces[0])
            or len(routes) != 1 or not routes[0].strip()):
        return None
    return OwnedTun(int(net_id), int(uid), interfaces[0], routes[0], int(underlay), transport)


class UsbReader:
    """Pin the unique authorized USB transport. Never choose a fallback device."""

    def __init__(self, serial):
        if (not isinstance(serial, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", serial)
                or serial.lower().startswith(("adb-", "emulator-"))):
            raise ValueError("serial")
        try:
            self._transport = usb_transport(serial)
        except (OSError, ValueError, subprocess.SubprocessError):
            raise ValueError("usb") from None

    def _read(self, *args):
        return _run(self._transport, *args)

    def _control(self, method):
        reply = self._read("content", "call", "--uri", "content://io.syn443.control", "--method", method)
        match = re.fullmatch(r"Result: Bundle\[\{(?:ok=true, json=(\{.*\})|json=(\{.*\}), ok=true)\}\]", reply)
        if not match:
            raise ValueError("provider")
        try:
            return json.loads(match[1] or match[2], object_pairs_hook=unique,
                              parse_constant=reject_number)
        except (ValueError, RecursionError, OverflowError):
            raise ValueError("provider") from None

    def status(self):
        return self._control("status")

    def auth(self):
        return self._control("auth-status")

    def status_and_auth(self):
        # Request-local futures keep the two responses separate. Join both even
        # on failure so no command can overlap another poll or the HTTPS probe.
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                status = pool.submit(self.status)
                auth = pool.submit(self.auth)
                return status.result(), auth.result()
        except RuntimeError:
            raise ValueError("adb") from None

    def _radio_matches(self, transport):
        if transport not in ("WIFI", "CELLULAR"):
            raise ValueError("transport")
        if transport == "CELLULAR":
            # A device-wide RAT list cannot identify a data SIM if active RATs disagree.
            radios = {rat.strip() for rat in self._read("getprop", "gsm.network.type").split(",")}
            radios -= {"", "Unknown", "UNKNOWN"}
            return bool(radios) and radios <= {"LTE", "LTE+"}
        return True

    def physical(self, transport):
        return self._radio_matches(transport) and _physical(self._read("dumpsys", "connectivity"), transport)

    def owned(self) -> OwnedTun | None:
        return self._owner_snapshot(None)

    def owned_for(self, transport: str) -> OwnedTun | None:
        """Check shell ownership and underlay readiness in one connectivity dump."""
        return self._owner_snapshot(transport) if self._radio_matches(transport) else None

    def _owner_snapshot(self, transport: str | None) -> OwnedTun | None:
        # Always collect fresh evidence, independently before and after each probe.
        reply = _run(self._transport, _OWNER_COMMAND, framed=True)
        packages, management, connectivity = _owner_sections(reply)
        rows = packages.splitlines()
        if any(not re.fullmatch(r"package:[A-Za-z0-9_.]+ uid:[0-9]+", row) for row in rows):
            return None
        uids = [row.partition(" uid:")[2] for row in rows if row.startswith(f"package:{PACKAGE} ")]
        if len(uids) != 1 or not re.fullmatch(r"1[0-9]{4}", uids[0]):
            return None
        owner = _owned(uids[0], management, connectivity)
        if transport is not None and (owner is None or owner.transport != transport
                                      or not _physical(connectivity, transport)):
            return None
        return owner

    def probe(self):
        return self._outcome(self._curl())

    def probe_timed(self):
        """Run one probe. Only the second return value is safe to publish."""
        frame, _, result = self._curl(timed=True).rpartition("|")
        outcome = self._outcome(result, strict=True)
        return outcome, _timings(frame, outcome)

    def _curl(self, *, timed=False):
        # Check the caller in the same device shell before sending any traffic.
        # Report curl's exit in-band so a broken ADB transport cannot look like a curl failure.
        marker = secrets.token_hex(8) + "|" if timed else ""
        prefix = marker + _CURL_TIMES if timed else ""
        reply = _run(self._transport,
                     'uid=$(id -u) && [ "$uid" = 2000 ] || exit 125; '
                     "curl -q -4 --silent --noproxy '*' --proto =https --max-redirs 0 "
                     "--connect-timeout 5 --max-time 9 --output /dev/null "
                     f"--write-out '{prefix}%{{remote_ip}}/%{{http_code}}/%{{ssl_verify_result}}' "
                     'https://www.gstatic.com/generate_204; printf "/%s" "$?"', probe=True, framed=timed)
        if timed and (len(reply) > 160 or not reply.startswith(marker)):
            raise ValueError("probe")
        return reply[len(marker):]

    @staticmethod
    def _outcome(reply, *, strict=False):
        fields, sep, status = reply.rpartition("/")
        if not sep or not re.fullmatch(r"[0-9]{1,3}", status) or int(status) > 255:
            raise ValueError("probe")
        code = int(status)
        match = re.fullmatch(r"([0-9.]{0,15})/([0-9]{3})/([0-9]{1,10})", fields)
        if match:
            if strict and (str(code) != status or str(int(match[3])) != match[3] or
                           not (100 <= int(match[2]) <= 599 or code and match[2] == "000")):
                raise ValueError("probe")
            try:
                address = str(ipaddress.IPv4Address(match[1])) if match[1] or not code else ""
                return dict(remote_ip=address, http_status=int(match[2]), tls_verify=int(match[3]), curl_exit=code)
            except ValueError:
                pass
        if code and not strict:
            return dict(remote_ip="", http_status=0, tls_verify=-1, curl_exit=code)
        raise ValueError("probe")
