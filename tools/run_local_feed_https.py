"""Disposable Actions AVD only. Two synthetic HTTPS origins on one loopback listener."""
import base64
from contextlib import closing, contextmanager
import gzip
import hashlib
import json
from pathlib import Path
import re
import selectors
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import uuid

from run_local_route_import import DRIVER, FixtureError, adb, check_target
from run_local_route_traffic import output, prepare, process, remaining, stage
from run_vpn_process_faults import vpn_stopped

PANEL = "panel.example.invalid"
DIRECT = "access.example.invalid"
ORIGINS = (PANEL, DIRECT, PANEL, PANEL)
# The Android fixture derives its pin independently from hop2 (Java UUID(2, 2)).
MATERIAL = f"vless://{uuid.UUID(int=(2 << 64) | 2)}@_:443?security=tls&sni=proxy.example.invalid#hop2"
EXIT_KEY = hashlib.sha256(MATERIAL.encode("utf-8")).hexdigest()
REQUEST_LIMIT = 4096
FAILURES = frozenset({
    b"unsupported", b"document", b"transport", b"observe", b"journal", b"restore",
    b"capacity", b"cancelled", b"deadline", b"dns", b"tls", b"eof", b"protocol",
})


def certificates(deadline):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    with tempfile.TemporaryDirectory(prefix="syn443-local-feed-") as directory:
        root = Path(directory)
        root.chmod(0o700)

        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=root, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=min(12, remaining(deadline)), check=True)

        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "1",
                "-subj", "/CN=SYN443 ephemeral fixture CA", "-keyout", "ca.key", "-out", "ca.pem",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256", "-subj", "/CN=" + PANEL,
                "-keyout", "leaf.key", "-out", "leaf.csr")
        (root / "leaf.ext").write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n" + f"subjectAltName=DNS:{PANEL},DNS:{DIRECT}\n", encoding="ascii")
        openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-sha256", "-days", "1", "-extfile", "leaf.ext", "-out", "leaf.pem")
        context.load_cert_chain(root / "leaf.pem", root / "leaf.key")
        ca = ssl.PEM_cert_to_DER_cert((root / "ca.pem").read_text(encoding="ascii"))
    # Both signing and leaf key files are gone before the listener starts.
    return context, ca


def validate_request(data, step, port, ca):
    if step not in range(len(ORIGINS)) or len(data) > REQUEST_LIMIT or not data.endswith(b"\r\n\r\n"):
        raise FixtureError("unexpected feed request")
    host = ORIGINS[step]
    path = "/source" if host == DIRECT else "/v1/local/addresses"
    line, *fields = data[:-4].split(b"\r\n")
    if line != f"GET {path} HTTP/1.1".encode("ascii"):
        raise FixtureError("unexpected feed method or path")
    headers = {}
    for field in fields:
        name, separator, value = field.partition(b": ")
        key = name.lower()
        if not separator or key in headers:
            raise FixtureError("invalid or duplicate feed header")
        headers[key] = value
    expected = {b"host": f"{host}:{port}".encode("ascii"), b"connection": b"close",
                b"accept-encoding": b"gzip"}
    if host == DIRECT:
        expected.update({b"accept": b"*/*", b"user-agent": b"SYN443-Subscription/1",
                         b"x-hwid": b"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"})
    else:
        token = base64.urlsafe_b64encode(hashlib.sha256(ca).digest()).rstrip(b"=")
        expected.update({b"accept": b"application/json", b"user-agent": b"SYN443-Address/1",
                         b"authorization": b"Bearer " + token, b"syn443-accept-usage": b"v1"})
    # Exact maps also reject conditional headers, body framing and credentials
    # crossing from one origin to the other, regardless of field-name casing.
    if headers != expected:
        raise FixtureError("unexpected feed headers")


def response(step):
    # Exit addresses are payload only. The runner never resolves or dials them.
    headers = ["HTTP/1.1 200 OK", "Connection: close"]
    if ORIGINS[step] == DIRECT:
        headers.extend(["Content-Type: text/plain", "Content-Encoding: gzip",
                        "Subscription-Userinfo: upload=5; download=7; total=20"])
        body = gzip.compress((MATERIAL.replace("@_", "@8.8.8.8") + "\n").encode("utf-8"), mtime=0)
    else:
        headers.append("Content-Type: application/json")
        if step >= 2:
            age = 60000 if step == 2 else 0
            used = 3 if step == 2 else 19
            headers.extend([f"SYN443-Feed-Age-Ms: {age}", "SYN443-Feed-Access: v1;quota=ok;expires=0",
                            f"SYN443-Feed-Usage: v1;used={used};total=20;ageMs={age}"])
        exit_row = {"key": EXIT_KEY, "server": "9.9.9.9" if step == 3 else "1.1.1.1"}
        body = json.dumps({"version": 1, "exits": [exit_row]}, separators=(",", ":")).encode("ascii")
    headers.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body


def await_issuance(issued_by, deadline):
    """Wait for guest time to reach a fixed upper bound on the new certs' notBefore."""
    end = min(deadline, time.monotonic() + 20)
    for attempt in range(4):
        raw = adb("shell", "date", "+%s", timeout=min(5, remaining(end)))
        if not re.fullmatch(rb"[0-9]{1,12}", raw):
            raise FixtureError("invalid emulator clock")
        lag = issued_by - int(raw)
        if abs(lag) > 15:
            raise FixtureError("emulator clock outside fixture window")
        if lag <= 0:
            return
        if attempt == 3 or lag >= remaining(end):
            break
        # The guest and host clocks are independent. Never adjust either one
        # or retry a connection with a different certificate or verifier.
        time.sleep(lag)
    raise FixtureError("emulator clock did not reach certificate issuance")


@contextmanager
def exchange_stage(step, operation):
    # Only the operation and fixed classifications may enter the public log.
    label = "HTTPS exchange " + str(step + 1) + " " + operation
    with stage(label):
        try:
            yield
        except (ssl.SSLEOFError, ConnectionResetError, BrokenPipeError):
            raise FixtureError(label + " peer closed") from None
        except ssl.SSLError as error:
            reason = {
                "SSLV3_ALERT_BAD_CERTIFICATE": "certificate rejected",
                "SSLV3_ALERT_CERTIFICATE_EXPIRED": "certificate lifetime",
                "SSLV3_ALERT_CERTIFICATE_UNKNOWN": "certificate unknown",
                "TLSV1_ALERT_UNKNOWN_CA": "unknown CA",
            }.get(getattr(error, "reason", None), "TLS error")
            raise FixtureError(label + " " + reason) from None


def exchange(server, context, step, port, ca, deadline):
    if step >= len(ORIGINS):
        raise FixtureError("too many feed requests")
    with exchange_stage(step, "accept"):
        raw = server.accept()[0]
    with raw:
        with exchange_stage(step, "handshake"):
            raw.settimeout(remaining(deadline))
            connection = context.wrap_socket(raw, server_side=True)
        with connection as tls:
            if tls.selected_alpn_protocol() != "http/1.1":
                raise FixtureError("unexpected feed protocol")
            request = bytearray()
            with exchange_stage(step, "read"):
                while b"\r\n\r\n" not in request:
                    tls.settimeout(remaining(deadline))
                    part = tls.recv(REQUEST_LIMIT + 1 - len(request))
                    if not part or len(request) + len(part) > REQUEST_LIMIT:
                        raise FixtureError("missing or oversized feed request")
                    request.extend(part)
            validate_request(bytes(request), step, port, ca)
            with exchange_stage(step, "write"):
                tls.settimeout(remaining(deadline))
                tls.sendall(response(step))


def receipt_match(data):
    lines = [line for line in data.replace(b"\r\n", b"\n").split(b"\n") if line]
    empty_stream = b"INSTRUMENTATION_RESULT: stream="
    if empty_stream in lines[:-1]:
        lines.remove(empty_stream)
    return re.fullmatch(rb"INSTRUMENTATION_RESULT: localFeed=([a-z]+)\n"
                        rb"INSTRUMENTATION_CODE: (-1|0)", b"\n".join(lines))


def receipt(data):
    match = receipt_match(data)
    if match and match.groups() == (b"ok", b"-1"):
        return
    if match and match[1] in FAILURES and match[2] == b"0":
        raise FixtureError("instrumentation rejected " + match[1].decode("ascii"))
    raise FixtureError("unexpected feed instrumentation receipt")


def failed_exchange_detail(child, prefix, deadline):
    # The transport is already closed. A bounded, best-effort drain may
    # explain a peer alert, but a driver success can never erase host failure.
    if len(prefix) >= 4096:
        return ""
    try:
        until = min(deadline, time.monotonic() + 3)
        with closing(output(child, until, 4096 - len(prefix))) as tail:
            match = receipt_match(bytes(prefix) + b"".join(tail))
    except (FixtureError, OSError, subprocess.SubprocessError):
        return ""
    if match and match[1] in FAILURES and match[2] == b"0":
        return " (Android " + match[1].decode("ascii") + ")"
    return ""


def instrument(server, context, ca, deadline):
    port = server.getsockname()[1]
    public_ca = base64.b64encode(ca).decode("ascii")
    if not 1024 <= port <= 65535 or not 1 <= len(public_ca) <= 4096:
        raise FixtureError("invalid local feed arguments")
    issued_by = int(time.time())
    check_target()
    with stage("guest certificate clock"):
        await_issuance(issued_by, deadline)
    # Consume only one ready block at a time. Even a partial stream marker
    # can precede the requests, so draining stdout to EOF here would deadlock.
    with process("am", "instrument", "-w", "-e", "localFeedPort", str(port),
                 "-e", "localFeedCa", public_ca, DRIVER) as child, selectors.DefaultSelector() as selector, \
            closing(output(child, deadline, 4096)) as chunks:
        selector.register(server, selectors.EVENT_READ)
        selector.register(child.stdout, selectors.EVENT_READ)
        step = 0
        data = bytearray()
        while True:
            ready = selector.select(remaining(deadline))
            if not ready:
                raise FixtureError("feed scenario timed out")
            for key, _ in ready:
                if key.fileobj is child.stdout:
                    chunk = next(chunks, None)
                    if chunk is not None:
                        data.extend(chunk)
                        continue
                    receipt(bytes(data))
                    selector.unregister(child.stdout)
                    if step != len(ORIGINS) or selector.select(0):
                        raise FixtureError("feed request count mismatch")
                    return
                server.settimeout(remaining(deadline))
                try:
                    exchange(server, context, step, port, ca, deadline)
                except FixtureError as error:
                    detail = failed_exchange_detail(child, data, deadline)
                    raise FixtureError(str(error) + detail) from None
                step += 1


def run():
    with stage("emulator and VPN preflight"):
        prepare()
        if not vpn_stopped():
            raise FixtureError("VPN must be off before feed trial")
    deadline = time.monotonic() + 120
    with stage("temporary HTTPS certificates"):
        context, ca = certificates(deadline)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        with stage("feed instrumentation"):
            instrument(server, context, ca, deadline)
    check_target()
    if not vpn_stopped():
        raise FixtureError("unexpected VPN after feed trial")
    print("Local HTTPS panel, direct gzip, stale cache and fresh replacement passed", flush=True)


def main():
    try:
        run()
        return 0
    except FixtureError as error:
        # Only fixed messages or allowlisted Android stages reach Actions.
        print("Local HTTPS feed failed:", str(error), file=sys.stderr)
    except Exception:
        print("Local HTTPS feed failed: runner unavailable", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
