"""Single-session HTTPS ingress for the disposable native administrator fixture."""

import base64
import contextlib
from email.utils import formatdate
import hashlib
import http.client
import json
import re
import socket
import socketserver
import ssl
import threading
from urllib.parse import parse_qsl


LOOPBACK = "127.0.0.1"
REALM = "/realms/syn443-test"
GATEWAY_FAILURES = frozenset((
    "gateway_request", "gateway_route", "gateway_tls", "gateway_upstream", "gateway_response",
    "gateway_redirect", "gateway_delivery", "gateway_timeout", "gateway_sequence",
))
_OIDC = REALM + "/protocol/openid-connect"
_AUTH = _OIDC + "/auth"
_LOGIN = REALM + "/login-actions/authenticate"
_TOKEN = _OIDC + "/token"
_CLIENT = "syn443-control-mobile"
_CALLBACK = "syn443://admin/oauth/callback"
_FLOW = (REALM + "/.well-known/openid-configuration", _OIDC + "/certs",
         _AUTH, _LOGIN, _LOGIN, _LOGIN, _TOKEN, _TOKEN)
_REQUEST_HEADERS = {"host", "connection", "accept", "accept-encoding", "user-agent", "cookie",
                    "content-type", "content-length", "cache-control", "dpop"}
_HEADER = re.compile(r"[A-Za-z0-9-]{1,64}")
_MAX_HEADERS = 16384
_MAX_FORM = 8192


def origin(port):
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("Invalid fixture port")
    return f"https://{LOOPBACK}:{port}"


def _require(condition):
    if not condition:
        raise ValueError("Invalid fixture exchange")


def _request(stream, public):
    left = _MAX_HEADERS

    def line():
        nonlocal left
        data = stream.readline(left + 1)
        left -= len(data)
        _require(left >= 0 and data.endswith(b"\r\n") and all(32 <= c < 127 for c in data[:-2]))
        return data[:-2].decode("ascii")

    method, target, version = line().split(" ")
    _require(version == "HTTP/1.1" and method in ("GET", "POST") and len(target) <= 8192 and "#" not in target)
    headers = {}
    while field := line():
        name, sep, value = field.partition(":")
        name, value = name.lower(), value.strip()
        _require(sep and name in _REQUEST_HEADERS and value)
        if name == "cookie" and name in headers:
            value = headers[name] + "; " + value
        else:
            _require(name not in headers)
        headers[name] = value
    _require(headers.get("host") == origin(public).removeprefix("https://"))
    _require(headers.get("accept-encoding", "identity") == "identity")
    _require(headers.pop("connection", "close").lower() in ("close", "keep-alive"))
    count = headers.pop("content-length", "0")
    _require(re.fullmatch(r"0|[1-9][0-9]{0,3}", count) and int(count) <= _MAX_FORM)
    if method == "POST":
        _require(int(count) > 0 and headers.get("content-type") == "application/x-www-form-urlencoded")
    else:
        _require(count == "0" and "content-type" not in headers)
    body = stream.read(int(count))
    _require(len(body) == int(count))
    headers["connection"] = "close"
    return method, target, headers, body


def _fields(raw):
    return _unique(parse_qsl(raw, keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=16))


def _unique(items):
    _require(len(dict(items)) == len(items))
    return dict(items)


def _proof(value):
    # This guard confines the target. Keycloak verifies the original signed proof.
    _require(re.fullmatch(r"[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+", value))
    payload = value.split(".")[1]
    result = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)), object_pairs_hook=_unique)
    _require(isinstance(result, dict))
    return result


class _Flow:
    """One browser login, code exchange and rotation. No transport retries."""

    def __init__(self, public):
        self.origin = origin(public)
        self.step = 0
        self.failed = False
        self.nonce = self.retry = None
        self.proofs = set()

    def admit(self, method, target, headers, body):
        path, sep, query = target.partition("?")
        _require(not self.failed and self.step < len(_FLOW) and path == _FLOW[self.step])
        _require(method == ("GET" if self.step <= 2 else "POST"))
        _require(bool(sep) == (path in (_AUTH, _LOGIN)) and ("dpop" in headers) == (path == _TOKEN))
        _require(path == _LOGIN or "cookie" not in headers)
        if sep:
            values = _fields(query)
            _require(values.get("client_id") == _CLIENT)
            if path == _AUTH:
                _require(values.get("redirect_uri") == _CALLBACK and values.get("response_type") == "code")
                self.state = values["state"]
                _require(re.fullmatch(r"[A-Za-z0-9_-]{43}", self.state))
        if path == _LOGIN:
            values = _fields(body.decode("ascii"))
            if self.step == 3:
                _require(set(values) == {"username", "password", "credentialId"} and not values["credentialId"])
            elif self.step == 4:
                _require(values == {"otp": ""})
            else:
                _require(set(values) == {"otp"} and re.fullmatch(r"[0-9]{6}", values["otp"]))
        if path == _TOKEN:
            values = _fields(body.decode("ascii"))
            _require(values.get("client_id") == _CLIENT)
            if self.step == 6:
                _require(set(values) == {"grant_type", "client_id", "redirect_uri", "code", "code_verifier"})
                _require(values["grant_type"] == "authorization_code" and values["redirect_uri"] == _CALLBACK)
                _require(hashlib.sha256(values["code"].encode()).digest() == self.code)
            else:
                _require(set(values) == {"grant_type", "client_id", "refresh_token"})
                _require(values["grant_type"] == "refresh_token" and values["refresh_token"])
                _require(hashlib.sha256(values["refresh_token"].encode()).digest() == self.refresh)
            proof = _proof(headers["dpop"])
            _require(proof.get("htu") == self.origin + _TOKEN and proof.get("htm") == "POST")
            _require(re.fullmatch(r"[A-Za-z0-9_-]{43}", proof["jti"]) and proof["jti"] not in self.proofs)
            _require("nonce" not in proof if self.nonce is None else proof.get("nonce") == self.nonce)
            _require(self.retry is None or self.retry == hashlib.sha256(body).digest())
            self.proofs.add(proof["jti"])
        # Spend the step before writing to the upstream even if delivery is uncertain.
        self.step += 1

    def received(self, status, headers, data, body):
        locations = [v for k, v in headers if k.lower() == "location"]
        if self.step == 6 and status in (302, 303):
            location, = locations
            _require(location.startswith(_CALLBACK + "?") and "#" not in location)
            fields = _fields(location.split("?", 1)[1])
            _require(fields["iss"] == self.origin + REALM and fields["state"] == self.state and fields["code"])
            self.code = hashlib.sha256(fields["code"].encode()).digest()
        else:
            _require(not locations and not 300 <= status < 400)
        if self.step >= 7:
            if self.retry is None and status in (400, 401):
                # Grant exactly one retry of the same form only on an explicit challenge.
                try:
                    challenge = json.loads(data, object_pairs_hook=_unique)
                except ValueError:
                    challenge = None
                nonces = [v for k, v in headers if k.lower() == "dpop-nonce"]
                if (isinstance(challenge, dict) and challenge.get("error") == "use_dpop_nonce"
                        and len(nonces) == 1 and re.fullmatch(r"[!-~]{1,256}", nonces[0])):
                    self.nonce, self.retry = nonces[0], hashlib.sha256(body).digest()
                    self.step -= 1
                    return
            self.nonce = self.retry = None
        if status not in ((302, 303) if self.step == 6 else (200,)):
            self.failed = True
        if self.step == 7 and status == 200:
            try:
                rotating = json.loads(data, object_pairs_hook=_unique)["refresh_token"]
                self.refresh = hashlib.sha256(rotating.encode()).digest()
            except (ValueError, KeyError, TypeError, AttributeError):
                # Forward even an invalid response unchanged for the JVM's own diagnosis.
                self.failed = True


def _response(reply, limit):
    fields = reply.getheaders()
    _require(200 <= reply.status <= 599 and not reply.headers.defects)
    _require(sum(len(k) + len(v) + 4 for k, v in fields) <= _MAX_HEADERS)
    grouped = {}
    outgoing = []
    for name, value in fields:
        _require(_HEADER.fullmatch(name) and all(32 <= ord(c) < 127 or c == "\t" for c in value))
        key = name.lower()
        grouped.setdefault(key, []).append(value)
        if key not in ("connection", "transfer-encoding", "content-length", "keep-alive", "trailer", "upgrade"):
            outgoing.append((name, value))
    _require(len(grouped.get("date", [])) <= 1)
    _require(grouped.get("content-encoding", ["identity"]) == ["identity"])
    length = None
    if "transfer-encoding" in grouped:
        _require(grouped["transfer-encoding"] == ["chunked"] and "content-length" not in grouped)
    elif "content-length" in grouped:
        value, = grouped["content-length"]
        _require(re.fullmatch(r"0|[1-9][0-9]{0,7}", value) and int(value) <= limit)
        length = int(value)
    data = reply.read(limit + 1)
    _require(len(data) <= limit and (length is None or length == len(data)))
    # Never replace an existing Date, including an invalid one. Android must see it.
    if "date" not in grouped:
        outgoing.append(("Date", formatdate(usegmt=True)))
    outgoing.extend((("Content-Length", str(len(data))), ("Connection", "close")))
    status = f"HTTP/1.1 {reply.status} {http.client.responses.get(reply.status, '')}\r\n"
    head = status + "".join(f"{k}: {v}\r\n" for k, v in outgoing) + "\r\n"
    _require(len(head) <= _MAX_HEADERS)
    return fields, head.encode("ascii"), data


def _interrupt(peers, expired):
    expired.set()
    for peer in peers:
        with contextlib.suppress(OSError):
            peer.shutdown(socket.SHUT_RDWR)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        server = self.server
        server.stage = "gateway_request"
        _require(self.client_address[0] == LOOPBACK)
        with server.tls.wrap_socket(self.request, server_side=True, do_handshake_on_connect=False) as downstream:
            downstream.settimeout(5)
            try:
                downstream.do_handshake()
            except OSError:
                # The JVM first proves that the private CA is not in the default trust store.
                return
            peers = [downstream]
            expired = threading.Event()
            deadline = threading.Timer(12, _interrupt, args=(peers, expired))
            deadline.start()
            try:
                with downstream.makefile("rb") as stream:
                    method, target, headers, body = _request(stream, server.port)
                server.stage = "gateway_route"
                server.flow.admit(method, target, headers, body)
                _require(not expired.is_set())
                limit = 262144 if 3 <= server.flow.step <= 6 else 65536
                # One connection, one request. The address never comes from Host, a form or Location.
                server.stage = "gateway_tls"
                with contextlib.closing(http.client.HTTPSConnection(
                        LOOPBACK, server.backend, context=server.ca, timeout=5)) as upstream:
                    upstream.set_debuglevel(0)
                    upstream.connect()
                    peers.append(upstream.sock)
                    # The deadline may have fired while this peer was still handshaking.
                    _require(not expired.is_set())
                    server.stage = "gateway_upstream"
                    upstream.request(method, target, headers=headers, body=body or None)
                    with upstream.getresponse() as reply:
                        server.stage = "gateway_response"
                        fields, head, data = _response(reply, limit)
                        server.stage = "gateway_redirect"
                        server.flow.received(reply.status, fields, data, body)
                server.stage = "gateway_delivery"
                _require(not expired.is_set())
                downstream.sendall(head + data)
            finally:
                deadline.cancel()
                deadline.join()
                if expired.is_set():
                    server.stage = "gateway_timeout"


class Gateway(socketserver.TCPServer):
    """Reserve the public port first. Only listen while the JVM fixture runs."""

    def __init__(self, folder, ca):
        _require(isinstance(ca, ssl.SSLContext) and ca.check_hostname
                 and ca.verify_mode == ssl.CERT_REQUIRED and not ca.keylog_filename)
        self.ca = ca
        self.failure = None
        self.stage = "gateway_request"
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.set_alpn_protocols(["http/1.1"])
        self.tls.load_cert_chain(folder / "gateway.pem", folder / "gateway.key")
        super().__init__((LOOPBACK, 0), _Handler, bind_and_activate=False)
        try:
            self.server_bind()
            self.port = self.server_address[1]
            self.flow = _Flow(self.port)
        except BaseException:
            self.server_close()
            raise

    def handle_error(self, request, client_address):
        # socketserver's default implementation would print a traceback and peer details.
        self.flow.failed = True
        if self.failure is None:
            self.failure = self.stage

    @contextlib.contextmanager
    def serving(self, backend):
        _require(origin(backend) != self.flow.origin and not hasattr(self, "backend"))
        self.backend = backend
        self.server_activate()
        worker = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.1})
        worker.start()
        try:
            try:
                yield
            finally:
                self.shutdown()
                worker.join()
                self.server_close()
        except RuntimeError:
            if self.failure in GATEWAY_FAILURES:
                raise RuntimeError(self.failure) from None
            raise
        if self.flow.failed or self.flow.step != len(_FLOW):
            raise RuntimeError(self.failure or "gateway_sequence")
