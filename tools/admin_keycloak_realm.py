"""In-memory setup for the disposable, loopback-only Keycloak CI fixture."""

import http.client
import json
import os
import re
import secrets
import ssl
import string
from urllib.parse import urlencode


_REALM = "syn443-test"
_ROOT = "/admin/realms/" + _REALM
_BOOTSTRAP = "/realms/master/protocol/openid-connect/token"
_ISSUER = re.compile(r"https://127\.0\.0\.1:([1-9][0-9]{3,4})/realms/syn443-test")
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
_LIMIT = 256 * 1024


def _json(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False)


def _identifier(value):
    if not isinstance(value, str) or not _UUID.fullmatch(value):
        raise ValueError
    return value


def _browser_flow(api):
    alias = "native-assurance"
    flows = "/authentication/flows"
    flow = api("POST", flows, 201, {
        "alias": alias, "providerId": "basic-flow", "topLevel": True, "builtIn": False,
    }, created=True)

    def update(parent, selector, requirement):
        path = f"{flows}/{parent}/executions"
        executions = api("GET", path, 200)
        if not isinstance(executions, list) or not 1 <= len(executions) <= 16:
            raise ValueError
        execution, = (item for item in executions
                      if selector in (item.get("providerId"), item.get("displayName")))
        identifier = _identifier(execution["id"])
        execution["requirement"] = requirement
        api("PUT", path, 204, execution)
        return identifier

    def add_step(branch, provider, priority, config):
        api("POST", f"{flows}/{branch}/executions/execution", 201,
            {"provider": provider, "priority": priority})
        identifier = update(branch, provider, "REQUIRED")
        api("POST", f"/authentication/executions/{identifier}/config", 201, {
            "alias": f"{branch}-config-{priority}", "config": config,
        })

    # AMR comes from completed authenticators, including the actual OTP form.
    for level, provider, method in ((1, "auth-username-password-form", "pwd"),
                                    (2, "auth-otp-form", "otp")):
        branch = f"{alias}-level-{level}"
        api("POST", f"{flows}/{alias}/executions/flow", 201,
            {"alias": branch, "type": "basic-flow", "priority": level * 10})
        update(alias, branch, "CONDITIONAL")
        add_step(branch, "conditional-level-of-authentication", 10,
                 {"loa-condition-level": str(level), "loa-max-age": "0"})
        add_step(branch, provider, 20,
                 {"default.reference.value": method, "default.reference.maxAge": "600"})
    return flow


def _mobile_client(api, flow):
    def mapper(name, provider, config):
        return {"name": name, "protocol": "openid-connect", "protocolMapper": provider, "config": config}

    client = api("POST", "/clients", 201, {
        "clientId": "syn443-control-mobile", "enabled": True, "protocol": "openid-connect",
        "publicClient": True, "standardFlowEnabled": True, "fullScopeAllowed": False,
        "directAccessGrantsEnabled": False, "implicitFlowEnabled": False, "serviceAccountsEnabled": False,
        "redirectUris": ["syn443://admin/oauth/callback"], "webOrigins": [],
        "defaultClientScopes": ["basic", "acr"], "optionalClientScopes": [],
        "attributes": {
            "pkce.code.challenge.method": "S256", "dpop.bound.access.tokens": "true",
            "oauth2.device.authorization.grant.enabled": "false",
            "acr.loa.map": _json({"1": 1, "urn:syn443:loa:2": 2}),
        },
        "authenticationFlowBindingOverrides": {"browser": flow},
        "protocolMappers": [
            mapper("native-audience", "oidc-audience-mapper",
                   {"included.custom.audience": "syn443-control-api", "access.token.claim": "true"}),
            mapper("native-amr", "oidc-amr-mapper", {"access.token.claim": "true", "id.token.claim": "true"}),
        ],
    }, created=True)
    scope = api("POST", "/client-scopes", 201, {
        "name": "syn443.control", "protocol": "openid-connect",
        "attributes": {"include.in.token.scope": "true"},
    }, created=True)
    api("PUT", f"/clients/{client}/optional-client-scopes/{scope}", 204)


def configure(issuer: str, ca: ssl.SSLContext, bootstrap_password: str) -> tuple[str, str, str, str]:
    """Return only the temporary user, its subject, password and raw OTP secret."""
    stage = "admission"
    try:
        match = _ISSUER.fullmatch(issuer)
        if (os.environ.get("GITHUB_ACTIONS") != "true" or not match
                or not isinstance(ca, ssl.SSLContext) or not ca.check_hostname
                or ca.verify_mode != ssl.CERT_REQUIRED or ca.keylog_filename
                or not isinstance(bootstrap_password, str)
                or not re.fullmatch(r"[!-~]{24,1024}", bootstrap_password)):
            raise ValueError
        port = int(match.group(1))
        if not 1024 <= port <= 65535:
            raise ValueError

        token = None

        def request(method, path, status, data=None, *, created=False):
            headers = {"Accept": "application/json"}
            body = None
            if path == _BOOTSTRAP:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                body = urlencode(data).encode("ascii")
            else:
                if not token:
                    raise ValueError
                headers["Authorization"] = "Bearer " + token
                headers["Content-Type"] = "application/json"
                if data is not None:
                    body = _json(data).encode("utf-8")
            # Direct connection, no proxy discovery, redirect handling or retries.
            conn = http.client.HTTPSConnection("127.0.0.1", port, context=ca, timeout=15)
            conn.set_debuglevel(0)
            try:
                conn.request(method, path, body=body, headers=headers)
                with conn.getresponse() as reply:
                    if reply.status != status:
                        raise ValueError
                    if created:
                        # Only use the resource identifier, never navigate to Location.
                        location, = reply.headers.get_all("Location", [])
                        return _identifier(location.rsplit("/", 1)[-1])
                    if status == 200:
                        raw = reply.read(_LIMIT + 1)
                        if len(raw) > _LIMIT:
                            raise ValueError
                        return json.loads(raw.decode("utf-8"))
            finally:
                conn.close()

        def api(method, suffix, status, data=None, *, created=False):
            return request(method, _ROOT + suffix, status, data, created=created)

        stage = "bootstrap"
        token = request("POST", _BOOTSTRAP, 200, {
            "grant_type": "password", "client_id": "admin-cli", "username": "fixture-admin",
            "password": bootstrap_password,
        })["access_token"]
        if not isinstance(token, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{24,65536}", token):
            raise ValueError

        stage = "realm"
        # Require creation. Never update or reuse an already configured realm.
        request("POST", "/admin/realms", 201, {
            "realm": _REALM, "enabled": True, "sslRequired": "all",
            "registrationAllowed": False, "resetPasswordAllowed": False, "rememberMe": False,
            "duplicateEmailsAllowed": False, "revokeRefreshToken": True, "refreshTokenMaxReuse": 0,
            "accessTokenLifespan": 300, "ssoSessionIdleTimeout": 1800, "ssoSessionMaxLifespan": 28800,
            "bruteForceProtected": True, "failureFactor": 5, "waitIncrementSeconds": 30,
            "maxFailureWaitSeconds": 900, "passwordPolicy": "length(16) and notUsername",
            "attributes": {"CreateDefaultClientScopes": "true"},
        })

        realm = api("GET", "", 200)
        if (realm.get("realm") != _REALM or realm.get("registrationAllowed") is not False
                or realm.get("revokeRefreshToken") is not True or realm.get("refreshTokenMaxReuse") != 0
                or realm.get("accessTokenLifespan") != 300 or realm.get("ssoSessionIdleTimeout") != 1800
                or realm.get("ssoSessionMaxLifespan") != 28800):
            raise ValueError

        stage = "user"
        username = "fixture-" + secrets.token_hex(8)
        password = secrets.token_urlsafe(32)
        user_id = api("POST", "/users", 201, {
            "username": username, "enabled": True, "firstName": "Integration", "lastName": "Test",
            "email": username + "@example.org", "emailVerified": True, "requiredActions": [],
            "credentials": [{"type": "password", "value": password, "temporary": False}],
        }, created=True)

        stage = "otp"
        otp_secret = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(32))
        api("PUT", "/users/" + user_id, 204, {"credentials": [{
            "type": "otp", "userLabel": "Synthetic native fixture",
            "secretData": _json({"value": otp_secret}),
            "credentialData": _json({"subType": "totp", "digits": 6, "counter": 0,
                                     "period": 30, "algorithm": "HmacSHA1"}),
        }]})

        stage = "flow"
        flow = _browser_flow(api)
        stage = "client"
        _mobile_client(api, flow)
        return username, user_id, password, otp_secret
    except Exception:
        pass
    # Keep request data and the original exception out of CI diagnostics.
    raise RuntimeError("keycloak_fixture_" + stage)
