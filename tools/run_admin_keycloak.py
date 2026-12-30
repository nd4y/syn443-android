"""Run one isolated native admin login on a hosted Linux Actions runner."""

import base64
import contextlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from admin_keycloak_gateway import GATEWAY_FAILURES, Gateway, LOOPBACK, REALM, origin
from admin_keycloak_realm import configure
import admin_keycloak_control as control

# Same public distribution and digest as the control plane's OIDC tests.
IMAGE = ("quay.io/keycloak/keycloak:26.8.2@sha256:"
         "b12c63c23040beff917078db3d32acfefae21383dc96362cd4b47dd7a9e3ec43")
OK = b"Native administrator HTTPS discovery, OTP, DPoP exchange and refresh passed"
FAIL = b"Native administrator HTTPS failed at "
_COMMON = b"http type json no_date date clock".split()
_TOKEN = b"challenge nonce pair ttl access id cnf scope auth_time hash expiry".split()
STAGES = frozenset(
    b"input certificate negative_tls descriptor discovery authorization browser "
    b"exchange assurance refresh rotation retirement control_tls control_list control_card control_refreshed control_revoked "
    b"control_card_denied control_scope_denied policy policy_inventory policy_protocol policy_save "
    b"policy_drafts policy_draft policy_preview policy_poll policy_publish policy_history "
    b"device_setup device_fetch device_receive device_activate device_report device_final".split()
    + [prefix + b"_" + label for prefix, extra in (
        (b"discovery", b"width issuer auth token jwks rs256 es256 s256".split()),
        (b"jwks", [b"keys"]), (b"exchange", _TOKEN), (b"refresh", _TOKEN),
    ) for label in _COMMON + extra]
)
ROOT = Path(__file__).resolve().parents[1]


def require_runner(env):
    if (env.get("GITHUB_ACTIONS") != "true" or env.get("SYN443_RUNNER") != "github-hosted"
            or env.get("RUNNER_OS") != "Linux" or env.get("SSLKEYLOGFILE")
            or env.get("DOCKER_HOST") or env.get("DOCKER_CONTEXT")):
        raise RuntimeError("The administrator fixture needs an isolated hosted Linux runner")


def environment():
    # Keep Actions credentials and any installation profile out of child processes.
    allowed = ("HOME", "USER", "PATH", "LANG", "JAVA_HOME", "ANDROID_HOME", "ANDROID_SDK_ROOT",
               "GRADLE_USER_HOME", "GITHUB_ACTIONS", "SYN443_RUNNER", "RUNNER_OS")
    return {name: os.environ[name] for name in allowed if name in os.environ}


def command(*args, timeout=30, stdin=b"", env=None):
    completed = subprocess.run(args, cwd=ROOT, timeout=timeout, input=stdin,
                               env=environment() if env is None else env, capture_output=True)
    if completed.returncode:
        # Never pass subprocess output, arguments or exception details to the runner log.
        raise RuntimeError("Private fixture step failed")
    return completed.stdout.strip()


def certificates(folder):
    # The outer directory is private on tmpfs. The unprivileged container can
    # read only the mounted server files. No signing material enters Gradle.
    parent = folder / "server"
    parent.mkdir(mode=0o700)
    ca, signing = folder / "ca.pem", folder / "ca.key"
    leaf, key, csr = parent / "server.pem", parent / "server.key", folder / "request.pem"
    ext = folder / "extensions.cnf"
    ext.write_text("basicConstraints=critical,CA:FALSE\n"
                   "keyUsage=critical,digitalSignature,keyEncipherment\n"
                   "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n", encoding="ascii")
    command("openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-days", "1", "-subj", "/CN=Ephemeral administrator test CA",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", signing, "-out", ca)
    # Separate leaf keys. Only the Keycloak leaf is exposed to the container.
    for serial, cert, private in (("2", leaf, key), ("3", folder / "gateway.pem", folder / "gateway.key")):
        command("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
                "-subj", "/CN=127.0.0.1", "-keyout", private, "-out", csr)
        command("openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", signing,
                "-set_serial", serial, "-days", "1", "-sha256", "-extfile", ext, "-out", cert)
        command("openssl", "verify", "-CAfile", ca, "-purpose", "sslserver", "-verify_ip", LOOPBACK, cert)
    signing.unlink()
    parent.chmod(0o755)
    for path in (leaf, key):
        path.chmod(0o444)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(ca))
    der = ssl.PEM_cert_to_DER_cert(ca.read_text(encoding="ascii"))
    return parent, context, der


def container_args(folder, port, name, public):
    if origin(port) == origin(public):
        raise ValueError("Invalid fixture ports")
    return ["docker", "create", "--name", name, "--log-driver=none",
            "--cpus=2", "--memory=1g", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--publish", f"{LOOPBACK}:{port}:8443",
            "--mount", f"type=bind,src={folder},dst=/run/syn443,readonly",
            "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=fixture-admin", "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD",
            "-e", "JAVA_OPTS_KC_HEAP=-Xms64m -Xmx384m -XX:MaxMetaspaceSize=224m",
            IMAGE, "start-dev", "--db=dev-mem", "--http-enabled=false", "--hostname=" + origin(public),
            "--https-certificate-file=/run/syn443/server.pem",
            "--https-certificate-key-file=/run/syn443/server.key"]


def ready(port, context, public):
    expected = origin(public) + "/realms/master"
    start = time.monotonic()
    while time.monotonic() - start < 150:
        connection = http.client.HTTPSConnection(LOOPBACK, port=port, context=context, timeout=3)
        try:
            connection.request("GET", "/realms/master/.well-known/openid-configuration")
            reply = connection.getresponse()
            if reply.status == 200:
                data = json.loads(reply.read(65537))
                if data.get("issuer") != expected:
                    raise RuntimeError("Unexpected local issuer")
                return
        except ssl.SSLCertVerificationError:
            raise
        except (OSError, http.client.HTTPException):
            pass
        finally:
            connection.close()
        time.sleep(1)
    raise RuntimeError("Issuer not ready")


@contextlib.contextmanager
def local_issuer(folder, port, password, public):
    name = "syn443-admin-" + secrets.token_hex(16)
    container = command(*container_args(folder, port, name, public), timeout=135,
                        env={**environment(), "KC_BOOTSTRAP_ADMIN_PASSWORD": password})
    if not re.fullmatch(rb"[a-f0-9]{64}", container):
        raise RuntimeError("Could not identify test container")
    identifier = container.decode("ascii")
    try:
        command("docker", "start", identifier)
        if command("docker", "port", identifier, "8443/tcp") != f"{LOOPBACK}:{port}".encode():
            raise RuntimeError("Unexpected port mapping")
        yield
    finally:
        if command("docker", "rm", "-f", identifier) != container:
            raise RuntimeError("Test container cleanup failed")


def fixture_input(issuer, der, credentials, api):
    user, subject, password, otp = credentials
    endpoint, root, device = api
    if not (len(device) == 7 and control.validate_device(device[:6]) and
            re.fullmatch(rb"[A-Za-z0-9+/]{122}==", device[6]) and device[6] != device[1] and
            base64.b64encode(base64.b64decode(device[6], validate=True)) == device[6]):
        raise ValueError("Invalid fixture device")
    port = re.fullmatch(r"https://127[.]0[.]0[.]1:([1-9][0-9]{3,4})", endpoint)
    keycloak = re.fullmatch(r"https://127[.]0[.]0[.]1:([1-9][0-9]{3,4})" + REALM, issuer)
    if not (port and keycloak and endpoint == origin(int(port[1])) and issuer == origin(int(keycloak[1])) + REALM
            and endpoint + REALM != issuer and 1 <= len(root) <= 4096 and der != root
            and 1 <= len(der) <= 4096 and re.fullmatch(r"[!-~]{1,256}", user)
            and re.fullmatch(r"[!-~]{1,256}", subject)
            and re.fullmatch(r"[!-~]{16,256}", password)
            and re.fullmatch(r"[a-zA-Z0-9]{32}", otp)):
        raise ValueError("Invalid fixture input")
    fields = [issuer.encode("ascii"), base64.b64encode(der), user.encode("ascii"),
              subject.encode("ascii"), password.encode("ascii"), otp.encode("ascii"),
              endpoint.encode("ascii"), base64.b64encode(root), *device]
    return b"\n".join(fields) + b"\n"


REASONS = frozenset(b"CANCELLED TRANSPORT INVALID_REPLY ACCESS_DENIED REAUTHENTICATE "
                    b"SESSION_EXPIRED CONFLICT INVALID_CONFIGURATION LIMITED".split())
ADMITTED = {"native_" + stage.decode("ascii") for stage in STAGES}
ADMITTED.update("native_" + (stage + b"_" + why).decode("ascii") for stage in STAGES for why in REASONS)
ADMITTED.add("native_gradle")
ADMITTED.update(GATEWAY_FAILURES)
ADMITTED.update(control.CONTROL_FAILURES)
ADMITTED.update("keycloak_fixture_" + stage for stage in
                ("admission", "bootstrap", "realm", "user", "otp", "flow", "client"))


def verify_result(code, raw):
    lines = raw.splitlines()
    failures = [line[len(FAIL):] for line in lines if line.startswith(FAIL)]
    if not code and lines.count(OK) == 1 and not failures:
        return
    if len(failures) == 1 and failures[0].isascii():
        stage = "native_" + failures[0].decode("ascii")
        if stage in ADMITTED:
            raise RuntimeError(stage)
    raise RuntimeError("native_gradle")


def verify(port, context, der, password, gateway, binary, database_env):
    # Setup goes directly to Keycloak over verified TLS. No realm admin paths
    # or bootstrap credentials can be routed through the browser ingress.
    ready(port, context, gateway.port)
    credentials = configure(origin(port) + REALM, context, password)
    issuer = origin(gateway.port) + REALM
    with control.serve(binary, database_env, issuer, port, credentials[1], der) as api, gateway.serving(port):
        # No issuer password, cookie, credential, callback or token on the command line.
        result = subprocess.run(
            ["./gradlew", "--offline", "--quiet", "--console=plain", "--no-configuration-cache",
             "--no-build-cache", ":core:identity:verifyAdminKeycloak"],
            cwd=ROOT, timeout=215, env=environment(),
            input=fixture_input(issuer, der, credentials, api), capture_output=True)
        verify_result(result.returncode, result.stdout)


def stop(*unused):
    raise KeyboardInterrupt


def main():
    require_runner(os.environ)
    if len(sys.argv) != 1 or sys.platform != "linux" or not Path("/dev/shm").is_dir():
        raise RuntimeError("Unsupported runner")
    signal.signal(signal.SIGTERM, stop)
    os.umask(0o077)
    binary = control.compile_control(ROOT, Path(os.environ["RUNNER_TEMP"]), command, environment())
    with tempfile.TemporaryDirectory(prefix="syn443-auth-", dir="/dev/shm") as folder:
        server, context, der = certificates(Path(folder))
        with Gateway(Path(folder), context) as gateway:
            with socket.socket() as sock:
                sock.bind((LOOPBACK, 0))
                port = sock.getsockname()[1]
            password = secrets.token_hex(32)
            with local_issuer(server, port, password, gateway.port):
                with control.database(command, environment()) as database_env:
                    verify(port, context, der, password, gateway, binary, database_env)
    print(OK.decode("ascii"))
    print(control.PROOF.decode("ascii"))
    print(control.PUBLICATION_PROOF.decode("ascii"))
    print(control.DEVICE_PROOF.decode("ascii"))


if __name__ == "__main__":
    try:
        main()
    except BaseException as error:
        # Only known stage labels may leave this process. Never emit response
        # bodies, command output, Python tracebacks or generated fixture data.
        stage = "setup"
        if isinstance(error, RuntimeError) and len(error.args) == 1 and isinstance(error.args[0], str):
            value = error.args[0]
            if value in ADMITTED:
                stage = value
        sys.exit("Native administrator fixture failed at " + stage)
