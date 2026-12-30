"""Exercise the actual control API and signer in the isolated mobile OIDC workflow."""
import base64
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import subprocess
import tempfile
import time

from admin_keycloak_gateway import LOOPBACK, REALM, origin

CONTROL_SOURCE = "7c0ce36655977c777f10adb224659c813b37a69c"
POSTGRES = "postgres@sha256:afc7e2d441324c0388fa80c3d24f733b4194a4eb7f47dd8ee2b08eb1a24a647c"
BINARY = "syn443-admin-control.test"
PROOF = b"Android verified one of two devices, token rotation, empty inventory, denied card and final grant withdrawal"
PUBLICATION_PROOF = b"Android and signer verified 54 scoped TLS requests, 3 publications and denied draft after write withdrawal"
DEVICE_PROOF = b"Separate JVM device verified 3 signed policies, local rollback and 3 committed reports over HTTPS"
FIXTURE_CODES = frozenset("""
    control_request control_operation control_sequence control_envelope control_request_id
    control_scheme control_principal control_mfa control_proof control_refresh control_handler
    control_publication_http control_denied control_http control_response control_consumption
    control_protocol control_draft control_draft_list control_inventory control_assignment
    control_history control_queue control_poll control_preview control_recipient control_publish
    control_head control_plan control_unfinished control_signer_setup control_signer_acl
    control_signer_order control_signer_worker control_signer_preview control_signer_plan
    control_signer_head control_signer_records control_signer_devices control_incomplete control_write_denied control_device_issue
    control_device_exchange control_device_final control_device_history control_device_inventory
    control_device_input control_device_session control_device_api control_device_root control_device_store
    control_write control_revoke control_list_audit control_final_scope
""".split())
CONTROL_FAILURES = frozenset({
    "control_build", "control_source", "control_database", "control_cleanup",
    "control_start", "control_ready", "control_exit", "control_result",
}) | FIXTURE_CODES | {f"{code}_step_{i}" for code in FIXTURE_CODES for i in range(55)}


def require(condition, stage):
    if not condition:
        raise RuntimeError(stage)


def compile_control(root, temp, command, env):
    # Keep the nested CI checkout out of the Android source record. A clean
    # Git repository nested in it is still an untracked directory to the parent.
    workspace = root.resolve(strict=True)
    require(temp.is_absolute() and not temp.is_symlink(), "control_build")
    temp = temp.resolve(strict=True)
    require(temp != workspace and workspace not in temp.parents, "control_build")
    checkout = workspace / ".control-inventory"
    require(not checkout.is_symlink() and checkout.is_dir()
            and checkout.resolve(strict=True) == checkout, "control_source")
    verify_checkout(checkout, command)
    with tempfile.TemporaryDirectory(prefix="syn443-control-", dir=temp) as folder:
        source = Path(folder) / "source"
        # Rename the whole dedicated checkout on the same filesystem or stop.
        # Never copy a partial tree or discard unverified source changes.
        try:
            checkout.rename(source)
        except OSError:
            raise RuntimeError("control_source") from None
        verify_checkout(source, command)
        return build_control(workspace, temp, source, env)


def verify_checkout(source, command):
    require((source / ".git").is_dir() and not (source / ".git").is_symlink()
            and command("git", "-C", source, "rev-parse", "HEAD") == CONTROL_SOURCE.encode()
            and command("git", "-C", source, "status", "--porcelain", "--untracked-files=all") == b"",
            "control_source")


def build_control(root, temp, source, env):
    location = source / "integration" / "keycloak"
    require(location.resolve(strict=True) == location and not (location / "android_inventory_test.go").exists(),
            "control_source")
    binary = temp / BINARY
    require(not binary.exists() and not binary.is_symlink(), "control_build")
    for kind in ("api", "signer", "path", "device"):
        fixture = root / "tools" / "fixtures" / f"mobile_admin_{kind}_test.go.txt"
        target = location / ("android_inventory_test.go" if kind == "api" else f"android_{kind}_test.go")
        require(not fixture.is_symlink() and fixture.is_file() and not target.is_symlink()
                and 0 < fixture.stat().st_size <= 32768, "control_source")
        with target.open("xb") as stream:
            stream.write(fixture.read_bytes())
    # No disposable credentials exist yet. Preserve ordinary compiler diagnostics.
    result = subprocess.run(["go", "test", "-c", "-mod=readonly", "-tags=keycloak,nativepublication",
                             "-o", str(binary), "./integration/keycloak"], cwd=source, timeout=260,
                            env=dict(env, GOTOOLCHAIN="local", GOWORK="off", GOENV="off"))
    require(result.returncode == 0 and binary.is_file() and not binary.is_symlink(), "control_build")
    return binary


def database_args(name):
    return ["docker", "create", "--name", name, "--log-driver=none", "--memory=384m", "--cpus=1",
            "--security-opt=no-new-privileges", "--tmpfs", "/run/pg-data:rw,nosuid,nodev,size=160m",
            "--publish", f"{LOOPBACK}::5432", "-e", "PGDATA=/run/pg-data/db", "-e", "POSTGRES_PASSWORD",
            POSTGRES]


def database_endpoint(raw):
    match = re.fullmatch(rb"127[.]0[.]0[.]1:([1-9][0-9]{3,4})", raw)
    require(match and 1024 <= int(match[1]) <= 65535, "control_database")
    return f"postgres://postgres@{LOOPBACK}:{int(match[1])}/postgres?sslmode=disable"


@contextlib.contextmanager
def database(command, env):
    password = secrets.token_hex(32)
    container = command(*database_args("syn443-sql-" + secrets.token_hex(16)), timeout=130,
                        env=dict(env, POSTGRES_PASSWORD=password))
    require(re.fullmatch(rb"[0-9a-f]{64}", container), "control_database")
    identifier = container.decode("ascii")
    try:
        require(command("docker", "start", identifier) == container, "control_database")
        endpoint = database_endpoint(command("docker", "port", identifier, "5432/tcp"))
        for _ in range(30):
            # TCP, not the bootstrap Unix socket opened by initdb.
            result = subprocess.run(["docker", "exec", identifier, "pg_isready", "-h", LOOPBACK,
                                     "-U", "postgres", "-d", "postgres", "-t", "1"],
                                    timeout=5, capture_output=True, env=env)
            if result.returncode == 0:
                yield dict(env, PGPASSWORD=password, SYN443_TEST_DATABASE=endpoint)
                return
            time.sleep(1)
        raise RuntimeError("control_database")
    finally:
        require(command("docker", "rm", "-f", "-v", identifier) == container, "control_cleanup")


def create_device():
    # A disposable pre-enrolled fixture. No key files, subprocess arguments
    # containing key material or reuse of the administrator's credentials.
    def openssl(*args, raw=b""):
        proc = subprocess.run(["openssl", *args], input=raw, timeout=15, capture_output=True,
                              env={name: os.environ[name] for name in ("PATH", "LANG") if name in os.environ})
        require(proc.returncode == 0 and 1 <= len(proc.stdout) <= 1024, "control_device_input")
        return proc.stdout

    pem = openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1")
    private = openssl("pkcs8", "-topk8", "-nocrypt", "-outform", "DER", raw=pem)
    public = openssl("pkey", "-pubout", "-outform", "DER", raw=pem)
    return (base64.b64encode(private), base64.b64encode(public),
            *(secrets.token_urlsafe(32).encode("ascii") for _ in range(3)), str(int(time.time())).encode("ascii"))


def validate_device(fields):
    if len(fields) != 6 or not all(isinstance(item, bytes) for item in fields):
        return False
    private, public, access, refresh, nonce, issued = fields
    if not (len(set(fields)) == 6 and re.fullmatch(rb"[1-9][0-9]{9}", issued)
            and all(re.fullmatch(rb"[a-zA-Z0-9_-]{43}", x) and
                    base64.urlsafe_b64encode(base64.urlsafe_b64decode(x + b"=")).rstrip(b"=") == x
                    for x in (access, refresh, nonce))):
        return False
    try:
        return all(1 <= len(s) <= n and base64.b64encode(base64.b64decode(s, validate=True)) == s
                   for s, n in ((private, 1024), (public, 512)))
    except ValueError:
        return False


def control_input(issuer, backend, subject, der, device):
    # The isolated server receives the public SPKI and a synthetic device
    # session. The matching private key is passed only to the client.
    require(validate_device(device), "control_device_input")
    match = re.fullmatch(r"https://127[.]0[.]0[.]1:([1-9][0-9]{3,4})" + REALM, issuer)
    require(match and issuer == origin(int(match[1])) + REALM
            and origin(backend) + REALM != issuer and 1 <= len(der) <= 4096
            and re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", subject), "control_start")
    data = {"issuer": issuer, "backend": backend, "subject": subject, "ca": base64.b64encode(der).decode("ascii")}
    data["device"] = dict(zip(("spki", "access", "refresh", "nonce"),
                              (v.decode("ascii") for v in device[1:5]), strict=True), issued=int(device[5]))
    return json.dumps(data, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"


def read_start(stream):
    remaining = 6000
    data = bytearray()
    end = time.monotonic() + 42
    with selectors.DefaultSelector() as selector:
        selector.register(stream, selectors.EVENT_READ)
        while b"\n" not in data:
            wait = end - time.monotonic()
            require(wait > 0 and remaining > 0 and selector.select(wait), "control_ready")
            chunk = os.read(stream.fileno(), remaining)
            require(chunk, "control_ready")
            data.extend(chunk)
            remaining -= len(chunk)
    return bytes(data)


def parse_start(line, issuer, backend, ca):
    match = re.fullmatch(rb"READY ([1-9][0-9]{3,4}) ([a-zA-Z0-9+/]{2,5462}={0,2}) ([a-zA-Z0-9+/]{122}==)\n", line)
    require(match, "control_ready")
    port = int(match[1])
    require(1024 <= port <= 65535 and port != backend and origin(port) + REALM != issuer, "control_ready")
    try:
        der = base64.b64decode(match[2], validate=True)
        public = base64.b64decode(match[3], validate=True)
    except ValueError:
        raise RuntimeError("control_ready") from None
    require(1 <= len(der) <= 4096 and der != ca and base64.b64encode(der) == match[2], "control_ready")
    require(len(public) == 91 and public not in (der, ca) and base64.b64encode(public) == match[3], "control_ready")
    return origin(port), der, match[3]


def failure_marker(raw):
    # A Go error can contain real tokens from the ephemeral realm. Never echo a
    # diagnostic. Only a fixed failure in an installed test file can reach CI.
    match = re.findall(rb"(?m)^[ \t]+android_(?:inventory|signer|path|device)_test\.go:[1-9][0-9]{0,3}: "
                       rb"(?:step ([0-9]{1,2}) )?(control_[a-z_]{1,40})$", raw)
    if len(match) == 1:
        step, label = match[0]
        code = label.decode("ascii")
        if code in FIXTURE_CODES:
            if not step:
                return code
            if int(step) <= 54 and str(int(step)).encode() == step:
                return f"{code}_step_{int(step)}"
    return None


def checked_completion(code, stdout, stderr):
    if code != 0:
        raise RuntimeError(failure_marker(stdout) or "control_exit")
    require(not stderr, "control_exit")
    require(stdout == b"CONTROL_OK 54 3 6\nPASS\n", "control_result")


@contextlib.contextmanager
def serve(binary, env, issuer, backend, subject, der):
    device = create_device()
    raw = control_input(issuer, backend, subject, der, device)
    args = [str(binary), "-test.run=^TestAndroidControlInventoryTLS$", "-test.count=1", "-test.timeout=320s"]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, env=env, cwd=binary.parent) as proc:
        try:
            proc.stdin.write(raw)
            proc.stdin.flush()
            endpoint, ca, signer = parse_start(read_start(proc.stdout), issuer, backend, der)
            try:
                yield endpoint, ca, (*device, signer)
            except RuntimeError:
                # The isolated server exits on its first failed assertion.
                # Preserve the Kotlin failure if it exited first or no single
                # safe server marker can be attributed.
                try:
                    code = proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    code = None
                if code and (stage := failure_marker(proc.stdout.read(8192))):
                    raise RuntimeError(stage) from None
                raise
            stdout, stderr = proc.communicate(input=b"FINISH\n", timeout=25)
            checked_completion(proc.returncode, stdout, stderr)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
