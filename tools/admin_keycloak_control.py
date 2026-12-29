"""Read the actual control API in the isolated mobile OIDC workflow."""
import base64
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import subprocess
import time

from admin_keycloak_gateway import LOOPBACK, REALM, origin

CONTROL_SOURCE = "7c0ce36655977c777f10adb224659c813b37a69c"
POSTGRES = "postgres@sha256:afc7e2d441324c0388fa80c3d24f733b4194a4eb7f47dd8ee2b08eb1a24a647c"
BINARY = "syn443-admin-control.test"
PROOF = b"Android verified one of two devices, token rotation, empty inventory, denied card and final grant withdrawal"
CONTROL_FAILURES = frozenset({
    "control_build", "control_source", "control_database", "control_cleanup",
    "control_start", "control_ready", "control_exit", "control_result",
})


def require(condition, stage):
    if not condition:
        raise RuntimeError(stage)


def compile_control(root, temp, command, env):
    # This separate checkout exists only in Actions. The upstream tree must
    # match the reviewed release before we place the test-only Go source in it.
    source = root / ".control-inventory"
    workspace = root.resolve(strict=True)
    require(source.resolve(strict=True) == workspace / source.name
            and not source.is_symlink() and (source / ".git").is_dir(), "control_source")
    if not temp.is_absolute() or temp == workspace or workspace in temp.parents or temp.is_symlink():
        raise RuntimeError("control_build")
    temp = temp.resolve(strict=True)
    require(command("git", "-C", source, "rev-parse", "HEAD") == CONTROL_SOURCE.encode()
            and command("git", "-C", source, "status", "--porcelain", "--untracked-files=all") == b"",
            "control_source")
    location = source / "integration" / "keycloak"
    require(location.resolve(strict=True) == location and not (location / "android_inventory_test.go").exists(),
            "control_source")
    binary = temp / BINARY
    require(not binary.exists() and not binary.is_symlink(), "control_build")
    fixture = root / "tools/fixtures/mobile_admin_api_test.go.txt"
    test = location / "android_inventory_test.go"
    with test.open("xb") as stream:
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


def control_input(issuer, backend, subject, der):
    # Only public identity metadata and an ephemeral CA go to the server.
    match = re.fullmatch(r"https://127[.]0[.]0[.]1:([1-9][0-9]{3,4})" + REALM, issuer)
    require(match and issuer == origin(int(match[1])) + REALM
            and origin(backend) + REALM != issuer and 1 <= len(der) <= 4096
            and re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", subject), "control_start")
    data = {"issuer": issuer, "backend": backend, "subject": subject, "ca": base64.b64encode(der).decode("ascii")}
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
    match = re.fullmatch(rb"READY ([1-9][0-9]{3,4}) ([a-zA-Z0-9+/]{2,5462}={0,2})\n", line)
    require(match, "control_ready")
    port = int(match[1])
    require(1024 <= port <= 65535 and port != backend and origin(port) + REALM != issuer, "control_ready")
    try:
        der = base64.b64decode(match[2], validate=True)
    except ValueError:
        raise RuntimeError("control_ready") from None
    require(1 <= len(der) <= 4096 and der != ca and base64.b64encode(der) == match[2], "control_ready")
    return origin(port), der


def checked_completion(code, stdout, stderr):
    require(code == 0 and not stderr, "control_exit")
    require(stdout == b"CONTROL_OK\nPASS\n", "control_result")


@contextlib.contextmanager
def serve(binary, env, issuer, backend, subject, der):
    raw = control_input(issuer, backend, subject, der)
    args = [str(binary), "-test.run=^TestAndroidControlInventoryTLS$", "-test.count=1", "-test.timeout=320s"]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, env=env, cwd=binary.parent) as proc:
        try:
            proc.stdin.write(raw)
            proc.stdin.flush()
            address = parse_start(read_start(proc.stdout), issuer, backend, der)
            yield address
            stdout, stderr = proc.communicate(input=b"FINISH\n", timeout=25)
            checked_completion(proc.returncode, stdout, stderr)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
