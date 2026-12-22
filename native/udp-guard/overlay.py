"""Create disposable upstream/fixed overlays from the same locked sing commit."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

work = Path(sys.argv[1]).resolve(strict=True)
source = work / "sing"
resolved = subprocess.check_output(
    ["go", "list", "-mod=readonly", "-m", "-f", "{{.Dir}}", "github.com/sagernet/sing"],
    text=True,
).strip()
if Path(resolved).resolve(strict=True) != source:
    raise SystemExit("UDP test and bridge must consume the same local module")

package = source / "common/udpnat2"
target = package / "service.go"
guard = package / "syn443_handoff_test.go"
if guard.exists():
    raise SystemExit("unexpected UDP test target")
original = subprocess.check_output(
    ["git", "-C", source, "show", "HEAD:common/udpnat2/service.go"]
)
if hashlib.sha256(original).hexdigest() != "3011460ce5fb88b9b43722527098cd32752244089d04f13537a3bcb0db7623d0":
    raise SystemExit("review the UDP test interleaving for this upstream version")
fixed = target.read_bytes()
if fixed == original:
    raise SystemExit("missing UDP fix")
marker = b"\tconn.handlerAccess.RUnlock()\n\tbuffer := readWaitOptions.NewPacketBuffer()"
for variant, data in (("upstream", original), ("fixed", fixed)):
    if data.count(marker) != 1:
        raise SystemExit("missing or ambiguous UDP handoff boundary")
    instrumented = data.replace(
        marker,
        marker.replace(b"\n", b"\n\tif syn443BeforeCopy != nil { syn443BeforeCopy(conn) }\n"),
    )
    enqueue = b"\tselect {\n\tcase conn.packetChan <- packet:"
    if data.count(enqueue) != 1:
        raise SystemExit("missing or ambiguous UDP enqueue boundary")
    instrumented = instrumented.replace(
        enqueue,
        b"\tif syn443BeforeSend != nil { syn443BeforeSend(conn) }\n" + enqueue,
    )
    replacement = work / f"udp-{variant}.go"
    with replacement.open("xb") as output:
        output.write(instrumented)
        output.write(b'\nvar syn443BeforeCopy func(*natConn)\n')
        output.write(b'var syn443BeforeSend func(*natConn)\n')
        output.write(f'const syn443Variant = "{variant}"\n'.encode())
    mapping = {
        str(target): str(replacement),
        str(guard): str(Path(__file__).resolve().with_name("handoff_test.go")),
    }
    with (work / f"udp-{variant}.json").open("x", encoding="utf-8") as output:
        json.dump({"Replace": mapping}, output)
