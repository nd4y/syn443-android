"""Validate the native library inventory and primary ABI ELF alignment."""
from pathlib import Path
import struct,sys,zipfile

PRIMARY_ABIS = ("arm64-v8a", "x86_64")
GRAPHICS_ABIS = (*PRIMARY_ABIS, "armeabi-v7a", "x86")

def check_elf(data: bytes, abi: str) -> None:
    if len(data)<64 or data[:6]!=b"\x7fELF\x02\x01":
        raise ValueError("Expected little-endian ELF64")
    machine=struct.unpack_from("<H",data,18)[0]
    if machine!={"arm64-v8a":183,"x86_64":62}[abi]:
        raise ValueError("ABI/machine mismatch")
    phoff=struct.unpack_from("<Q",data,32)[0]
    size,count=struct.unpack_from("<HH",data,54)
    if size<56 or not 0<count<=4096 or phoff+size*count>len(data):
        raise ValueError("Invalid program header bounds")
    loads=0
    for i in range(count):
        offset=phoff+i*size
        if struct.unpack_from("<I",data,offset)[0]!=1: continue
        loads+=1
        file_offset,address=struct.unpack_from("<QQ",data,offset+8)
        alignment=struct.unpack_from("<Q",data,offset+48)[0]
        if alignment<16384 or alignment&(alignment-1) or file_offset%alignment!=address%alignment:
            raise ValueError("PT_LOAD does not support16KiB pages")
    if not loads: raise ValueError("No load segments")

def native_inventory(archive: zipfile.ZipFile, *, aar: bool) -> dict[str, zipfile.ZipInfo]:
    """Only the engine AAR contributes Go JNI. Compose adds AndroidX to APKs."""
    prefix = "jni" if aar else "lib"
    required = {f"{prefix}/{abi}/libgojni.so" for abi in PRIMARY_ABIS}
    allowed = set(required)
    if not aar:
        allowed.update(f"lib/{abi}/libandroidx.graphics.path.so" for abi in GRAPHICS_ABIS)
    members = {}
    for entry in archive.infolist():
        name = entry.filename
        if entry.is_dir():
            continue
        if not name.lower().endswith(".so") and not name.startswith(("jni/", "lib/")):
            continue
        if name not in allowed or name in members:
            raise ValueError("Unexpected or duplicate native library")
        if not 0 < entry.file_size <= 128 * 1024 * 1024:
            raise ValueError("Native library outside size bound")
        members[name] = entry
    if not required.issubset(members):
        raise ValueError("Missing primary Go JNI library")
    return members


def check_apk(path: Path) -> int:
    count = 0
    with zipfile.ZipFile(path) as archive:
        for name, info in native_inventory(archive, aar=False).items():
            abi = name.split("/")[1]
            if abi in PRIMARY_ABIS:
                check_elf(archive.read(info), abi)
                count += 1
    return count

if __name__=="__main__":
    print(f"APK ELF16KiB: {check_apk(Path(sys.argv[1]))} primary native libraries passed")

