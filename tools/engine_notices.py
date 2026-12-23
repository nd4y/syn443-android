"""Original APK notice bytes and their public engine inventory fingerprints."""
import hashlib
from pathlib import Path
import stat


NOTICES = (
    'assets/licenses/gpl-3.0.txt',
    'assets/licenses/netbird-combined.txt',
    'assets/licenses/netbird-management.txt',
    'assets/licenses/netbird-relay.txt',
    'assets/licenses/netbird-signal.txt',
    'assets/licenses/netbird.txt',
    'assets/licenses/sing-box-notice.txt',
    'assets/licenses/sing-notice.txt',
)


def notice_bytes(root):
    """Read the closed notice directory once for APK or SBOM verification."""
    try:
        directory = Path(root)
        for part in ('', 'app', 'src', 'main', 'assets', 'licenses'):
            directory /= part
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or (hasattr(info, 'st_file_attributes') and
                                                 info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise ValueError('Expected regular engine notice directories')
        if {entry.name for entry in directory.iterdir()} != {Path(name).name for name in NOTICES}:
            raise ValueError('Engine notice inventory mismatch')
        result = {}
        for name in NOTICES:
            entry = directory / Path(name).name
            if not stat.S_ISREG(entry.lstat().st_mode):
                raise ValueError('Expected regular engine notice file')
            data = entry.read_bytes()
            if not data.strip():
                raise ValueError('Empty engine notice')
            result[name] = data
        return result
    except OSError:
        raise ValueError('Cannot read engine notices') from None


def notice_attributes(root):
    return {'notice:' + name: hashlib.sha256(data).hexdigest() for name, data in notice_bytes(root).items()}
