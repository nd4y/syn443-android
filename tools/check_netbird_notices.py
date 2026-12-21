"""Compare the five packaged NetBird notices with the pinned, unpatched Git blobs."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


NOTICES = {
    '': 'netbird.txt',
    'management': 'netbird-management.txt',
    'relay': 'netbird-relay.txt',
    'signal': 'netbird-signal.txt',
    'combined': 'netbird-combined.txt',
}
LICENSE_NAMES = (b'LICENSE', b'LICENSE.md')


def _directory(root, *parts):
    path = root
    for part in ('', *parts):
        path = path / part
        if not stat.S_ISDIR(path.lstat().st_mode):
            raise ValueError('NetBird notice path must contain only ordinary directories')
    return path


def _read(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError('NetBird notice inputs must be regular files')
    return path.read_bytes()


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('Duplicate engine lock field')
    return result


def _git(checkout, *args):
    # Inspect this checkout only. Never use a parent repository, a replacement
    # object, a checkout filter, or an on-demand download of a missing object.
    env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_LAZY_FETCH='1')
    return subprocess.run(
        ['git', '--no-replace-objects', '--git-dir=.git', *args], cwd=checkout, env=env,
        stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=15,
    ).stdout


def _original(checkout, revision, folder):
    tree = revision + ':' + folder if folder else revision
    entries = []
    for row in _git(checkout, 'ls-tree', '-z', tree).split(b'\0'):
        header, _, name = row.partition(b'\t')
        if name.lower() in (b'license', b'license.md'):
            entries.append((header, name))
    if len(entries) != 1 or entries[0][1] not in LICENSE_NAMES:
        raise ValueError('Missing or ambiguous upstream NetBird license')
    header, name = entries[0]
    match = re.fullmatch(rb'100(?:644|755) blob ([0-9a-f]{40})', header)
    if not match:
        raise ValueError('Upstream NetBird license must be a regular Git blob')
    return name.decode('ascii'), _git(checkout, 'cat-file', 'blob', match[1].decode('ascii'))


def verify(root: Path, checkout: Path) -> None:
    try:
        lock = _read(_directory(root, 'native') / 'engine-lock.json')
        source = json.loads(lock, object_pairs_hook=_unique)['sources']['netbird']
        revision = source['revision']
        if not re.fullmatch('[0-9a-f]{40}', revision) or source['base'] != revision:
            raise ValueError('Expected an identical full NetBird base and revision')
        _directory(checkout, '.git')
        if (_git(checkout, 'rev-parse', '--verify', 'HEAD').strip() != revision.encode('ascii')
                or _git(checkout, 'cat-file', '-t', revision).strip() != b'commit'):
            raise ValueError('NetBird checkout is not at the pinned commit')
        assets = _directory(root, 'app', 'src', 'main', 'assets', 'licenses')
        names = {p.name for p in assets.iterdir() if p.name.lower().startswith('netbird')}
        if names != set(NOTICES.values()):
            raise ValueError('Missing or unexpected packaged NetBird notice')
        for folder, asset in NOTICES.items():
            name, original = _original(checkout, revision, folder)
            directory = _directory(checkout, folder)
            candidates = [p.name for p in directory.iterdir() if p.name.lower() in ('license', 'license.md')]
            if candidates != [name] or not original.strip() or _read(directory / name) != original:
                raise ValueError('Missing, ambiguous or modified checkout license for ' + asset)
            if _read(assets / asset) != original:
                raise ValueError('Packaged notice differs from the upstream blob for ' + asset)
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, UnicodeError, json.JSONDecodeError):
        raise ValueError('Cannot verify NetBird lock, Git objects or notice files') from None


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Usage: check_netbird_notices.py NETBIRD_CHECKOUT')
    try:
        verify(Path(__file__).resolve().parents[1], Path(sys.argv[1]))
    except ValueError as error:
        raise SystemExit(str(error)) from None
    print('Verified five packaged NetBird notices against pinned Git blobs')
