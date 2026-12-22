"""Validate the immutable native inputs before creating a single-use build directory."""
import hashlib
import json
from pathlib import Path
import re


SOURCES = frozenset(('sing', 'sing-box', 'netbird', 'utls', 'net', 'amneziawg-go'))
SING_MODULE = 'github.com/sagernet/sing'
SING_VERSION = 'v0.8.10'
SING_REVISION = '9404d4d2a252db5bb5dae1bbacaa55bb2bf08ed4'


def check_sing_source(source, bridge: Path):
    # A checksum on an unrelated patch must not stand in for the reviewed
    # upstream tag. The resolved module and each linked ABI are checked too.
    if (not isinstance(source, dict) or source.get('url') != 'https://github.com/SagerNet/sing.git'
            or source.get('base') != SING_REVISION or source.get('revision') != SING_REVISION
            or source.get('localWorkingPatch') is not True or source.get('license') != 'GPL-3.0-or-later'):
        raise ValueError('Unexpected sing source or revision')
    # Require the canonical declarations used by the reviewed bridge, ignoring
    # commented-out replacements and distinct modules such as sing-box.
    lines = [line.partition('//')[0].split() for line in bridge.read_text(encoding='utf-8').splitlines()]
    declarations = [line for line in lines if SING_MODULE in line]
    if (len(declarations) != 2 or [SING_MODULE, SING_VERSION] not in declarations
            or ['replace', SING_MODULE, '=>', '../sing'] not in declarations):
        raise ValueError('Expected the pinned sing module and replacement')


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('Duplicate native lock field')
    return result


def prepare(native: Path, go: str, gomobile: str):
    lock = json.loads((native / 'engine-lock.json').read_bytes(), object_pairs_hook=_unique)
    if go != 'go' + lock['go'] or gomobile != lock['gomobile']:
        raise ValueError('Use the exact Go and gomobile versions from engine-lock.json')
    sources = lock['sources']
    if not isinstance(sources, dict) or sources.keys() != SOURCES:
        raise ValueError('Unexpected native source inventory')
    check_sing_source(sources['sing'], native / 'bridge/go.mod')
    for source in sources.values():
        if not re.fullmatch('[0-9a-f]{40}', source['base']):
            raise ValueError('Native base must be a full commit')

    # Keep the verified bytes for git apply. No assertions or second reads.
    hashes = {name: item['patchSha256'] for name, item in sources.items()}
    hashes['http2-compat'] = lock['compatibilityPatchSha256']
    patches = {}
    for name, digest in hashes.items():
        patch = native / 'patches' / (name + '.patch')
        if patch.is_symlink() or not patch.is_file():
            raise ValueError('Expected a regular native patch')
        data = patch.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError('Native patch differs from engine-lock.json')
        if name == 'sing' and not data:
            raise ValueError('Missing sing working patch')
        patches[name] = data

    work = native / 'build'
    try:
        work.mkdir(mode=0o700)
    except FileExistsError:
        raise ValueError('Use a fresh checkout without an existing native/build') from None
    return work, sources, patches
