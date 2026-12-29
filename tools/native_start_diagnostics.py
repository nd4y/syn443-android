"""Closed observations for disposable Actions emulators, never a success predicate.

Go1.26.11 runtime/write_err_android.go uses main-buffer tag Go at ERROR;
runtime/cgo/gcc_android.c uses runtime/cgo at FATAL. Sources:
https://github.com/golang/go/blob/go1.26.11/src/runtime/write_err_android.go
https://github.com/golang/go/blob/go1.26.11/src/runtime/cgo/gcc_android.c
Raw buffers, process identities and times stay in RAM and are never returned.
"""
import json
import os
import re
import subprocess

MAX_BYTES = 4 * 1024 * 1024
MAX_LINES = 1200
LOOKBACK_MS = 120_000
PRECURSOR_MS = 5_000
_LINE = re.compile(rb'^[ ]{0,12}(\d{9,13})\.(\d{3,9})\s+(\d{1,10})\s+(\d{1,10})\s+([VDIWEF])\s+([^:\r\n]{1,64}):\s?(.*)$')
_OWNER = re.compile(r'^pid:\s*(\d{1,10}),\s*(?:ppid:\s*\d{1,10},\s*)?tid:\s*\d{1,10},\s*name:\s*(.{1,64}?)\s+>>> io\.syn443\.android:engine <<<$')
_SYNTHETIC = 'panic: SYN443 synthetic native failure'


def report(status, precursor='absent', cause='unknown', intent='unclassified', thread='unknown'):
    assert status in {'correlated', 'none', 'ambiguous', 'invalid', 'truncated', 'unavailable', 'unsupported'}
    assert precursor in {'panic', 'runtime_fatal', 'cgo_fatal', 'absent', 'ambiguous'}
    assert cause in {'panic', 'threads', 'memory', 'gc', 'stack', 'signal', 'concurrency', 'cgo', 'other', 'unknown'}
    assert intent in {'synthetic', 'unclassified'} and thread in {'native_engine', 'other', 'unknown'}
    return dict(schemaVersion=1, status=status, precursor=precursor, cause=cause, intent=intent, thread=thread)


def _records(raw):
    if not isinstance(raw, bytes):
        raise ValueError('format')
    if len(raw) > MAX_BYTES:
        raise ValueError('bounds')
    lines = raw.splitlines()
    if len(lines) > MAX_LINES or any(len(line) > 8192 for line in lines):
        raise ValueError('bounds')
    output = []
    for line in lines:
        if not line or line.startswith(b'--------- beginning of '):
            continue
        match = _LINE.fullmatch(line)
        if match is None:
            raise ValueError('format')
        seconds, fraction, pid, _, priority, tag, message = match.groups()
        at = int(seconds) * 1000 + int(fraction[:3])
        if at > 9_007_199_254_740_991 or not 0 < int(pid) <= 2_147_483_647:
            raise ValueError('format')
        output.append((at, int(pid), priority.decode('ascii'), tag.strip().decode('ascii'), message.decode('utf-8')))
    return output


def _precursor(records, owner, at):
    headers = []
    for when, pid, priority, tag, message in records:
        if pid != owner or not 0 <= at - when <= PRECURSOR_MS:
            continue
        if tag == 'runtime/cgo' and priority == 'F':
            headers.append(('cgo_fatal', 'cgo', 'unclassified'))
        elif tag == 'Go' and priority in {'E', 'F'}:
            if message == _SYNTHETIC:
                headers.append(('panic', 'panic', 'synthetic'))
            elif message.startswith('panic:'):
                headers.append(('panic', 'panic', 'unclassified'))
            elif message.startswith(('fatal error:', 'runtime: failed to create new OS thread')):
                cause = 'other'
                for prefix, category in (
                    ('runtime: failed to create new OS thread', 'threads'), ('fatal error: newosproc', 'threads'),
                    ('fatal error: out of memory', 'memory'), ('fatal error: runtime: out of memory', 'memory'),
                    ('fatal error: found bad pointer in Go heap', 'gc'), ('fatal error: found pointer to free object', 'gc'),
                    ('fatal error: sweep increased allocation count', 'gc'), ('fatal error: stack overflow', 'stack'),
                    ('fatal error: unexpected signal during runtime execution', 'signal'),
                    ('fatal error: non-Go code set up signal handler', 'signal'),
                    ('fatal error: concurrent map', 'concurrency'),
                ):
                    if message.startswith(prefix):
                        cause = category
                        break
                headers.append(('runtime_fatal', cause, 'unclassified'))
    if not headers:
        return 'absent', 'unknown', 'unclassified'
    # Several messages in one known fatal family may be printed in chunks.
    kinds = {value[0] for value in headers}
    if len(kinds) != 1 or any(value[2] == 'synthetic' for value in headers) and any(value[2] != 'synthetic' for value in headers):
        return 'ambiguous', 'unknown', 'unclassified'
    specific = [value for value in headers if value[1] not in {'other', 'unknown'}]
    if len({value[1] for value in specific}) > 1:
        return 'ambiguous', 'unknown', 'unclassified'
    return specific[0] if specific else headers[0]


def classify(crash, main, now_ms):
    """Only exact engine tombstones in the last two minutes can authorize a correlation."""
    if type(now_ms) is not int or not 0 < now_ms <= 9_007_199_254_740_991:
        return report('invalid')
    try:
        crashes, messages = _records(crash), _records(main)
    except ValueError as failure:
        return report('truncated' if failure.args == ('bounds',) else 'invalid')
    blocks, block = [], []
    for row in crashes:
        if row[2:4] != ('F', 'DEBUG'):
            continue
        if row[4].startswith('*** ***') and block:
            blocks.append(block); block = []
        block.append(row)
    if block:
        blocks.append(block)
    candidates = {}
    for block in blocks:
        if len(block) > 100 or not block[0][4].startswith('*** ***') or \
                any(row[1] != block[0][1] for row in block) or \
                not any(row[4] == 'Cmdline: io.syn443.android:engine' for row in block):
            continue
        owners = [_OWNER.fullmatch(row[4]) for row in block]
        owners = [owner for owner in owners if owner is not None]
        if len(owners) != 1 or not any(row[4].startswith('signal 6 (SIGABRT),') for row in block):
            continue
        owner = int(owners[0][1]); at = block[0][0]
        if not 0 < owner <= 2_147_483_647 or not 0 <= now_ms - at <= LOOKBACK_MS:
            continue
        for when, pid, level, tag, message in crashes:
            if pid == owner and level == 'F' and tag == 'libc' and 0 <= at - when <= 2000 and \
                    message.startswith('Fatal signal 6 (SIGABRT),') and re.search(r'\bpid ' + str(owner) + r' \(', message):
                at = when
                break
        if not 0 <= now_ms - at <= LOOKBACK_MS:
            continue
        precursor, cause, intent = _precursor(messages, owner, at)
        thread = 'native_engine' if owners[0][2].strip() == 'native-engine' else 'other'
        candidates[(owner, at)] = report('correlated', precursor, cause, intent, thread)
    ordinary = [value for value in candidates.values() if value['intent'] != 'synthetic']
    if len(ordinary) == 1:
        return ordinary[0]
    if len(ordinary) > 1:
        return report('ambiguous')
    if candidates:
        return next(reversed(candidates.values()))
    return report('none')


def collect(environment=None, run=subprocess.run):
    """Five bounded read-only ADB calls; -e never selects an attached physical phone."""
    if (os.environ if environment is None else environment).get('GITHUB_ACTIONS') != 'true':
        return report('unsupported')
    def read(*arguments):
        try:
            value = run(['adb', '-e', *arguments], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=False)
            if value.returncode != 0 or not isinstance(value.stdout, bytes) or len(value.stdout) > MAX_BYTES:
                return None
            return value.stdout
        except Exception:
            return None
    hardware = read('shell', 'getprop', 'ro.hardware')
    qemu = read('shell', 'getprop', 'ro.kernel.qemu')
    if hardware is None or qemu is None:
        return report('unavailable')
    if hardware.strip() not in {b'ranchu', b'goldfish'} or qemu.strip() != b'1':
        return report('unsupported')
    crash = read('logcat', '-b', 'crash', '-d', '-v', 'threadtime', '-v', 'epoch', '-t', '400')
    main = read('logcat', '-b', 'main', '-d', '-v', 'threadtime', '-v', 'epoch', '-t', '1000', 'Go:E', 'runtime/cgo:F', '*:S')
    now = read('shell', 'date', '+%s')
    if crash is None or main is None or now is None:
        return report('unavailable')
    if re.fullmatch(rb'[0-9]{9,13}\s*', now) is None:
        return report('invalid')
    return classify(crash, main, int(now.strip()) * 1000 + 999)


def main():
    print('Native startup diagnosis: ' + json.dumps(collect(), sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    main()
