"""Bounded host receipt timings; never Android execution times or test verdicts."""
import codecs
import json
import os
import re
import selectors
import subprocess
import time


MAX_OUTPUT = 8 * 1024 * 1024  # The existing packaged-runner output admission bound.
MAX_STATUS_EVENTS = 20000  # Two events for the existing maximum 10000 test cases.
MAX_RECEIPT_MS = 3600000  # Diagnostic number bound, never a process timeout.
LIFECYCLE_CLASS = 'io.syn443.android.VpnLifecycleTest'
REASONS = {'deadline', 'case_failure', 'invalid_stream', 'runner_stopped'}
_read_pipe = os.read


class HostReceiptTiming:
    def __init__(self, methods, timeout):
        self.methods = frozenset(methods)
        self.budget_ms = int(timeout * 1000)
        self.samples = []
        self.confirmed = {}
        self.elapsed_ms = None
        self.valid = True
        self._decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
        self._pending = ''
        self._index = 0
        self._origin = None
        self._last = None

    @classmethod
    def from_source(cls, root, timeout):
        path = root / 'app/src/androidTest/kotlin/io/syn443/android/VpnLifecycleTest.kt'
        methods = re.findall(r'@Test\s+fun\s+([A-Za-z_][A-Za-z0-9_]{0,199})\s*\(', path.read_text(encoding='utf-8'))
        return cls(methods, timeout)

    def begin(self, now):
        self._origin = self._last = now

    def _offset(self, now):
        if self._origin is None or now < self._last:
            self.valid = False
            return None
        self._last = now
        elapsed = (now - self._origin) // 1000000
        if not 0 <= elapsed <= MAX_RECEIPT_MS:
            self.valid = False
            return None
        self.elapsed_ms = elapsed
        return elapsed

    def feed(self, raw, now, *, eof=False):
        elapsed = self._offset(now)
        if not self.valid:
            return
        # Keep the same UTF-8 replacement/splitlines behavior as the full parser.
        # There is no smaller line limit: total input is already bounded at8MiB.
        text = self._pending + self._decoder.decode(raw, final=eof)
        lines = text.splitlines(keepends=True)
        self._pending = ''
        if lines and not eof and not lines[-1].endswith(('\n', '\r', '\v', '\f', '\x1c', '\x1d', '\x1e', '\x85', '\u2028', '\u2029')):
            self._pending = lines.pop()
        for line in lines:
            line = line.splitlines()[0] if line.splitlines() else ''
            if not line.startswith('INSTRUMENTATION_STATUS_CODE: '):
                continue
            value = line.removeprefix('INSTRUMENTATION_STATUS_CODE: ')
            if value not in {'1', '0', '-1', '-2', '-3', '-4'} or len(self.samples) >= MAX_STATUS_EVENTS:
                self.valid = False
                self.samples.clear()
                return
            self.samples.append((int(value), elapsed))

    def stopped(self, now):
        # A timeout must not turn an unterminated final line into an event.
        self._offset(now)

    def confirm(self, identity, code):
        """Called only after the existing parser validates the complete status."""
        if not self.valid:
            return
        if self._index >= len(self.samples) or self.samples[self._index][0] != code:
            self.valid = False
            self.confirmed.clear()
            return
        _, offset = self.samples[self._index]
        self._index += 1
        classname, method = identity
        if classname != LIFECYCLE_CLASS or method not in self.methods:
            return
        if code == 1:
            self.confirmed[method] = {'method': method, 'startedAtMs': offset, 'state': 'active'}
        else:
            row = self.confirmed.get(method)
            if row is None or offset < row['startedAtMs']:
                self.valid = False
                self.confirmed.clear()
                return
            row.update(state='finished', finishedAtMs=offset, observedDurationMs=offset - row['startedAtMs'])

    def document(self, reason):
        if reason not in REASONS:
            raise ValueError('Unknown closed timing reason')
        rows = []
        if self.valid and self.elapsed_ms is not None:
            for row in self.confirmed.values():
                value = dict(row)
                if value['state'] == 'active':
                    value['observedDurationMs'] = self.elapsed_ms - value['startedAtMs']
                rows.append(value)
        result = {'schemaVersion': 1, 'clock': 'host_monotonic_receipt', 'reason': reason,
                  'budgetMs': self.budget_ms, 'state': 'available' if rows else 'unavailable',
                  'observedElapsedMs': self.elapsed_ms if self.valid else None,
                  'class': LIFECYCLE_CLASS, 'cases': rows}
        # Refuse an oversized diagnostic, never a previously valid test stream.
        if len(json.dumps(result).encode('utf-8')) > 32768:
            result.update(state='unavailable', cases=[])
        return result

    def write_failure(self, root, reason):
        doc = self.document(reason)
        active = [row for row in doc['cases'] if row['state'] == 'active']
        duration = str(active[0]['observedDurationMs']) if len(active) == 1 else 'unavailable'
        print(f'Instrumentation host receipt timing: state={doc["state"]}; lifecycle_cases={len(doc["cases"])}; active_observed_ms={duration}')
        try:
            path = root / 'public-evidence/emulator/instrumentation-timing.json'
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(doc, separators=(',', ':')) + '\n', encoding='utf-8')
        except OSError:
            # Keep the original failure and a closed log fallback if storage or
            # the existing zero-XML artifact gate cannot retain the diagnostic.
            print('Instrumentation host receipt artifact: unavailable')


def collect_instrumentation(command, *, timeout, timing):
    """Own exactly one child; kill/reap on timeout/cancellation, inherit stderr.

    Linux Actions uses a selector. Python3.12+ Windows nonblocking pipes also
    permit the small real-pipe unit fixtures, with no background reader thread.
    """
    output = bytearray()
    process = subprocess.Popen(command, stdout=subprocess.PIPE)
    selector = None
    stopped_at = None
    try:
        assert process.stdout is not None
        os.set_blocking(process.stdout.fileno(), False)
        if os.name != 'nt':
            selector = selectors.DefaultSelector()
            selector.register(process.stdout, selectors.EVENT_READ)
        started = time.monotonic_ns()
        deadline = started + int(timeout * 1000000000)
        timing.begin(started)
        while True:
            now = time.monotonic_ns()
            if now >= deadline:
                raise subprocess.TimeoutExpired(command, timeout, output=bytes(output))
            if selector is not None and not selector.select((deadline - now) / 1000000000):
                raise subprocess.TimeoutExpired(command, timeout, output=bytes(output))
            if time.monotonic_ns() >= deadline:
                raise subprocess.TimeoutExpired(command, timeout, output=bytes(output))
            try:
                chunk = _read_pipe(process.stdout.fileno(), 65536)
            except BlockingIOError:
                time.sleep(min(0.01, max(0, (deadline - time.monotonic_ns()) / 1000000000)))
                continue
            received = time.monotonic_ns()
            if received >= deadline:
                raise subprocess.TimeoutExpired(command, timeout, output=bytes(output))
            if not chunk:
                timing.feed(b'', received, eof=True)
                break
            if len(output) + len(chunk) > MAX_OUTPUT:
                raise ValueError('Instrumentation result exceeded its output limit')
            output.extend(chunk)
            timing.feed(chunk, received)
        remaining = max(0, (deadline - time.monotonic_ns()) / 1000000000)
        try:
            code = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            raise subprocess.TimeoutExpired(command, timeout, output=bytes(output)) from None
        if code:
            raise subprocess.CalledProcessError(code, command, output=bytes(output))
        return subprocess.CompletedProcess(command, code, stdout=bytes(output))
    except BaseException:
        stopped_at = time.monotonic_ns()
        if process.poll() is None:
            process.kill()
        process.wait()
        raise
    finally:
        timing.stopped(stopped_at if stopped_at is not None else time.monotonic_ns())
        if selector is not None:
            selector.close()
        if process.stdout is not None:
            process.stdout.close()
