"""No interaction with a real process or Android device."""
import signal
import tempfile
from pathlib import Path
from unittest import TestCase, skipUnless
from unittest.mock import Mock
import sys

from finish_installer_emulator import owned_emulator, require_fixture, stop


class InstallerShutdownTest(TestCase):
    def test_requires_exact_runner_and_disposable_avd(self):
        env = dict(GITHUB_ACTIONS="true", SYN443_RUNNER="github-hosted", SYN443_CI_AVD="syn443-ci", RUNNER_OS="Linux")
        for key in env:
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                require_fixture({**env, key: "other"}, Mock(side_effect=AssertionError))
        for name, api in (("other", "35"), ("syn443-ci", "29")):
            with self.assertRaises(RuntimeError):
                require_fixture(env, Mock(side_effect=[name + "\nOK\n", api]))
        require_fixture(env, Mock(side_effect=["syn443-ci\r\nOK\r\n", "35\n"]))

    @skipUnless(sys.platform == "linux", "Linux process descriptor fixture")
    def test_must_match_sdk_executable_and_unique_avd_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sdk = root / "sdk"
            proc = root / "fixture"
            proc.mkdir()
            binary = sdk / "emulator/qemu/linux-x86_64/qemu-system-x86_64-headless"
            binary.parent.mkdir(parents=True)
            binary.touch()
            (proc / "exe").symlink_to(binary)
            base = [b"qemu", b"-port", b"5554", b"-avd", b"syn443-ci"]
            for argv, permitted in [(base, True), (base[:-1], False), (base[:-1] + [b"other"], False),
                                    (base + [b"-port", b"5554"], False),
                                    (base[:2] + [b"5560"] + base[3:], False)]:
                (proc / "cmdline").write_bytes(b"\0".join(argv) + b"\0")
                self.assertEqual(permitted, owned_emulator(proc, sdk))
                self.assertFalse(owned_emulator(proc, root))

    @skipUnless(sys.platform == "linux", "Linux signals")
    def test_acknowledgement_is_not_exit_and_escalation_is_bounded(self):
        term, kill = signal.SIGTERM, signal.SIGKILL
        for outcomes, signals in [([True], []), ([False, True], [term]), ([False, False, True], [term, kill])]:
            waits, sent = [], []
            def wait(seconds):
                waits.append(seconds)
                return outcomes[len(waits) - 1]
            stop(lambda *args: "OK: bye\nOK", wait, sent.append)
            self.assertEqual(signals, sent)
            self.assertEqual([30, 10, 5][:len(outcomes)], waits)
        with self.assertRaisesRegex(RuntimeError, "could not be confirmed"):
            stop(lambda *args: "OK", lambda _: False, lambda _: None)
        with self.assertRaisesRegex(RuntimeError, "acknowledge"):
            stop(lambda *args: "KO", Mock(side_effect=AssertionError), Mock(side_effect=AssertionError))
