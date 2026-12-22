"""Run installer shell guards against fakes only. No Android device is used."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(sys.platform == "linux", "GitHub Actions Linux shell guard")
class InstallerEmulatorTest(unittest.TestCase):
    def invoke(self, mode, script="run_installer_acceptance.sh"):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            # A closed PATH prevents even a regression from reaching a real adb.
            (path / "tr").symlink_to("/usr/bin/tr")
            for name, code in {
                "python3": 'echo "python invoked"; exit 17',
                "adb": 'echo "unguarded adb"; exit 18',
                "timeout": r'''set -eu
test "$1" = --kill-after=5s
test "$3" = adb
test "$4" = -e
case "$5" in
  install|uninstall) test "$2" = 120 ;;
  *) test "$2" = 45 ;;
esac
shift 4
case "$*" in
  "emu avd name") echo syn443-ci; echo OK; if [[ "$MODE" == partial ]]; then exit 124; fi ;;
  "shell getprop ro.build.version.sdk") echo 35 ;;
  "shell getprop ro.hardware") if [[ "$MODE" == wrong ]]; then echo other; else echo ranchu; fi ;;
  "shell pm list packages --user 0 io.syn443.android")
     if [[ "$MODE" == populated ]]; then echo package:io.syn443.android; fi
     if [[ "$MODE" == read_error ]]; then exit 42; fi ;;
  "uninstall io.syn443.android.test") exit 137 ;;
  *) exit 66 ;;
esac''',
            }.items():
                exe = path / name
                exe.write_text("#!/bin/bash\n" + code + "\n", encoding="utf-8")
                exe.chmod(0o700)
            return subprocess.run(
                ["/bin/bash", "tools/" + script], cwd=ROOT,
                env=dict(GITHUB_ACTIONS="true", SYN443_CI_AVD="syn443-ci", MODE=mode, PATH=tmp),
                capture_output=True, text=True, timeout=5,
            )

    def test_installer_requires_a_positive_empty_emulator_read(self):
        for mode, code in (("partial", 124), ("read_error", 42), ("wrong", 1), ("populated", 1), ("empty", 17)):
            with self.subTest(mode=mode):
                result = self.invoke(mode)
                self.assertEqual(code, result.returncode, result.stderr)
                self.assertEqual(mode == "empty", "python invoked" in result.stdout)
                self.assertNotIn("unguarded adb", result.stdout)

    def test_root_rotation_stops_on_timeout_before_any_new_install(self):
        result = self.invoke("empty", "run_root_rotation_acceptance.sh")
        self.assertEqual(137, result.returncode)
        self.assertIn("emulator command timed out", result.stderr)
        self.assertNotIn("python invoked", result.stdout)
        self.assertNotIn("unguarded adb", result.stdout)
