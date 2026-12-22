from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

from check_online_upgrade import CASE, SUITE, publish


class OnlineUpdateEvidenceTest(unittest.TestCase):
    def test_accepts_only_the_exact_success_without_carrying_runner_output(self):
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            source = directory / 'online-upgrade.xml'
            result = directory / 'online-success.xml'
            for issue in ('missing', 'skipped', 'duplicate', 'wrong', 'failed', 'unexpected', 'text', 'ok'):
                with self.subTest(issue=issue):
                    report = ET.Element('testsuite', dict(SUITE))
                    item = ET.SubElement(report, 'testcase', dict(CASE))
                    if issue == 'missing':
                        report.remove(item)
                    elif issue == 'skipped':
                        ET.SubElement(item, 'skipped')
                    elif issue == 'duplicate':
                        ET.SubElement(report, 'testcase', dict(CASE))
                    elif issue == 'wrong':
                        item.set('name', 'enrolledVersionUpgradeRetainsBindingPolicyAndRealTun')
                    elif issue == 'failed':
                        report.set('failures', '1')
                    elif issue == 'unexpected':
                        item.set('extra', 'untrusted')
                    elif issue == 'text':
                        item.text = 'untrusted'
                    report.append(ET.Comment('runner-only'))
                    ET.ElementTree(report).write(source)
                    if issue != 'ok':
                        with self.assertRaises(ValueError):
                            publish(directory)
                        self.assertFalse(result.exists())
                    else:
                        publish(directory)
                        self.assertNotIn(b'runner-only', result.read_bytes())
                        self.assertEqual(ET.parse(result).getroot()[0].attrib, CASE)
                        with self.assertRaises(FileExistsError):
                            publish(directory)

    def test_only_runs_after_the_earlier_fixture_has_retired(self):
        root = Path(__file__).resolve().parents[1]
        ci = (root / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        chain = ['bash tools/run_root_rotation_acceptance.sh',
                 'bash tools/run_installer_acceptance.sh --online-upgrade',
                 'python3 tools/check_online_upgrade.py',
                 'python3 tools/finish_installer_emulator.py',
                 'name: syn443-online-upgrade-outcome']
        positions = [ci.index(command) for command in chain]
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn('online-upgrade.xml', ci)
        self.assertIn('upgrade-fixture/online-success.xml', ci)
