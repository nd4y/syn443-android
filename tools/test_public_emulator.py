import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
import tempfile
from contextlib import redirect_stdout
import io
from collect_public_emulator import sanitize, sanitize_portal, publish
from captive_portal_settings import CASE


class PublicEmulatorTest(unittest.TestCase):
    def test_portal_publication_is_separate_api35_only_and_never_reuses_stale_output(self):
        doc = ET.Element('testsuite', syn443ApiLevel='35', syn443Fixture='captive-portal-localhost-v1',
                         hostname='private synthetic host')
        case = ET.SubElement(doc, 'testcase', classname=CASE[0], name=CASE[1])
        ET.SubElement(case, 'failure', message='private synthetic message').text = 'private stack'
        clean = sanitize_portal(doc, '35')
        self.assertNotIn('private', ET.tostring(clean).decode())
        self.assertEqual(clean.get('failures'), '1')
        for sdk in ('29', '37.0', None):
            with self.assertRaises(ValueError):
                sanitize_portal(doc, sdk)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            folder = root / 'app/build/outputs/androidTest-results/connected'
            folder.mkdir(parents=True)
            ordinary = ET.Element('testsuite')
            ET.SubElement(ordinary, 'testcase', classname='io.syn443.ExampleTest', name='oldCase')
            ET.ElementTree(ordinary).write(folder / 'TEST-packaged.xml')
            portal = folder / 'TEST-captive-portal.xml'
            ET.ElementTree(doc).write(portal)
            with redirect_stdout(io.StringIO()):
                publish(root, '35')
            out = root / 'public-evidence/emulator'
            normal = (out / 'tests.xml').read_bytes()
            self.assertEqual(len(list(ET.fromstring(normal).iter('testcase'))), 1)
            self.assertTrue((out / 'captive-portal.xml').exists())
            portal.unlink()
            with redirect_stdout(io.StringIO()):
                publish(root, '29')
            self.assertEqual(normal, (out / 'tests.xml').read_bytes())
            self.assertFalse((out / 'captive-portal.xml').exists())
            ET.ElementTree(doc).write(folder / 'TEST-packaged.xml')
            with self.assertRaises(ValueError):
                publish(root, '35')

    def test_allowlist_removes_payloads_and_system_metadata(self):
        doc = ET.Element('testsuite', hostname='sensitive-host', name='sensitive-suite')
        props = ET.SubElement(doc, 'properties')
        ET.SubElement(props, 'property', name='secret', value='sensitive-value')
        case = ET.SubElement(doc, 'testcase', classname='io.syn443.ExampleTest', name='probe',
                             device='sensitive-device', time='sensitive-time')
        ET.SubElement(case, 'failure', message='sensitive-message').text = 'sensitive-stack'
        ET.SubElement(case, 'system-out').text = 'sensitive-output'
        result = sanitize(doc)
        self.assertNotIn('sensitive', ET.tostring(result).decode())
        self.assertEqual(result.attrib['tests'], '1')
        self.assertEqual(result.attrib['failures'], '1')
        self.assertEqual(result.find('testcase').attrib, {'classname': 'io.syn443.ExampleTest', 'name': 'probe'})

    def test_pass_error_skip_counts_are_preserved(self):
        doc = ET.Element('testsuite')
        for name, tag in (('passes', None), ('errors', 'error'), ('skips', 'skipped')):
            case = ET.SubElement(doc, 'testcase', classname='io.syn443.ExampleTest', name=name)
            if tag:
                ET.SubElement(case, tag)
        result = sanitize(doc)
        self.assertEqual({key: result.get(key) for key in ('tests', 'failures', 'errors', 'skipped')},
                         {'tests': '3', 'failures': '0', 'errors': '1', 'skipped': '1'})

    def test_missing_invalid_or_duplicate_cases_are_rejected(self):
        with self.assertRaises(ValueError):
            sanitize(ET.Element('testsuite'))
        for classname, name in (('foreign.Test', 'probe'), ('io.syn443.Test', 'unsafe/value')):
            doc = ET.Element('testsuite')
            ET.SubElement(doc, 'testcase', classname=classname, name=name)
            with self.assertRaises(ValueError):
                sanitize(doc)
        doc = ET.Element('testsuite')
        for _ in range(2):
            ET.SubElement(doc, 'testcase', classname='io.syn443.Test', name='probe')
        with self.assertRaises(ValueError):
            sanitize(doc)
