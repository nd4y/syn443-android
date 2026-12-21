import unittest
import xml.etree.ElementTree as ET
from collect_public_emulator import require_failover, sanitize


class PublicEmulatorTest(unittest.TestCase):
    def test_full_suite_requires_one_passing_exact_failover_case_and_value(self):
        doc = ET.Element('testsuite')
        case = self.failover_case(doc, '8415')
        require_failover([case])
        wrong = ET.Element('testcase', dict(case.attrib, classname='io.syn443.Other'))
        for batch in ([], [wrong], [case, case], [self.failover_case(doc, None)]):
            with self.assertRaises(ValueError):
                require_failover(batch)
        for tag in ('failure', 'error', 'skipped'):
            failed = self.failover_case(doc, '15000')
            ET.SubElement(failed, tag)
            with self.assertRaises(ValueError):
                require_failover([failed])

    def failover_case(self, doc, duration):
        case = ET.SubElement(doc, 'testcase', classname='io.syn443.android.EnrolledVpn',
                             name='enrolledNegotiatedFailoverAutonomouslySwitchesWorkingTun')
        if duration is not None:
            case.set('failoverRecoveryMs', duration)
        return case

    def test_only_the_exact_successful_failover_case_publishes_bounded_milliseconds(self):
        for duration in ('1', '12345', '600000'):
            with self.subTest(duration=duration):
                doc = ET.Element('testsuite', failoverRecoveryMs='sensitive')
                case = self.failover_case(doc, duration)
                case.set('time', 'sensitive')
                ET.SubElement(case, 'system-out').text = 'sensitive'
                self.failover_case(doc, '99').set('classname', 'io.syn443.android.Other')
                self.failover_case(doc, 'sensitive').set('name', 'other')
                result = sanitize(doc)
                self.assertEqual([duration, None, None], [row.get('failoverRecoveryMs') for row in result])
                self.assertNotIn(b'sensitive', ET.tostring(result))

    def test_missing_noncanonical_or_unbounded_success_duration_is_rejected_without_echo(self):
        for duration in (None, '', '0', '00', '01', '+1', '-1', ' 1', '1 ', '1\n', '1.0', '1e2',
                         '１', '1٢', '600001', '1000000', '9' * 5000, 'sensitive'):
            with self.subTest():
                doc = ET.Element('testsuite')
                self.failover_case(doc, duration)
                with self.assertRaisesRegex(ValueError, '^Missing or invalid failover recovery duration$'):
                    sanitize(doc)

    def test_failed_or_skipped_failover_preserves_outcome_without_a_measurement(self):
        for tag in ('failure', 'error', 'skipped'):
            for duration in (None, '123', 'sensitive'):
                with self.subTest(tag=tag, duration=duration):
                    doc = ET.Element('testsuite')
                    ET.SubElement(self.failover_case(doc, duration), tag, message='sensitive')
                    result = sanitize(doc)
                    self.assertIsNotNone(result.find('testcase/' + tag))
                    self.assertNotIn(b'failoverRecoveryMs', ET.tostring(result))
                    self.assertNotIn(b'sensitive', ET.tostring(result))

    def test_duplicate_failover_cannot_supply_two_measurements(self):
        doc = ET.Element('testsuite')
        self.failover_case(doc, '5')
        self.failover_case(doc, '6')
        with self.assertRaisesRegex(ValueError, 'Duplicate test case'):
            sanitize(doc)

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
