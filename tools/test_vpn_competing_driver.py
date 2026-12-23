from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET
from types import SimpleNamespace
from unittest.mock import Mock,patch
from run_vpn_competing import finalize_evidence,observe_revoked,require_resume_rejected
from run_vpn_process_faults import ControlUnavailable
from syn443ctl import ControlError


class CompetingRevocationBoundaryTest(unittest.TestCase):
    off=dict(phase='Off',desiredOn=False,generation=42,configRevision='synthetic',
             engineStateKnown=True,engineActive=False,heavyWallMs=[100])

    def test_unknown_or_missing_status_restarts_the_off_observation_window(self):
        states=[self.off,dict(self.off,engineStateKnown=False,engineActive=None),self.off,
                ControlUnavailable('controller restarting'),self.off,self.off,self.off]
        def poll(predicate,timeout):
            self.assertEqual([False]*6+[True],[predicate() for _ in states])
        with patch('run_vpn_competing.pid',return_value=''),patch('run_vpn_competing.call',side_effect=states) as read, \
             patch('run_vpn_competing.time') as clock,patch('run_vpn_competing.await_condition',side_effect=poll):
            clock.monotonic.side_effect=[1,6,12,16,17]
            observe_revoked(self.off,SimpleNamespace(progress=9),9,5)
        self.assertEqual(['status']*len(states),[entry.args[0] for entry in read.call_args_list])

    def test_owner_traffic_or_intent_drift_fails_even_for_one_sample(self):
        for changes,native,progress in [
            ({},'123',9),({},'',10),({'engineActive':True},'',9),({'phase':'Connecting'},'',9),
            ({'desiredOn':True},'',9),({'generation':43},'',9),({'configRevision':'other'},'',9),
            ({'heavyWallMs':[100,200]},'',9),
        ]:
            with self.subTest(changes=changes,native=native,progress=progress), \
                 patch('run_vpn_competing.pid',return_value=native), \
                 patch('run_vpn_competing.call',return_value=dict(self.off,**changes)), \
                 patch('run_vpn_competing.await_condition',side_effect=lambda predicate,timeout:predicate()), \
                 self.assertRaises(AssertionError):
                observe_revoked(self.off,SimpleNamespace(progress=progress),9,5)

    def test_multiple_native_owners_are_not_a_retryable_status_error(self):
        with patch('run_vpn_competing.pid',side_effect=ControlUnavailable('multiple')), \
             patch('run_vpn_competing.await_condition',side_effect=lambda predicate,timeout:predicate()), \
             self.assertRaisesRegex(AssertionError,'Multiple native owners'):
            observe_revoked(self.off,SimpleNamespace(progress=9),9,5)

    def test_resume_requires_explicit_rejection_and_never_replays_a_failed_command(self):
        device=Mock()
        device.call.side_effect=ControlError('command_rejected',4)
        require_resume_rejected(device)
        device.call.assert_called_once_with('vpn-resume')
        device.reset_mock()
        device.call.side_effect=ControlError('adb_failed',3)
        with self.assertRaises(ControlError):require_resume_rejected(device)
        device.call.assert_called_once_with('vpn-resume')
        with self.assertRaisesRegex(AssertionError,'Resume accepted'):require_resume_rejected(Mock())


class CompetingCleanupEvidenceTest(unittest.TestCase):
    def fixture(self,failed=False):
        suite=ET.Element('testsuite')
        case=ET.SubElement(suite,'testcase',name='synthetic-ownership-case')
        if failed:ET.SubElement(case,'failure',message='original').text='Original failed scenario'
        return suite,case

    def test_original_failed_case_survives_cleanup_errors_and_all_resources_are_attempted(self):
        calls=[]
        def fail():calls.append('failure');raise RuntimeError('not exported')
        with tempfile.TemporaryDirectory() as directory:
            out=Path(directory)/'nested/result.xml';suite,case=self.fixture(True)
            finalize_evidence(suite,case,out,[('stop',fail),('shutdown',lambda:calls.append('shutdown')),('close',lambda:calls.append('close'))])
            self.assertEqual(['failure','shutdown','close'],calls)
            failures=list(ET.parse(out).getroot().iter('failure'))
            self.assertEqual(1,len(failures));self.assertEqual('original',failures[0].get('message'))
            self.assertEqual('Original failed scenario',failures[0].text)

    def test_cleanup_failure_turns_an_otherwise_successful_case_into_failure(self):
        def fail():raise OSError('not exported')
        with tempfile.TemporaryDirectory() as directory:
            out=Path(directory)/'result.xml';suite,case=self.fixture()
            with self.assertRaisesRegex(AssertionError,'cleanup failed'):
                finalize_evidence(suite,case,out,[('reverse-remove',fail)])
            failure=next(ET.parse(out).getroot().iter('failure'))
            self.assertEqual('fixture_cleanup_failed',failure.get('message'))
            self.assertEqual('reverse-remove:OSError',failure.text)

    def test_successful_cleanup_does_not_invent_a_failure_or_skip(self):
        with tempfile.TemporaryDirectory() as directory:
            out=Path(directory)/'result.xml';suite,case=self.fixture()
            finalize_evidence(suite,case,out,[('close',lambda:None)])
            result=ET.parse(out).getroot()
            self.assertEqual(1,len(list(result.iter('testcase'))))
            self.assertFalse(list(result.iter('failure'))+list(result.iter('skipped')))


if __name__=='__main__':unittest.main()
