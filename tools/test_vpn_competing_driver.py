import os
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET
from types import SimpleNamespace
from unittest.mock import Mock,patch
import run_vpn_competing as driver
from run_vpn_competing import finalize_evidence,observe_revoked,require_resume_rejected
from run_vpn_process_faults import ControlUnavailable
from syn443ctl import ControlError


class CompetingRevocationBoundaryTest(unittest.TestCase):
    off=dict(phase='Off',desiredOn=False,generation=42,configRevision='synthetic',reason='vpn_permission_revoked',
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
            ({'reason':'user_stop'},'',9),({'reason':None},'',9),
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


class CompetingHomeActionTest(unittest.TestCase):
    window=b'mCurrentFocus=Window{f01 u0 io.syn443.android/.MainActivity}'
    off=CompetingRevocationBoundaryTest.off
    on=dict(off,phase='Online',generation=43,desiredOn=True,engineActive=True,reason='healthy')
    stopped=dict(off,generation=44,reason='user_stop',events=[dict(phase='Off',intentGeneration=44,code='user_stop')])

    def setUp(self):
        def fake(name,**kwargs):
            item=patch.object(driver,name,**kwargs)
            self.addCleanup(item.stop)
            return item.start()
        env=patch.dict(os.environ,SYN443_SSH_MATRIX_API='35')
        env.start()
        self.addCleanup(env.stop)
        self.target=fake('check_target')
        self.adb=fake('adb',side_effect=self.read_avd)
        self.tree=fake('tree')
        self.tap=fake('tap')
        self.call=fake('call')
        self.pid=fake('pid')
        fake('time')
        def poll(predicate,timeout):
            for _ in range(6):
                if predicate():return
            raise TimeoutError('No verified transition')
        fake('await_condition',side_effect=poll)
        self.proxy=SimpleNamespace(progress=9)

    def read_avd(self,*args,**kwargs):
        if args==('shell','getprop','ro.build.version.sdk'):return b'35'
        if args==('shell','dumpsys','window','displays'):return self.window
        self.fail('unexpected AVD action')

    def screen(self,connect=True,package=driver.PACKAGE,reason=None,duplicate=False,x=8):
        root=ET.Element('hierarchy')
        ET.SubElement(root,'node',package=package,text='VPN выключен' if connect else 'VPN включён',bounds='[0,0][120,20]')
        if connect or reason is not None:
            ET.SubElement(root,'node',package=package,text=driver.REVOKED_TEXT if reason is None else reason,bounds='[0,21][120,60]')
        for _ in range(2 if duplicate else 1):
            button=ET.SubElement(root,'node',package=package,clickable='true',enabled='true',bounds=f'[{x},61][120,100]')
            ET.SubElement(button,'node',package=package,text='Подключиться' if connect else 'Отключить',bounds='[10,62][110,99]')
        return root

    def test_only_the_three_matching_actions_avds_may_be_tapped(self):
        for matrix,sdk in [('29',b'29'),('35',b'35'),('37.0',b'37')]:
            with patch.dict(os.environ,SYN443_SSH_MATRIX_API=matrix):
                self.adb.side_effect=[sdk,b'34']
                driver.require_matrix_avd()
                with self.assertRaises(AssertionError):driver.tap_home_once(True,Mock())
        self.target.side_effect=RuntimeError('not disposable')
        with self.assertRaises(RuntimeError):driver.tap_home_once(True,Mock())
        self.tree.assert_not_called()
        self.tap.assert_not_called()

    def test_real_buttons_require_stable_context_then_observe_both_generations_and_native_exit(self):
        start=self.screen()
        stop=self.screen(False)
        self.tree.side_effect=[self.screen(reason=''),self.screen(duplicate=True),self.screen(x=6),start,start,stop,stop]
        self.pid.side_effect=['','77','77','']
        self.call.side_effect=[self.off,self.off,dict(self.on,phase='Connecting',engineActive=False),self.on,
                               self.on,self.on,dict(self.stopped,reason=None),self.stopped,self.stopped]
        self.tap.side_effect=lambda node:setattr(self.proxy,'progress',10)
        driver.home_transition(self.off,True,self.proxy,9,'')
        driver.home_transition(self.on,False,self.proxy,10,'77')
        self.assertEqual([start[-1],stop[-1]],[entry.args[0] for entry in self.tap.call_args_list])
        self.assertEqual([('status',)]*9,[entry.args for entry in self.call.call_args_list])
        self.assertEqual(4,self.pid.call_count)

    def test_missing_cause_foreign_button_lost_focus_and_unconfirmed_owner_never_tap(self):
        for root in [self.screen(reason='Прежнее сообщение'),self.screen(package='other'),self.screen(duplicate=True),
                     self.screen(False,reason=driver.REVOKED_TEXT)]:
            self.tree.return_value=root
            with self.assertRaises(AssertionError):driver.tap_home_once(root[0].get('text')=='VPN выключен',Mock())
        self.tree.return_value=self.screen()
        self.window=b'mCurrentFocus=Window{abc u0 com.android.vpndialogs/.ConfirmDialog}'
        with self.assertRaises(AssertionError):driver.tap_home_once(True,Mock())
        self.window=type(self).window
        self.adb.side_effect=[b'35',self.window,self.window,self.window.replace(b'f01',b'f02')]
        with self.assertRaisesRegex(AssertionError,'lost focus'):driver.tap_home_once(True,Mock())
        self.adb.side_effect=self.read_avd
        self.pid.return_value=''
        for change in [dict(generation=43),dict(engineActive=None),dict(engineStateKnown=False),
                       dict(reason='user_stop'),dict(configRevision='stale')]:
            self.call.return_value=dict(self.off,**change)
            with self.assertRaises(AssertionError):driver.home_transition(self.off,True,self.proxy,9,'')
        self.tap.assert_not_called()

    def test_ambiguous_tap_is_never_replayed_or_replaced_by_a_command(self):
        self.tap.side_effect=TimeoutError
        for connect in (True,False):
            self.tree.return_value=self.screen(connect)
            with self.assertRaises(TimeoutError):driver.tap_home_once(connect,Mock())
        self.assertEqual(2,self.tap.call_count)
        self.call.assert_not_called()

    def test_wrong_generation_profile_stale_health_or_wrong_stop_event_cannot_pass(self):
        for connect,after,error in [
                (True,dict(self.on,generation=44),AssertionError),
                (True,dict(self.on,configRevision='other'),AssertionError),
                (True,dict(self.on,phase='NeedsPermission'),AssertionError),
                (True,self.on,TimeoutError),
                (False,dict(self.stopped,events=[]),AssertionError),
                (False,dict(self.stopped,events=[dict(phase='Off',intentGeneration=42,code='user_stop')]),AssertionError),
                (False,self.stopped,TimeoutError)]:
            with self.subTest(connect=connect,after=after):
                self.tap.reset_mock()
                self.tree.return_value=self.screen(connect)
                native='' if connect else '77'
                # Only the last case keeps a native process after a valid Stop.
                self.pid.side_effect=[native]+[native if after is self.stopped else '']*6
                before=self.off if connect else self.on
                self.call.side_effect=[before]+[after]*6
                self.proxy.progress=9
                self.tap.side_effect=lambda node:setattr(self.proxy,'progress',9 if after is self.on else 10)
                with self.assertRaises(error):
                    driver.home_transition(before,connect,self.proxy,9,native)
                self.tap.assert_called_once()

    def test_cleanup_never_reissues_a_confirmed_off_intent(self):
        self.call.side_effect=[self.stopped,self.on,self.stopped]
        driver.stop_if_requested()
        self.call.assert_called_once_with('status')
        driver.stop_if_requested()
        self.assertEqual([('status',),('status',),('disconnect',)],[entry.args for entry in self.call.call_args_list])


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
