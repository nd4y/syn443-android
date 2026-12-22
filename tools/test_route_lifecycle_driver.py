import subprocess
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from run_route_lifecycle import check_selected_route, direct_boot_diagnostics, locked_boot_boundary, off_after_reboot, resume_blocked, completed_route_batch, wifi_loss_recovery
from run_vpn_process_faults import ControlUnavailable, await_condition, vpn_stopped


class LockdownTunnelProbeTest(unittest.TestCase):
    def execute(self, *, before=None, after=None, running=False, failure=None):
        import run_route_lifecycle as driver
        values = {'always_on_vpn_app': driver.PACKAGE.encode('ascii'),
                  'always_on_vpn_lockdown': b'1', 'always_on_vpn_lockdown_whitelist': b'null'}
        trace = []

        def read(*args):
            self.assertEqual(args[:-1], ('shell','settings','--user','0','get','secure'))
            override = after if 'probe' in trace else before
            trace.append(args[-1])
            return {**values, **(override or {})}[args[-1]]

        def probe(root):
            self.assertEqual(root, driver.ROOT)
            trace.append('probe')
            if failure is not None:
                raise failure

        def wait(predicate, timeout):
            self.assertIs(predicate, driver.vpn_stopped)
            self.assertEqual(timeout, 30)
            trace.append('stop')

        self.trace = trace
        with patch.object(driver, 'vpn_stopped', return_value=not running), \
                patch.object(driver, 'adb', side_effect=read), \
                patch.object(driver, 'await_condition', side_effect=wait), \
                patch('run_packaged_instrumentation.run_lockdown_probe', side_effect=probe):
            driver.verify_retained_lockdown()
        self.assertEqual(trace, [*values, 'probe', 'stop', *values])

    def test_requires_the_same_system_policy_around_the_isolated_case(self):
        self.execute()
        self.execute(after={'always_on_vpn_lockdown_whitelist': b''})

    def test_wrong_owner_disabled_or_exempt_fails_on_either_side(self):
        for key, value in [('always_on_vpn_app', b'other.package'), ('always_on_vpn_lockdown', b'0'),
                           ('always_on_vpn_lockdown_whitelist', b'io.syn443.android.test')]:
            for side in ('before', 'after'):
                with self.subTest(side=side, key=key), self.assertRaises(AssertionError):
                    self.execute(**{side: {key: value}})
                self.assertEqual('probe' in self.trace, side == 'after')

    def test_active_prior_tunnel_cannot_supply_the_result(self):
        with self.assertRaises(AssertionError):
            self.execute(running=True)
        self.assertEqual(self.trace, [])

    def test_runner_exit_becomes_a_failure_in_the_external_xml(self):
        with self.assertRaisesRegex(AssertionError, '^The lockdown instrumentation case failed$'):
            self.execute(failure=SystemExit('private details'))
        self.assertEqual(self.trace[-1], 'probe')


class ForegroundResumeBoundaryTest(unittest.TestCase):
    before={'configRevision':'synthetic','generation':7}
    def check(self,changes=None,native=''):
        snapshot=dict(self.before,engineActive=False,engineStateKnown=True,desiredOn=True,resumeRequired=False)
        snapshot.update(changes or {})
        with patch('run_route_lifecycle.call',return_value=snapshot),patch('run_route_lifecycle.pid',return_value=native):
            return resume_blocked(self.before)
    def test_drawn_activity_without_foreground_callback_is_not_completion(self):
        self.assertFalse(self.check())
    def test_explicit_resume_gate_completes_without_connect(self):
        self.assertTrue(self.check({'resumeRequired':True}))
    def test_unresolved_engine_does_not_complete_the_resume_boundary(self):
        for resume in (False, True):
            self.assertFalse(self.check({'engineActive':None,'engineStateKnown':False,'resumeRequired':resume}))
    def test_native_owner_during_wait_is_an_immediate_failure(self):
        for changes,native in [({},'123'),({'engineActive':True},'')]:
            with self.subTest(changes=changes,native=native),self.assertRaisesRegex(AssertionError,'native owner|engine checkpoint'):
                self.check(changes,native)
    def test_config_generation_or_desired_intent_cannot_drift_during_wait(self):
        for changes in [{'configRevision':'other'},{'generation':8},{'desiredOn':False}]:
            with self.subTest(changes=changes),self.assertRaises(AssertionError):self.check(changes)


class RebootWithOffIntentTest(unittest.TestCase):
    before = {'generation': 4, 'configRevision': 'fixture', 'heavyWallMs': [123]}
    off = {**before, 'phase': 'Off', 'desiredOn': False, 'engineStateKnown': True, 'engineActive': False}

    def test_force_stop_setup_rechecks_preserved_off_then_waits_for_new_proxy_progress(self):
        import run_route_lifecycle as driver
        proxy = SimpleNamespace(progress=7)
        trace = []
        online = dict(self.off, phase='Online', desiredOn=True, generation=5, engineActive=True)

        def prepare(command, *, check, timeout):
            self.assertEqual(command, [driver.sys.executable, str(driver.ROOT / 'tools/run_enrolled_vpn.py'), '--prepare-wifi'])
            self.assertTrue(check and 0 < timeout <= 150)
            trace.append('preflight')

        def observe(before):
            self.assertEqual(self.before, before)
            trace.append('off')
            return trace.count('off') > 1

        def shell(*args):
            if args == ('shell', 'cmd', 'connectivity', 'airplane-mode'):
                trace.append('isolation')
                return b'enabled\n'
            self.assertEqual(('shell', 'am', 'start', '-W', '-n', driver.PACKAGE + '/.MainActivity'), args)
            trace.append('foreground')

        def command(method):
            trace.append(method)
            self.assertIn(method, ('connect', 'status'))
            return online

        def wait(condition, timeout):
            if trace == ['preflight']:
                self.assertEqual(30, timeout)
                self.assertFalse(condition())
            elif timeout == 150:
                self.assertFalse(condition(), 'Old proxy traffic must not confirm this Connect')
                proxy.progress += 1
            elif timeout == 35:
                self.assertIs(condition, driver.completed_route_batch)
                trace.append('routes')
            else:
                self.assertEqual(30, timeout)
            self.assertTrue(condition())

        with (patch.object(driver.subprocess, 'run', side_effect=prepare),
              patch.object(driver, 'off_after_reboot', side_effect=observe),
              patch.object(driver, 'adb', side_effect=shell),
              patch.object(driver, 'call', side_effect=command),
              patch.object(driver, 'completed_route_batch', return_value=True),
              patch.object(driver, 'await_condition', side_effect=wait)):
            driver.prepare_preserved_force_stop(self.before, proxy)
        self.assertEqual(['preflight', 'off', 'off', 'isolation', 'foreground', 'off',
                          'connect', 'status', 'status', 'routes'], trace)

    def test_preflight_failure_or_changed_restart_budget_prevents_connect(self):
        import run_route_lifecycle as driver
        for problem in (subprocess.CalledProcessError(1, 'preflight'), subprocess.TimeoutExpired('preflight', 150), None):
            with (self.subTest(problem=problem), patch.object(driver.subprocess, 'run', side_effect=problem),
                  patch.object(driver, 'pid', return_value=''), patch.object(driver, 'adb') as adb,
                  patch.object(driver, 'call', return_value=dict(self.off, heavyWallMs=[])) as calls):
                with self.assertRaises(AssertionError if problem is None else type(problem)):
                    driver.prepare_preserved_force_stop(self.before, SimpleNamespace(progress=5))
                adb.assert_not_called()
                if problem is None:
                    calls.assert_called_once_with('status', timeout=5)
                else:
                    calls.assert_not_called()

    def test_no_network_and_lost_connect_reply_never_replay_connect_or_change_wifi(self):
        import run_route_lifecycle as driver
        state = dict(self.off, phase='NoNetwork', desiredOn=True, generation=5)
        proxy = SimpleNamespace(progress=6)

        def deadline(condition, timeout):
            self.assertEqual(150, timeout)
            proxy.progress += 1
            self.assertFalse(condition())
            raise TimeoutError('no network')

        with (patch.object(driver, 'adb') as adb, patch.object(driver.subprocess, 'run') as preflight,
              patch.object(driver, 'await_condition', side_effect=deadline) as wait,
              patch.object(driver, 'call', side_effect=[state, state, ControlUnavailable('lost reply')]) as calls):
            with self.assertRaises(TimeoutError):
                driver.connect_with_fresh_health(proxy, self.before)
            with self.assertRaises(ControlUnavailable):
                driver.connect_with_fresh_health(proxy, self.before)
            self.assertEqual([('connect',), ('status',), ('connect',)], [c.args for c in calls.call_args_list])
            wait.assert_called_once()
            adb.assert_not_called()
            preflight.assert_not_called()

    def test_missing_provider_locked_user_and_unknown_engine_wait_for_explicit_off(self):
        locked = {'phase': 'NeedsUnlock', 'desiredOnKnown': False, 'desiredOn': None, 'engineActive': False}
        replies = [ControlUnavailable('starting'), subprocess.TimeoutExpired('status', 5),
                   locked, {**self.off, 'engineActive': None, 'engineStateKnown': False}, self.off]
        with (patch('run_route_lifecycle.pid', return_value='') as pid,
              patch('run_route_lifecycle.call', side_effect=replies) as call,
              patch('run_vpn_process_faults.time.sleep')):
            await_condition(lambda: off_after_reboot(self.before), 5)
            self.assertEqual(len(replies), pid.call_count)
            self.assertEqual(len(replies), call.call_count)
            self.assertTrue(all(args.args == ('status',) for args in call.call_args_list))

    def test_observed_native_process_fails_before_any_provider_query(self):
        for result in ('123', ControlUnavailable('multiple native PIDs')):
            with (self.subTest(result=result), patch('run_route_lifecycle.pid', side_effect=[result]),
                  patch('run_route_lifecycle.call') as call):
                with self.assertRaises(AssertionError):
                    off_after_reboot(self.before)
                call.assert_not_called()

    def test_unsafe_or_changed_checkpoint_is_an_immediate_failure(self):
        for change in ({'desiredOn': True}, {'generation': 5}, {'configRevision': 'changed'},
                       {'heavyWallMs': []}, {'engineActive': True}, {'phase': 'Online'},
                       {'desiredOnKnown': False, 'phase': 'NeedsUnlock', 'desiredOn': True}):
            with (self.subTest(change=change), patch('run_route_lifecycle.pid', return_value=''),
                  patch('run_route_lifecycle.call', return_value={**self.off, **change}),
                  self.assertRaises(AssertionError)):
                off_after_reboot(self.before)


class SettledStopTest(unittest.TestCase):
    def test_requires_known_inactive_status_and_no_native_process(self):
        off = dict(phase='Off', desiredOn=False, engineActive=False, engineStateKnown=True)
        with (
            patch('run_vpn_process_faults.pid', return_value='') as pid,
            patch('run_vpn_process_faults.call', return_value=off) as call,
        ):
            self.assertTrue(vpn_stopped())
            for change in (dict(engineActive=None, engineStateKnown=False), dict(engineActive=True),
                           dict(desiredOn=True), dict(phase='Recovering')):
                with self.subTest(change=change):
                    call.return_value = {**off, **change}
                    self.assertFalse(vpn_stopped())
            call.reset_mock()
            pid.return_value = '123'
            self.assertFalse(vpn_stopped())
            call.assert_not_called()


class LockedBootBoundaryTest(unittest.TestCase):
    def test_only_locked_redacted_state_completes_the_gate(self):
        locked={'phase':'NeedsUnlock','engineActive':False,'desiredOn':None,'desiredOnKnown':False}
        with patch('run_route_lifecycle.pid',return_value=''),patch('run_route_lifecycle.call',return_value=locked) as state:
            self.assertTrue(locked_boot_boundary())
            state.return_value={**locked,'phase':'Off'}
            self.assertFalse(locked_boot_boundary())
            state.return_value={**locked,'desiredOn':True}
            with self.assertRaisesRegex(AssertionError,'Credential intent'):locked_boot_boundary()

    def test_native_owner_fails_before_polling_unavailable_provider(self):
        with patch('run_route_lifecycle.pid',return_value='123'),patch('run_route_lifecycle.call') as state:
            with self.assertRaisesRegex(AssertionError,'Unexpected native owner'):locked_boot_boundary()
            state.assert_not_called()

    def test_diagnostics_classify_without_returning_provider_or_package_text(self):
        with patch('run_route_lifecycle.adb',side_effect=[
            b'RUNNING_LOCKED',b'package:synthetic-private-location',b'123',b'No content provider found: synthetic-detail']):
            self.assertEqual({'user0State':'RUNNING_LOCKED','packagePresent':True,'controllerPresent':True,'control':'missing'},direct_boot_diagnostics())


class RouteBatchCompletionTest(unittest.TestCase):
    def report(self):
        return {'running':False,'requiredReady':True,'routes':[
            {'id':'route-1','state':'working','ageMs':1,'measuredPath':['route-1']},
            {'id':'route-2','state':'failed','ageMs':1,'measuredPath':['route-2']},
            {'id':'route-3','state':'working','ageMs':1,'measuredPath':['route-3','route-1']}]}
    def check(self,report):
        with patch('run_route_lifecycle.call',return_value=report):return completed_route_batch()
    def test_online_with_the_selector_still_checking_is_not_a_complete_batch(self):
        value=self.report();value['running']=True;value['routes'][2].update(state='checking',ageMs=None,measuredPath=[])
        self.assertFalse(self.check(value))
    def test_actual_complete_membership_freshness_and_selected_path_pass(self):
        self.assertTrue(self.check(self.report()))
    def test_wrong_completed_outcome_fails_without_waiting_for_a_replacement_batch(self):
        value=self.report();value['routes'][0]['state']='failed'
        with self.assertRaisesRegex(AssertionError,'unexpected outcome'):self.check(value)
    def test_wrong_path_or_missing_duplicate_foreign_membership_never_pass(self):
        value=self.report();value['routes'][2]['measuredPath']=['route-3','route-2']
        with self.assertRaisesRegex(AssertionError,'actual selected outbound'):self.check(value)
        for rows in ([],self.report()['routes'][:2],[self.report()['routes'][0]]*3):
            with self.subTest(rows=len(rows)),self.assertRaisesRegex(AssertionError,'membership'):
                self.check(dict(self.report(),routes=rows))
    def test_inflight_and_unfinished_evidence_cannot_be_called_success(self):
        self.assertFalse(self.check(dict(self.report(),running=True)))
        for state in ('checking','unknown','unavailable'):
            value=self.report();value['routes'][2]['state']=state;self.assertFalse(self.check(value))
    def test_stale_missing_negative_or_coerced_age_fails(self):
        for age in (None,True,-1,35_001,'1'):
            value=self.report();value['routes'][0]['ageMs']=age
            with self.subTest(age=age),self.assertRaisesRegex(AssertionError,'missing or stale'):self.check(value)
    def test_missing_required_completion_proof_never_pass(self):
        for change in ({'running':None},{'requiredReady':False},{'requiredReady':None}):
            with self.subTest(change=change),self.assertRaisesRegex(AssertionError,'completion proof'):
                self.check(dict(self.report(),**change))


class SelectedRouteTest(unittest.TestCase):
    def exercise(self, fault=None):
        first = SimpleNamespace(progress_lock=threading.Lock(), target_counts=[2, 0, 2])
        second = SimpleNamespace(progress_lock=threading.Lock(), target_counts=[0, 2, 0], ssh_ok=False)
        requests = []
        phase = 'before'

        def call(method, arg=None):
            if method == 'routes-check':
                requests.append(arg)
                assert second.ssh_ok
                return {}
            assert method == 'routes-status'
            report = RouteBatchCompletionTest().report()
            report['checkContext'] = 'initial'
            for row in report['routes']:
                row['checkPending'] = False
            selected = report['routes'][1]
            selected.update(individualCheck=True, reason='ssh_banner_mismatch')
            if phase == 'pending':
                report['running'] = True
                selected['checkPending'] = True
            elif phase == 'complete':
                selected.update(state='working', reason='ok', ageMs=35_000)
                if fault != 'missing':
                    second.target_counts[1] += 1
                if fault == 'duplicate':
                    second.target_counts[1] += 1
                if fault == 'neighbor':
                    first.target_counts[2] += 1
                if fault == 'foreign':
                    report['checkContext'] = 'other'
                if fault == 'stale':
                    selected['ageMs'] += 1
                if fault == 'wrong-path':
                    selected['measuredPath'] = ['route-1']
            return report

        def wait(predicate, timeout):
            nonlocal phase
            self.assertEqual(35, timeout)
            self.assertFalse(predicate())  # command acknowledged, previous result still visible
            phase = 'pending'
            self.assertFalse(predicate())
            phase = 'complete'
            self.assertTrue(predicate())

        with patch('run_route_lifecycle.await_condition', side_effect=wait):
            try:
                check_selected_route(SimpleNamespace(call=call), [first, second])
            finally:
                self.assertFalse(second.ssh_ok)
                self.assertEqual(['route-2'], requests)

    def test_targeted_retry_needs_new_delivery_after_ack_and_pending(self):
        self.exercise()

    def test_neighbor_probe_duplicate_wrong_path_stale_or_foreign_result_never_passes(self):
        for fault in ('missing', 'neighbor', 'duplicate', 'wrong-path', 'stale', 'foreign'):
            with self.subTest(fault=fault), self.assertRaises(AssertionError):
                self.exercise(fault)


if __name__=='__main__':unittest.main()


class WiFiLossFixtureTest(unittest.TestCase):
    def test_wifi_loss_requires_new_route_proof_and_payload_with_the_same_intent(self):
        proxy = SimpleNamespace(progress=1, route_probes=1)
        operations = []
        clock = 0
        mode = 'before'
        link = {'transport': 'WIFI'}
        offline_routes = {'routes': [{'state': 'unavailable'}], 'running': False, 'requiredReady': False}

        def adb(*args):
            nonlocal mode
            operations.append(args)
            if args == ('emu', 'avd', 'name'):
                return b'syn443-ci\nOK\n'
            if args == ('shell', 'cmd', 'connectivity', 'airplane-mode'):
                return b'enabled'
            if args == ('shell', 'svc', 'wifi', 'enable'):
                if mode == 'lost':
                    proxy.progress += 1
                    proxy.route_probes += 1
                    mode = 'after'
                return b''
            if args == ('shell', 'svc', 'wifi', 'disable'):
                mode = 'lost'
                return b''
            self.fail('Unexpected fixture operation')

        def status(method):
            if method == 'routes-status' and mode == 'lost':
                return offline_routes
            self.assertEqual('status', method)
            return dict(generation=7, desiredOn=True, configRevision='fixture',
                        networkEpoch={'before': 4, 'lost': 5, 'after': 6}[mode],
                        phase='NoNetwork' if mode == 'lost' else 'Online',
                        reason='network_unavailable' if mode == 'lost' else 'required_https_ok',
                        physicalLink=None if mode == 'lost' else link)

        def wait(seconds):
            nonlocal clock
            clock += seconds

        with patch.dict('os.environ', {'GITHUB_ACTIONS': 'true', 'SYN443_CI_AVD': 'syn443-ci'}), \
                patch('run_route_lifecycle.adb', side_effect=adb), \
                patch('run_route_lifecycle.call', side_effect=status), \
                patch('run_route_lifecycle.completed_route_batch', return_value=True) as routes, \
                patch('run_route_lifecycle.exchange_through_proxy') as payload, \
                patch('run_route_lifecycle.time.monotonic', side_effect=lambda: clock), \
                patch('run_route_lifecycle.time.sleep', side_effect=wait):
            wifi_loss_recovery(proxy)
            self.assertEqual(2, payload.call_count)
            self.assertEqual(2, routes.call_count)
            self.assertGreaterEqual(clock, 6)
            # A stale proof must fail, but Wi-Fi still has to be restored.
            mode = 'before'
            offline_routes['requiredReady'] = True
            with self.assertRaises(AssertionError):
                wifi_loss_recovery(proxy)
            self.assertEqual('enable', operations[-1][-1])
            self.assertTrue(all(args[:3] != ('shell', 'svc', 'data') for args in operations))

    def test_unapproved_fixture_never_mutates_network_settings(self):
        with patch.dict('os.environ', {'GITHUB_ACTIONS': 'true', 'SYN443_CI_AVD': 'syn443-ci'}), \
                patch('run_route_lifecycle.adb', return_value=b'other-avd\nOK\n') as adb:
            with self.assertRaisesRegex(ValueError, 'Disposable Wi-Fi emulator required'):
                wifi_loss_recovery(None)
            adb.assert_called_once_with('emu', 'avd', 'name')
