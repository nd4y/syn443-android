"""Real independent test-APK VPN ownership, exclusively on disposable emulators."""
import base64
import json
import threading
import time
import xml.etree.ElementTree as ET
from run_vpn_process_faults import ROOT,PACKAGE,Server,ControlUnavailable,adb,call,pid,await_condition,vpn_stopped
from run_route_lifecycle import RouteProxy,connect_with_fresh_health,exchange_through_proxy
from syn443ctl import ControlError,Device


def observe_revoked(revoked,proxy,progress,seconds):
    """Require a continuous window of known Off samples. Never retry a command."""
    since=None
    def stopped():
        nonlocal since
        try:
            native=pid(':engine',timeout=5)
        except ControlUnavailable as error:
            raise AssertionError('Multiple native owners before explicit Connect') from error
        assert not native,'Native owner returned before explicit Connect'
        assert proxy.progress==progress,'Unexpected VPN traffic before explicit Connect'
        try:
            state=call('status',timeout=5)
        except ControlUnavailable:
            since=None
            return False
        assert state['phase']=='Off' and state['desiredOn'] is False,'Revoked VPN resumed without Connect'
        assert state['generation']==revoked['generation'],'Revoked intent generation changed'
        assert state['configRevision']==revoked['configRevision'],'Revocation changed the configuration'
        assert state['heavyWallMs']==revoked['heavyWallMs'],'Revoked VPN spent restart budget'
        assert state.get('engineActive') is not True,'Revoked VPN became active'
        if state.get('engineStateKnown') is not True or state.get('engineActive') is not False:
            since=None
            return False
        now=time.monotonic()
        if since is None:since=now
        return now-since>=seconds
    await_condition(stopped,20)


def require_resume_rejected(device):
    try:
        device.call('vpn-resume')
    except ControlError as error:
        if error.code!='command_rejected':raise
    else:
        raise AssertionError('Resume accepted after VPN revocation without a new Connect')


def finalize_evidence(suite,case,out,actions):
    """A cleanup error cannot erase the original failed ownership scenario."""
    failed_before=case.find('failure') is not None
    failures=[]
    for name,action in actions:
        try:action()
        except Exception as error:failures.append(name+':'+type(error).__name__)
    if failures:
        if not failed_before:
            ET.SubElement(case,'failure',message='fixture_cleanup_failed').text=';'.join(failures)
        print('Competing fixture cleanup: '+';'.join(failures),flush=True)
    out.parent.mkdir(parents=True,exist_ok=True)
    ET.ElementTree(suite).write(out,encoding='utf-8',xml_declaration=True)
    if failures and not failed_before:raise AssertionError('Competing fixture cleanup failed')


def main():
    assert adb('shell','getprop','ro.hardware').decode().strip() in ('ranchu','goldfish')
    peer=PACKAGE+'.test'
    component=peer+'/io.syn443.android.acceptance.CompetingVpnActivity'
    suite=ET.Element('testsuite',name='SYN443 competing VPN owner')
    out=ROOT/'app/build/outputs/androidTest-results/external/TEST-vpn-competing.xml'
    case=ET.SubElement(suite,'testcase',classname='io.syn443.android.CompetingVpnTest',name='competingVpnOwnsTunAndRevokesOriginalWithoutRetryFight')
    proxy=Server(('127.0.0.1',0),RouteProxy);port=str(proxy.server_address[1])
    proxy.health_ok=True
    threading.Thread(target=proxy.serve_forever,daemon=True).start()
    reverse_owned=False
    permission_withheld=False
    def peer_state():return adb('shell','run-as',peer,'sh','-c',"'cat no_backup/competing-vpn-state 2>/dev/null || true'").strip()
    def peer_stop():
        # The Activity dispatches once after resume. Observe the actual service
        # result rather than treating an Activity launch acknowledgement as Stop.
        adb('shell','am','start','-n',component,'--ez','ci-stop','true')
        await_condition(lambda:peer_state()==b'off',20)
    try:
        call('disconnect');await_condition(vpn_stopped,30)
        call('policy-test-reset');call('test-reset');peer_stop()
        adb('reverse','tcp:'+port,'tcp:'+port)
        reverse_owned=True
        config={'outbounds':[{'type':'http','tag':'test-proxy','server':'127.0.0.1','server_port':int(port)}],'route':{'final':'test-proxy'}}
        call('import',base64.b64encode(json.dumps(config).encode()).decode());call('test-health','synthetic-http');call('connect')
        await_condition(lambda:call('status')['phase']=='Online' and proxy.progress>0)
        before=call('status');old=pid(':engine');assert old
        # Only this disposable-emulator driver preauthorizes the test UID.
        adb('shell','appops','set',peer,'ACTIVATE_VPN','allow')
        adb('shell','am','start','-n',component,'--ez','ci-start','true')
        await_condition(lambda:adb('shell','run-as',peer,'sh','-c',"'cat no_backup/competing-vpn-state 2>/dev/null || true'").strip()==b'active',20)
        await_condition(vpn_stopped,25)
        revoked=call('status');assert revoked['generation']>before['generation']
        assert any(e['code']=='vpn_permission_revoked' for e in revoked['events'])
        controller=pid(':controller');call('fault-controller');await_condition(lambda:pid(':controller')!=controller,20)
        time.sleep(5)
        persisted=call('status');assert not pid(':engine') and not persisted['desiredOn'] and persisted['generation']==revoked['generation']
        assert persisted['heavyWallMs']==revoked['heavyWallMs']
        # The platform may retain preauthorization after the competing VPN
        # exits. Make its absence explicit on this disposable emulator.
        device=Device(adb('get-serialno').decode().strip(),15)
        permission_withheld=True
        adb('shell','appops','set',PACKAGE,'ACTIVATE_VPN','ignore')
        progress=proxy.progress
        peer_stop()
        observe_revoked(revoked,proxy,progress,5)
        require_resume_rejected(device)
        # Permission alone is not a new intent. Even a resume callback must
        # fail until the operator deliberately creates the next generation.
        adb('shell','appops','set',PACKAGE,'ACTIVATE_VPN','allow')
        permission_withheld=False
        require_resume_rejected(device)
        observe_revoked(revoked,proxy,progress,3)
        connect_with_fresh_health(proxy,revoked)
        native=pid(':engine')
        assert native not in ('',old),'Explicit Connect did not acquire a fresh owner'
        exchange_through_proxy(proxy)
        resumed=call('status')
        assert resumed['generation']==revoked['generation']+1 and resumed['desiredOn'] is True
        assert resumed['phase']=='Online' and resumed['engineActive'] is True and pid(':engine')==native
        assert resumed['configRevision']==before['configRevision']
        print(case.get('name')+': passed',flush=True)
    except Exception as error:
        ET.SubElement(case,'failure',message=type(error).__name__).text=str(error);raise
    finally:
        actions=[('peer-stop',peer_stop),('client-stop',lambda:call('disconnect')),
                 ('health-restore',lambda:call('test-health','production-https')),
                 ('client-off',lambda:await_condition(vpn_stopped,30))]
        if permission_withheld:actions.append(('permission-restore',lambda:adb('shell','appops','set',PACKAGE,'ACTIVATE_VPN','allow')))
        if reverse_owned:actions.append(('reverse-remove',lambda:adb('reverse','--remove','tcp:'+port)))
        actions.extend([('proxy-shutdown',proxy.shutdown),('proxy-close',proxy.server_close)])
        finalize_evidence(suite,case,out,actions)


if __name__=='__main__':main()
