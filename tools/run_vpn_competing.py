"""Real independent test-APK VPN ownership, exclusively on disposable emulators."""
import base64
import json
import os
import re
import threading
import time
import xml.etree.ElementTree as ET
from emulator_policy_ui import tap,tree
from run_local_route_import import check_target
from run_vpn_process_faults import ROOT,PACKAGE,Server,ControlUnavailable,adb,call,pid,await_condition,vpn_stopped
from run_route_lifecycle import RouteProxy,connect_with_fresh_health,exchange_through_proxy
from syn443ctl import ControlError,Device


REVOKED_TEXT='Android отозвал разрешение VPN. Чтобы вернуться к SYN443, нажмите «Подключиться».'


def require_matrix_avd():
    check_target()
    sdk={'29':b'29','35':b'35','37.0':b'37'}.get(os.environ.get('SYN443_SSH_MATRIX_API'))
    if not __debug__ or sdk is None or adb('shell','getprop','ro.build.version.sdk').strip()!=sdk:
        raise AssertionError('Expected the disposable Actions VPN matrix emulator')


def home_window():
    # Never act on consent, Keyguard, a competing app or another SYN443 window.
    raw=adb('shell','dumpsys','window','displays',timeout=5)
    if len(raw)>1_048_576 or re.search(rb'\bm(?:KeyguardShowing|AodShowing|KeyguardGoingAway)=true\b',raw):
        return None
    focus=re.findall(rb'(?m)^\s*mCurrentFocus=([^\r\n]+)',raw)
    if len(focus)!=1:return None
    match=re.fullmatch(rb'Window\{([a-f0-9]+) u0 io\.syn443\.android/(?:io\.syn443\.android)?\.MainActivity\}',focus[0].strip())
    return match[1] if match else None


def home_button(root,connect):
    nodes=[node for node in root.iter('node') if node.get('package')==PACKAGE]
    def visible(node):
        bounds=re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]',node.get('bounds',''))
        return (node.get('visible-to-user')!='false' and bounds and
                int(bounds[1])<int(bounds[3]) and int(bounds[2])<int(bounds[4]))
    def unique(text):
        matches=[node for node in nodes if node.get('text')==text]
        return matches[0] if len(matches)==1 and visible(matches[0]) else None
    if unique('VPN выключен' if connect else 'VPN включён') is None:return None
    if connect:
        if unique(REVOKED_TEXT) is None:return None
    elif any(node.get('text')==REVOKED_TEXT for node in nodes):return None
    button=unique('Подключиться' if connect else 'Отключить')
    parents={child:parent for parent in nodes for child in parent}
    while button is not None and button.get('clickable')!='true':
        button=parents.get(button)
    if button is None or button.get('enabled')!='true' or not visible(button):return None
    return button


def tap_home_once(connect,verify):
    require_matrix_avd()
    previous=None
    for _ in range(6):
        button=home_button(tree(),connect)
        window=home_window() if button is not None else None
        current=(window,button.get('bounds')) if window else None
        if current and current==previous:
            verify()
            assert home_window()==window,'VPN home lost focus before the action'
            tap(button)
            return
        previous=current
        time.sleep(.5)
    raise AssertionError('No stable VPN home action for the expected ownership state')


def home_transition(before,connect,proxy,progress,native):
    """Only observations can repeat. A tap has no synchronous intent receipt."""
    generation=before['generation']
    previous_on=not connect
    assert type(generation) is int and bool(native) is previous_on
    def verify():
        state=call('status')
        assert state['generation']==generation and state['desiredOn'] is previous_on
        assert state['configRevision']==before['configRevision'] and pid(':engine')==native
        assert state.get('engineStateKnown') is True and state.get('engineActive') is previous_on
        if connect:
            assert state['phase']=='Off' and state.get('reason')=='vpn_permission_revoked'
            assert state['heavyWallMs']==before['heavyWallMs'] and proxy.progress==progress
        else:
            assert state['phase']=='Online' and state.get('reason')!='vpn_permission_revoked'
    tap_home_once(connect,verify)
    accepted=False
    def settled():
        nonlocal accepted
        state=call('status')
        assert state['configRevision']==before['configRevision'],'Home action changed the VPN configuration'
        if not accepted and state['generation']==generation:
            assert state['desiredOn'] is previous_on
            return False
        assert state['generation']==generation+1 and state['desiredOn'] is connect,'Home intent was superseded'
        accepted=True
        assert state.get('reason')!='vpn_permission_revoked','Revocation leaked into a later intent'
        if connect:
            assert state['phase']!='NeedsPermission','Expected preauthorized emulator, never grant consent from UI'
            return (state['phase']=='Online' and state.get('engineStateKnown') is True and
                    state.get('engineActive') is True and proxy.progress>progress)
        if state['phase']!='Off' or state.get('reason')!='user_stop':return False
        causes=[e['code'] for e in state['events'] if e.get('intentGeneration')==generation+1 and e['phase']=='Off']
        assert causes.count('user_stop')==1 and 'vpn_permission_revoked' not in causes
        return state.get('engineStateKnown') is True and state.get('engineActive') is False and not pid(':engine')
    await_condition(settled,150 if connect else 30)


def stop_if_requested():
    # A completed UI Stop (or a prior revocation) needs no second intent.
    desired=call('status').get('desiredOn')
    assert type(desired) is bool,'Missing VPN intent during teardown'
    if desired:call('disconnect')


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
        assert state.get('reason')=='vpn_permission_revoked','Revocation lost its cause during the Off window'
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
    require_matrix_avd()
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
        call('import',base64.b64encode(json.dumps(config).encode()).decode());call('test-health','synthetic-http')
        connect_with_fresh_health(proxy,call('status'))
        before=call('status');old=pid(':engine');assert old
        # Only this disposable-emulator driver preauthorizes the test UID.
        adb('shell','appops','set',peer,'ACTIVATE_VPN','allow')
        adb('shell','am','start','-n',component,'--ez','ci-start','true')
        await_condition(lambda:adb('shell','run-as',peer,'sh','-c',"'cat no_backup/competing-vpn-state 2>/dev/null || true'").strip()==b'active',20)
        await_condition(vpn_stopped,25)
        revoked=call('status');assert revoked['generation']>before['generation']
        assert revoked.get('reason')=='vpn_permission_revoked'
        causes=[e['code'] for e in revoked['events'] if e.get('intentGeneration')==revoked['generation'] and e['phase']=='Off']
        assert causes.count('vpn_permission_revoked')==1 and 'user_stop' not in causes
        controller=pid(':controller');call('fault-controller');await_condition(lambda:pid(':controller')!=controller,20)
        time.sleep(5)
        persisted=call('status');assert not pid(':engine') and not persisted['desiredOn'] and persisted['generation']==revoked['generation']
        assert persisted['heavyWallMs']==revoked['heavyWallMs']
        assert persisted.get('reason')=='vpn_permission_revoked'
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
        adb('shell','am','start','-W','-n',PACKAGE+'/.MainActivity')
        home_transition(revoked,True,proxy,progress,'')
        native=pid(':engine')
        assert native not in ('',old),'Explicit Connect did not acquire a fresh owner'
        exchange_through_proxy(proxy)
        resumed=call('status')
        assert resumed['generation']==revoked['generation']+1 and resumed['desiredOn'] is True
        assert resumed['phase']=='Online' and resumed['engineActive'] is True and pid(':engine')==native
        assert resumed['configRevision']==before['configRevision']
        assert resumed.get('reason')!='vpn_permission_revoked'
        home_transition(resumed,False,proxy,proxy.progress,native)
        print(case.get('name')+': passed',flush=True)
    except Exception as error:
        ET.SubElement(case,'failure',message=type(error).__name__).text=str(error);raise
    finally:
        actions=[('peer-stop',peer_stop),('client-stop',stop_if_requested),
                 ('health-restore',lambda:call('test-health','production-https')),
                 ('client-off',lambda:await_condition(vpn_stopped,30))]
        if permission_withheld:actions.append(('permission-restore',lambda:adb('shell','appops','set',PACKAGE,'ACTIVATE_VPN','allow')))
        if reverse_owned:actions.append(('reverse-remove',lambda:adb('reverse','--remove','tcp:'+port)))
        actions.extend([('proxy-shutdown',proxy.shutdown),('proxy-close',proxy.server_close)])
        finalize_evidence(suite,case,out,actions)


if __name__=='__main__':main()
