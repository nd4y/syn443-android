"""Ephemeral loopback TLS issuer/API for actual cross-process Android acceptance.

OpenSSL generates all secrets at runtime. No real issuer, user, key or endpoint is used.
"""
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import secrets
import ssl
import subprocess
import re
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit
from policy_fixture import OPENSSL, Publisher, b64
from support_status_fixture import OFFER_PATH, RESULT_PATH
from support_reconnect_fixture import OFFER_PATH as RECONNECT_OFFER_PATH, RESULT_PATH as RECONNECT_RESULT_PATH
from chat_recovery_fixture import DROP_REPLY, PART_LIMIT, PART_PATH, PublishedHistory

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
def digest(value):return b64(hashlib.sha256(value).digest())
def decode(value):return base64.urlsafe_b64decode(value+'='*(-len(value)%4))

DIAGNOSTIC_COUNTER_PATH = '/v1/device/diagnostic-window/counters'
DIAGNOSTIC_COUNTER_KEYS = ('lifecycle', 'recovery', 'network', 'dns', 'transport', 'engine', 'engine_failure')
ISSUER_DISCOVERY = '/realms/test/.well-known/openid-configuration'


def diagnostic_json(raw):
    def unique(pairs):
        value = dict(pairs)
        assert len(value) == len(pairs)
        return value
    return json.loads(raw, object_pairs_hook=unique)


def integer(value):
    raw=value.lstrip(b'\0') or b'\0'
    if raw[0]&128:raw=b'\0'+raw
    return bytes([2,len(raw)])+raw

class CapabilityHead:
    """State of one synthetic registration, behind the fixture's authenticated endpoint."""
    def __init__(self, device, capabilities):
        self.authority = digest(canonical(['fixture-capability-authority', device]))
        self.initial = self.normalize(capabilities)
        self.current = self.initial
        self.version = 0
        self.receipts = {}
        self.lock = threading.Lock()

    @staticmethod
    def normalize(values):
        assert isinstance(values, list) and 3 <= len(values) <= 18
        assert 'network.cellular-detection.v1' not in values
        assert all(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9._-]{1,64}', name) for name in values)
        assert len(set(values)) == len(values)
        assert {'engine-config.v1', 'tun.lease.v1', 'policy.keybound.v2'}.issubset(values)
        return sorted(values)

    def respond(self, method, body):
        with self.lock:
            previous = digest(canonical(self.current))
            if method == 'GET':
                assert body is None
                return {'version': self.version, 'hash': previous, 'capabilities': list(self.current),
                        'authorityHash': self.authority}
            assert method == 'POST' and body is not None and 0 < len(body) <= 8192
            request = json.loads(body)
            assert set(request) == {'requestId', 'previousHash', 'capabilities'}
            request_id = request['requestId']
            assert isinstance(request_id, str) and re.fullmatch(r'[A-Za-z0-9_-]{43}', request_id)
            if request_id in self.receipts:
                original, receipt = self.receipts[request_id]
                assert body == original
                return dict(receipt)
            wanted = self.normalize(request['capabilities'])
            assert request['previousHash'] == previous and set(self.current) < set(wanted)
            self.version += 1
            self.current = wanted
            receipt = {'requestId': request_id, 'state': 'approved', 'version': self.version,
                       'hash': digest(canonical(wanted))}
            self.receipts[request_id] = body, receipt
            return dict(receipt)


class _PolicyExample(str):
    """Marks the example selected for this response, even if the next one is already queued."""


class _TLSHTTPServer(HTTPServer):
    handshake_timeout = 5

    def __init__(self, context):
        self.context = context
        super().__init__(('127.0.0.1', 0), Handler)

    def get_request(self):
        # Wrapping the listener would handshake inside accept(), before the
        # handler's timeout, blocking both the next request and shutdown().
        connection, address = super().get_request()
        with connection:
            connection.settimeout(self.handshake_timeout)
            return self.context.wrap_socket(connection, server_side=True), address


class Fixture:
    def __init__(self,config, *, assigned_device=None, policy_ttl_seconds=600, oidc_only=False):
        self.assigned_device=assigned_device
        self.policy_ttl_seconds=policy_ttl_seconds
        self.oidc_only=oidc_only
        self.oidc_directory=tempfile.TemporaryDirectory(prefix='syn443-oidc-') if oidc_only else None
        self.publisher=None if oidc_only else Publisher()
        self.root=Path(self.oidc_directory.name if oidc_only else self.publisher.temp.name)
        self.rsa=self.root/'issuer.pem';self.cert=self.root/'tls.pem';self.tls_key=self.root/'tls-key.pem'
        subprocess.run([OPENSSL,'genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(self.rsa)],check=True,capture_output=True)
        subprocess.run([OPENSSL,'req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes',
                        '-keyout',str(self.tls_key),'-out',str(self.cert),'-days','1','-subj','/CN=127.0.0.1',
                        '-addext','subjectAltName=IP:127.0.0.1'],check=True,capture_output=True)
        modulus=subprocess.check_output([OPENSSL,'rsa','-in',str(self.rsa),'-noout','-modulus']).decode().strip().split('=',1)[1]
        self.jwk={'kid':'test-issuer','kty':'RSA','use':'sig','alg':'RS256','n':b64(bytes.fromhex(modulus)),'e':'AQAB'}
        self.ca=base64.b64encode(subprocess.check_output([OPENSSL,'x509','-in',str(self.cert),'-outform','DER'])).decode()
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(str(self.cert),str(self.tls_key))
        self.server=_TLSHTTPServer(context);self.server.fixture=self
        self.origin='https://127.0.0.1:'+str(self.server.server_port);self.issuer=self.origin+'/realms/test'
        self.authorization={};self.codes={};self.tokens={};self.sessions={};self.receipts={};self.refresh_receipts={};self.proofs=set()
        self.config=config;self.revision=1;self.policy_status=200;self.envelopes={};self.policy_requests=0;self.registrations=0
        self.capability_heads={}
        self.activation_reports={}
        self.activation_attempts={}
        self.policy_example=None
        self.example_deliveries={}
        self.telemetry_enabled=False
        self.telemetry_receipts=[]
        self.telemetry_outage = False
        self.exercise_issuer_renewal = False
        self.issuer_outage = False
        self._refresh_lock = threading.Lock()
        self._expected_rotation = None
        self.issuer_policy_receipt = None
        self.rejected_batch_sizes = []
        self.telemetry_requests=0
        self.diagnostic_enabled = False
        self.diagnostic_plain_pulls = 0
        self.diagnostic_offers = 0
        self.diagnostic_uploads = 0
        self.diagnostic_grant = None
        self.diagnostic_receipt = None
        self.diagnostic_counters = None
        self.support_status = None
        self.support_status_requests = {OFFER_PATH: 0, RESULT_PATH: 0}
        self.support_reconnect = None
        self.support_reconnect_requests = {RECONNECT_OFFER_PATH: 0, RECONNECT_RESULT_PATH: 0}
        self.chat_recovery = None
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
    def close(self):
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=3)
        if self.oidc_only:
            self.oidc_directory.cleanup()
        else:
            self.publisher.close()
    def bootstrap(self, *, roots=None):return {'serviceId':'emulator','issuer':self.issuer,'clientId':'test','apiOrigin':self.origin,
        'roots':roots if roots is not None else {'test-root':self.publisher.spki},'tlsCaDer':self.ca}
    def jwt(self,thumb,nonce=None):
        now=int(time.time());claims={'iss':self.issuer,'sub':'synthetic-owner','aud':'test' if nonce else 'syn443-api','azp':'test','iat':now,'exp':now+300}
        if nonce:claims['nonce']=nonce
        else:claims['cnf']={'jkt':thumb}
        raw=b64(canonical({'alg':'RS256','kid':'test-issuer','typ':'JWT'}))+'.'+b64(canonical(claims))
        return raw+'.'+b64(subprocess.check_output([OPENSSL,'dgst','-sha256','-sign',str(self.rsa)],input=raw.encode()))
    def proof(self,method,path,headers,body):
        parts=headers['DPoP'].split('.');assert len(parts)==3 and all(len(v)<8192 for v in parts)
        header=json.loads(decode(parts[0]));claims=json.loads(decode(parts[1]));jwk=header['jwk']
        assert header['alg']=='ES256' and header['typ']=='dpop+jwt'
        assert set(jwk)=={'kty','crv','x','y'} and jwk['kty']=='EC' and jwk['crv']=='P-256'
        x,y=decode(jwk['x']),decode(jwk['y']);signature=decode(parts[2]);assert len(x)==len(y)==32 and len(signature)==64
        public=self.root/'request-public.der';sig=self.root/'request-signature.der'
        public.write_bytes(bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d03010703420004')+x+y)
        pair=integer(signature[:32])+integer(signature[32:]);sig.write_bytes(bytes([48,len(pair)])+pair)
        result=subprocess.run([OPENSSL,'dgst','-sha256','-verify',str(public),'-keyform','DER','-signature',str(sig)],input=(parts[0]+'.'+parts[1]).encode(),capture_output=True)
        assert result.returncode==0 and claims['htm']==method and claims['htu']==self.origin+path
        assert abs(int(time.time())-claims['iat'])<=60 and claims['jti'] not in self.proofs and len(self.proofs)<1024
        self.proofs.add(claims['jti'])
        thumb=digest(canonical(jwk));authorization=headers.get('Authorization')
        if authorization:
            assert authorization.startswith('DPoP ') and claims['ath']==digest(authorization[5:].encode())
            if body is not None:assert claims['req_hash']==digest(body)
            else:assert 'req_hash' not in claims
        return thumb,claims
    def _access_deadline(self, now):
        # Keep the short access interval even after an early background refresh.
        # The signed policy lease and the device refresh family never change.
        return now + (40_000 if self.exercise_issuer_renewal and self.revision == 1 else 590_000)

    def arm_issuer_refresh(self):
        # Called only after the driver has observed a real TLS discovery 503.
        # Serialize against a background rotation and require the NEXT one.
        with self._refresh_lock:
            assert self.exercise_issuer_renewal and self.issuer_outage and self.revision == 1
            assert self._expected_rotation is None and self.issuer_policy_receipt is None
            (thumb, session), = self.sessions.items()
            assert (thumb, 1) in self.envelopes and (thumb, 2) not in self.envelopes
            self._expected_rotation = (thumb, session['generation'] + 1)
            return self._expected_rotation

    def request(self,method,path,headers,body):
        parsed=urlsplit(path);oidc='/realms/test/protocol/openid-connect'
        issuer_path = parsed.path in (ISSUER_DISCOVERY, oidc+'/auth', oidc+'/token', oidc+'/certs')
        if self.issuer_outage and issuer_path:
            return 503, {'code': 'temporarily_unavailable'}, {}
        if self.oidc_only and not issuer_path:
            return 404,None,{}
        if parsed.path in self.support_status_requests:
            self.support_status_requests[parsed.path] += 1
        if parsed.path in self.support_reconnect_requests:
            self.support_reconnect_requests[parsed.path] += 1
        diagnostic_opt_in = headers.get_all('X-SYN443-Accept-Diagnostic-Window', []) if self.diagnostic_enabled else []
        if parsed.path=='/v1/device/telemetry':self.telemetry_requests+=1
        if parsed.path==DIAGNOSTIC_COUNTER_PATH:
            self.diagnostic_uploads += 1
        if method=='GET' and parsed.path.endswith('/.well-known/openid-configuration'):
            return 200,{'issuer':self.issuer,'authorization_endpoint':self.origin+oidc+'/auth',
                'token_endpoint':self.origin+oidc+'/token','jwks_uri':self.origin+oidc+'/certs',
                'id_token_signing_alg_values_supported':['RS256'],'dpop_signing_alg_values_supported':['ES256'],'code_challenge_methods_supported':['S256']},{}
        if method=='GET' and parsed.path==oidc+'/certs':return 200,{'keys':[self.jwk]},{}
        if method=='GET' and parsed.path==oidc+'/auth':
            query={k:v[0] for k,v in parse_qs(parsed.query,strict_parsing=True).items()}
            assert query['client_id']=='test' and query['redirect_uri']=='syn443://oauth/callback' and query['code_challenge_method']=='S256'
            code=secrets.token_urlsafe(32);self.codes[code]=query
            return 302,None,{'Location':'syn443://oauth/callback?'+urlencode({'state':query['state'],'iss':self.issuer,'code':code})}
        thumb,claims=self.proof(method,parsed.path,headers,body)
        if method=='POST' and parsed.path==oidc+'/token':
            form={k:v[0] for k,v in parse_qs(body.decode(),strict_parsing=True).items()};query=self.codes.pop(form['code'])
            assert form['client_id']=='test' and form['redirect_uri']=='syn443://oauth/callback'
            assert digest(form['code_verifier'].encode())==query['code_challenge'] and thumb==query['dpop_jkt']
            token=self.jwt(thumb);self.tokens[token]=thumb
            return 200,{'token_type':'DPoP','expires_in':300,'access_token':token,'id_token':self.jwt(thumb,query['nonce'])},{}
        token=headers['Authorization'][5:]
        if parsed.path=='/v1/devices/capabilities':
            assert self.tokens[token]==thumb
            return 200,self.capability_heads[thumb].respond(method,body),{}
        if parsed.path=='/v1/devices/enroll':
            assert self.tokens[token]==thumb;value=json.loads(body);assert digest(canonical(value['key']))==thumb
            if body not in self.receipts:
                now=int(time.time()*1000);self.registrations+=1
                session={'deviceId':self.assigned_device or secrets.token_urlsafe(32),'accessToken':secrets.token_urlsafe(32),'refreshToken':secrets.token_urlsafe(32),
                    'accessUntilMs':self._access_deadline(now),'refreshUntilMs':now+86000000,'generation':0,'nonce':secrets.token_urlsafe(32)}
                self.capability_heads[thumb]=CapabilityHead(session['deviceId'],value['capabilities'])
                self.sessions[thumb]=session;self.receipts[body]=session.copy()
            return 200,self.receipts[body],{}
        if parsed.path=='/v1/identity/devices/revoke':
            assert self.tokens[token]==thumb
            for key in json.loads(body)['thumbprints']:self.sessions.pop(key,None)
            return 204,None,{}
        session=self.sessions[thumb]
        assert claims['nonce']==session['nonce']
        if parsed.path=='/v1/device/session/refresh':
            with self._refresh_lock:
                now = int(time.time()*1000)
                assert method == 'POST' and token == session['refreshToken'] and now < session['refreshUntilMs']
                generation = session['generation'] + 1
                if self._expected_rotation is not None and self.revision == 1:
                    assert self.issuer_outage and self._expected_rotation == (thumb, generation)
                    self.revision = 2
                session.update(accessToken=secrets.token_urlsafe(32),refreshToken=secrets.token_urlsafe(32),
                    accessUntilMs=self._access_deadline(now),generation=generation,nonce=secrets.token_urlsafe(32))
                return 200,session,{}
        assert token==session['accessToken']
        if parsed.path.startswith('/v1/chat/'):
            assert self.chat_recovery is not None and path == parsed.path
            return self.chat_recovery.request(method, path, headers, body, thumb, session)
        if parsed.path in (RECONNECT_OFFER_PATH, RECONNECT_RESULT_PATH):
            assert self.support_reconnect is not None and not parsed.query
            return self.support_reconnect.request(method, path, headers, body, thumb, session)
        if parsed.path in (OFFER_PATH, RESULT_PATH):
            assert self.support_status is not None and not parsed.query
            return self.support_status.request(method, path, headers, body, thumb, session)
        if parsed.path==DIAGNOSTIC_COUNTER_PATH:
            return self.receive_diagnostic_counters(method,path,headers,body,thumb,session)
        if parsed.path=='/v1/device/capabilities':
            assert session['accessUntilMs']>int(time.time()*1000)
            opted_in = headers.get_all('X-SYN443-Accept-HTTPS-Body', []) == ['1'] if method == 'GET' else False
            hint={'X-SYN443-Device-Capability-Schema':'19/16' if opted_in else '18/15'} if method=='GET' else {}
            return 200,self.capability_heads[thumb].respond(method,body),hint
        if parsed.path=='/v1/device/revoke':self.sessions.pop(thumb);return 204,None,{}
        if parsed.path=='/v1/device/telemetry':
            assert self.telemetry_enabled and method=='POST' and session['accessUntilMs']>int(time.time()*1000)
            assert 0 < len(body) <= 16_384 and len(self.telemetry_receipts)<16
            frame=json.loads(body)
            assert set(frame)=={'schemaVersion','session','build','policyRevision','algorithmRevision','events'}
            assert frame['schemaVersion']==1 and 1<=len(frame['events'])<=32
            ids=[]
            outcomes=[]
            for event in frame['events']:
                assert set(event)=={'id','atMs','elapsedMs','networkEpoch','kind','code','mode'}
                assert isinstance(event['id'],str) and len(event['id'])==43
                ids.append(event['id'])
                outcomes.append((event['kind'],event['code']))
            assert len(set(ids))==len(ids)
            if self.telemetry_outage:
                assert len(self.rejected_batch_sizes) < 16
                self.rejected_batch_sizes.append(len(ids))
                return 503, {'code': 'temporarily_unavailable'}, {}
            self.telemetry_receipts.append((time.monotonic(),outcomes))
            return 200,{'schemaVersion':1,'eventIds':ids},{}
        if parsed.path=='/v1/device/policy/status':
            assert method=='POST' and len(body)<=1024 and session['accessUntilMs']>int(time.time()*1000)
            if self.policy_status!=200:return self.policy_status,{'code':'fixture_unavailable'},{}
            report=json.loads(body)
            assert set(report)=={'version','policyRevision','envelopeHash','activationGeneration','outcome','activePolicyRevision'}
            for field in ('version','policyRevision','activationGeneration','activePolicyRevision'):assert type(report[field]) is int
            revision,active=report['policyRevision'],report['activePolicyRevision']
            # Count authenticated attempts even when a stale revision or a
            # different envelope is about to be refused. Never retain its body.
            key=(thumb,revision)
            assert len(self.activation_attempts)<32 or key in self.activation_attempts
            self.activation_attempts[key]=self.activation_attempts.get(key,0)+1
            assert report['version']==1 and report['activationGeneration']>0
            assert report['outcome'] in ('committed','degraded','rolled_back')
            assert 0<=active<revision if report['outcome']=='rolled_back' else active==revision
            envelope=self.envelopes.get(key)
            if revision!=self.revision or not envelope or report['envelopeHash']!=digest(envelope.encode()):
                return 409,{'code':'idempotency_conflict'},{}
            previous=self.activation_reports.get(key)
            if previous is not None and previous!=report:return 409,{'code':'idempotency_conflict'},{}
            assert len(self.activation_reports)<32 or key in self.activation_reports
            self.activation_reports[key]=report
            return 204,None,{}
        assert method=='GET' and parsed.path=='/v1/device/policy';self.policy_requests+=1
        if self.policy_requests<=getattr(self,'pending_policy_requests',0):return 202,{'code':'provisioning_pending'},{}
        if self.policy_status!=200:return self.policy_status,{'code':'fixture_unavailable'},{}
        key=(thumb,self.revision)
        if self.exercise_issuer_renewal and self.revision == 2:
            assert self._expected_rotation == (thumb, session['generation'])
            assert session['accessUntilMs'] > int(time.time()*1000) and self.policy_example is None
        if key not in self.envelopes:
            self.publisher.device=session['deviceId']
            self.envelopes[key]=self.publisher.sign(self.config,revision=self.revision,key_thumbprint=thumb,ttl=self.policy_ttl_seconds,
                degraded=getattr(self,'allow_degraded',False),checks=getattr(self,'policy_checks',None),
                extra_capabilities=getattr(self,'extra_capabilities',()), decision_program=getattr(self,'decision_program',None),
                refresh_delay_seconds=240 if self.diagnostic_enabled else 10)
        headers={'Content-Type':'application/jose'}
        if self.telemetry_enabled:headers['X-Syn443-Telemetry']='1'
        envelope = self.envelopes[key]
        example = self.policy_example
        if example is not None:
            envelope = _PolicyExample(example)
        if self.diagnostic_enabled:
            if not diagnostic_opt_in:
                self.diagnostic_plain_pulls += 1
            elif diagnostic_opt_in == ['1']:
                assert not example and not parsed.query
                headers['X-SYN443-Diagnostic-Window'] = self.issue_diagnostic_offer(envelope,session,thumb)
        if self.issuer_outage and self.exercise_issuer_renewal and self.revision == 2:
            # The GET passed DPoP, access token, nonce and generation checks.
            # Android still needs to receive, verify and commit this envelope.
            self.issuer_policy_receipt = (thumb, session['generation'])
        return 200,envelope,headers

    def issue_diagnostic_offer(self, envelope, session, thumb):
        now = int(time.time())*1000
        assigned = json.loads(decode(envelope.split('.')[1]))
        assert assigned['schemaVersion']==2 and assigned['operation']=='configure'
        assert assigned['targetDevice']==session['deviceId'] and assigned['keyThumbprint']==thumb
        assert session['accessUntilMs'] > now
        until = min(now + 180_000, session['accessUntilMs'], assigned['offlineUntilMs'])
        assert until > now + 15_000
        assert self.diagnostic_grant is None
        window = dict(
            schemaVersion=1, audience='syn443-diagnostic-window', scope='technical-counters.v1',
            windowId=secrets.token_urlsafe(32), targetDevice=session['deviceId'], keyThumbprint=thumb,
            securityEpoch=assigned['securityEpoch'], revocationFloor=assigned['revocationFloor'],
            policyContentHash=assigned['contentHash'], requestedAtMs=now-3000, issuedAtMs=now-2000,
            expiresAtMs=until,
        )
        self.diagnostic_grant = (window, self.revision, session['generation'])
        self.diagnostic_offers += 1
        return self.publisher.signed_document({'alg':'ES256','kid':'test-root','typ':'syn443-diagnostic-window+jws'},window)

    def receive_diagnostic_counters(self, method, path, headers, body, thumb, session):
        assert self.diagnostic_enabled and self.diagnostic_grant is not None
        assert method == 'POST' and path == DIAGNOSTIC_COUNTER_PATH and 0 < len(body) <= 1024
        assert headers.get_all('Content-Type') == ['application/json'] and 'Origin' not in headers
        window, revision, session_generation = self.diagnostic_grant
        assert thumb == window['keyThumbprint'] and session['deviceId'] == window['targetDevice']
        assert self.revision == revision and session['generation'] == session_generation
        assert int(time.time()*1000) < min(window['expiresAtMs'],session['accessUntilMs'])
        value = diagnostic_json(body)
        assert set(value) == {'windowId','counters'} and value['windowId'] == window['windowId']
        counts = value['counters']
        assert set(counts) == set(DIAGNOSTIC_COUNTER_KEYS)
        assert all(type(count) is int and 0 <= count <= 4096 for count in counts.values())
        assert sum(counts.values()) <= 4096
        receipt = {'windowId':window['windowId'],'bodyHash':digest(body)}
        if self.diagnostic_receipt is not None and self.diagnostic_receipt != receipt:
            return 409,{'code':'idempotency_conflict'},{}
        self.diagnostic_counters = counts
        self.diagnostic_receipt = receipt
        return 200,receipt,{}

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def setup(self):super().setup();self.connection.settimeout(5)
    def do_GET(self):self.respond()
    def do_POST(self):self.respond()
    def respond(self):
        try:
            if self.path.startswith('/v1/chat/') and self.server.fixture.chat_recovery is not None:
                self.server.fixture.chat_recovery.requests += 1
            limit = PART_LIMIT if (self.command == 'POST' and self.path == PART_PATH and
                                   self.server.fixture.chat_recovery is not None) else 16384
            count=int(self.headers.get('Content-Length','0'));assert 0<=count<=limit
            body=self.rfile.read(count) if self.command=='POST' else None
            status,value,headers=self.server.fixture.request(self.command,self.path,self.headers,body)
        except Exception:status,value,headers=400,{'code':'fixture_request_rejected'},{}
        if value is DROP_REPLY:
            # Part zero is durable for this trial. Close without any HTTP
            # response, even when reverse forwarding survives Wi-Fi loss.
            self.close_connection = True
            self.server.fixture.chat_recovery.dropped.set()
            return
        payload=b'' if value is None else value.encode() if isinstance(value,str) else canonical(value)
        self.send_response(status);self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(payload)))
        for key,header in headers.items():self.send_header(key,header)
        if 'Content-Type' not in headers:self.send_header('Content-Type','application/json')
        self.end_headers()
        written = self.wfile.write(payload)
        if isinstance(value, PublishedHistory) and written == len(payload):
            self.wfile.flush()
            self.server.fixture.chat_recovery.history.set()
        if isinstance(value, _PolicyExample):
            if written != len(payload):
                raise OSError('Incomplete policy example write')
            self.wfile.flush()
            deliveries = self.server.fixture.example_deliveries
            deliveries[value] = deliveries.get(value, 0) + 1
