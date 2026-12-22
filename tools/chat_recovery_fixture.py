"""One synthetic, authenticated chat upload interrupted after its first stored part.

Only the existing enrolled fixture serves requests. Its handler reports the
dropped response and the subsequent completed history write to the test driver.
"""
import base64
import hashlib
import re
import threading
import time

from support_status_fixture import unique_json


PART_PATH = '/v1/chat/uploads/part'
PART_LIMIT = 360_448
DROP_REPLY = object()
CHUNK = 256 * 1024
CONVERSATION = 'a' * 32
UPLOAD = 'b' * 32
OWNER = 'u' * 43
PAYLOAD = (bytes(range(251)) * (CHUNK // 251 + 2))[:CHUNK + 73]
METADATA = dict(name='fixture.bin', mime='application/octet-stream', kind='file',
                size=len(PAYLOAD), sha256=hashlib.sha256(PAYLOAD).hexdigest())


class PublishedHistory(dict):
    """Only a nonempty history response can complete this test."""


class ChatRecoveryScenario:
    _order = ('uploads/begin', 'uploads/part', 'uploads/status', 'uploads/part', 'uploads/complete', 'send')

    def __init__(self):
        self.dropped = threading.Event()
        self.history = threading.Event()
        self._online = threading.Event()
        self._binding = None
        self.requests = 0
        self._steps = []
        self._parts = []
        self._message = None
        self._read = 0
        self._invalid = False

    def restore(self):
        assert self.dropped.is_set() and not self._online.is_set() and not self._invalid
        assert len(self._parts) == 1 and self._message is None
        self._online.set()

    def verify(self):
        assert self.dropped.is_set() and self._online.is_set() and self.history.is_set()
        assert not self._invalid and tuple(self._steps) == self._order
        assert self._message is not None and len(self._parts) == 2
        assert hashlib.sha256(b''.join(self._parts)).hexdigest() == METADATA['sha256']

    def request(self, method, path, headers, body, thumb, session):
        try:
            assert method == 'POST' and path.startswith('/v1/chat/')
            assert headers.get_all('Content-Type') == ['application/json'] and 'Origin' not in headers
            assert body and len(body) <= (PART_LIMIT if path == PART_PATH else 16_384)
            assert session['accessUntilMs'] > int(time.time() * 1000)
            binding = (session['deviceId'], thumb, session['generation'])
            if self._binding is None:
                assert path == '/v1/chat/self'
                self._binding = binding
            assert binding == self._binding
            action = path.removeprefix('/v1/chat/')
            data = unique_json(body)
            assert type(data) is dict
            if self.dropped.is_set() and not self._online.is_set():
                # adb reverse can still deliver traffic without a physical network.
                assert action in ('self', 'messages', 'uploads/status')
                return 503, {'code': 'temporarily_unavailable'}, {}
            result = self._respond(action, data)
            return (0 if result is DROP_REPLY else 200), result, {}
        except Exception:
            # Handler converts invalid requests to 400. A later successful
            # request must not hide a duplicate write or a broken binding.
            self._invalid = True
            raise

    def _respond(self, action, data):
        published = self._message is not None
        if action == 'self':
            assert not data
            own = dict(id=CONVERSATION, owner=OWNER, lastSeq=int(published), readSeq=self._read,
                       updatedAt=self._message['createdAt'] if published else 0)
            return dict(admin=False, conversation=own)
        if action == 'messages':
            assert set(data) == {'conversation', 'before', 'after'} and data['conversation'] == CONVERSATION
            assert type(data['before']) is int and data['before'] == 0
            assert type(data['after']) is int and 0 <= data['after'] <= int(published)
            if published and data['after'] == 0:
                return PublishedHistory(messages=[self._message], peerRead=0)
            return dict(messages=[], peerRead=0)
        if action == 'read':
            assert published and data == dict(conversation=CONVERSATION, sequence=1) and type(data['sequence']) is int
            self._read = 1
            return {'ok': True}

        assert len(self._steps) < len(self._order) and action == self._order[len(self._steps)]
        self._steps.append(action)
        if action == 'uploads/part':
            index = len(self._parts)
            assert set(data) == {'upload', 'part', 'sha256', 'data'} and data['upload'] == UPLOAD
            assert type(data['part']) is int and data['part'] == index
            chunk = base64.b64decode(data['data'], validate=True)
            assert chunk == PAYLOAD[index * CHUNK:(index + 1) * CHUNK]
            assert data['sha256'] == hashlib.sha256(chunk).hexdigest()
            self._parts.append(chunk)
            return DROP_REPLY if index == 0 else {'ok': True}

        attachment = dict(METADATA, id=UPLOAD)
        if action == 'send':
            assert re.fullmatch('[0-9a-f]{32}', data['clientId'])
            assert data == dict(clientId=data['clientId'], conversation=CONVERSATION, text='synthetic', attachments=[UPLOAD])
            self._message = dict(data, id='c' * 32, sender=OWNER, senderRole='user', sequence=1,
                                 createdAt=int(time.time()), attachments=[attachment])
            return self._message
        if action == 'uploads/begin':
            assert re.fullmatch('[0-9a-f]{32}', data['clientId']) and type(data['size']) is int
            assert data == dict(METADATA, conversation=CONVERSATION, clientId=data['clientId'])
        else:
            assert self._online.is_set() and data == {'upload': UPLOAD}
            if action == 'uploads/complete':
                assert hashlib.sha256(b''.join(self._parts)).hexdigest() == attachment['sha256']
        return dict(attachment=attachment, complete=action == 'uploads/complete', parts=list(range(len(self._parts))))
