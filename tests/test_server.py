"""Exercise the public dispatch envelope with an application-owned receipt store."""
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from peerlink.server import create_app


CERTIFICATE = 'b' * 64
SUBJECT = 'a' * 32
HEADERS = {'X-CFD-Worker-Proxy': 's' * 32, 'X-CFD-Worker-Certificate': CERTIFICATE}


class ApplicationDispatch:
    def __init__(self, path):
        self.path = path
        with sqlite3.connect(path) as db:
            db.execute('CREATE TABLE receipts (request TEXT PRIMARY KEY, result TEXT)')

    def poll(self, target, certificate, *, subject_allowed):
        assert (target, certificate) == ('peer', CERTIFICATE)
        if not subject_allowed(SUBJECT):
            return None
        return {'request_id': 'request', 'lease_token': 'lease', 'subject_id': SUBJECT,
                'payload': {'message': 'application work'}}

    def complete(self, target, certificate, request_id, lease_token, subject_id, *, result=None, error=None):
        if (target, certificate, request_id, lease_token, subject_id) != ('peer', CERTIFICATE, 'request', 'lease', SUBJECT):
            raise PermissionError()
        with sqlite3.connect(self.path) as db:
            db.execute('INSERT INTO receipts VALUES (?,?)', (request_id, json.dumps(result or {'error': error})))


def client_for(dispatch, *, allowed=True, enrolled=True):
    def identify(certificate):
        if not enrolled:
            raise PermissionError()
        assert certificate == CERTIFICATE
        return 'peer'
    app = create_app(proxy_secret='s'*32, identify=identify, heartbeat=lambda *_: {},
                     messages=None, files=None, subject_allowed=lambda subject: allowed and subject == SUBJECT,
                     dispatch=dispatch)
    return TestClient(app, client=('127.0.0.1', 50000))


def test_dispatch_application_receipt_survives_client(tmp_path):
    application = ApplicationDispatch(tmp_path/'app.db')
    with client_for(application) as client:
        poll = client.post('/api/control/v1/paired-dispatch/poll', headers=HEADERS, json={'schema': 1})
        assert poll.status_code == 200
        work = poll.json()['data']['request']
        completed = client.post('/api/control/v1/paired-dispatch/complete', headers=HEADERS,
                                json={'schema': 1, **{key: work[key] for key in ('request_id', 'lease_token', 'subject_id')},
                                      'result': {'receipt_id': 'receipt', 'state': 'accepted'}})
        assert completed.json() == {'ok': True, 'data': {'accepted': True}}
    with sqlite3.connect(application.path) as db:
        assert json.loads(db.execute('SELECT result FROM receipts').fetchone()[0])['receipt_id'] == 'receipt'


def test_dispatch_absence_and_subject_denial(tmp_path):
    assert client_for(None).post('/api/control/v1/paired-dispatch/poll', headers=HEADERS, json={'schema': 1}).status_code == 404
    client = client_for(ApplicationDispatch(tmp_path/'app.db'), allowed=False)
    assert client.post('/api/control/v1/paired-dispatch/poll', headers=HEADERS, json={'schema': 1}).json()['data']['request'] is None


def test_dispatch_rejected_claim_and_identity(tmp_path):
    application = ApplicationDispatch(tmp_path/'app.db')
    response = client_for(application).post('/api/control/v1/paired-dispatch/complete', headers=HEADERS,
        json={'schema': 1, 'request_id': 'request', 'lease_token': 'forged', 'subject_id': SUBJECT, 'result': {}})
    assert response.status_code == 409
    assert response.json()['error'] == 'dispatch_claim_rejected'
    assert client_for(application, enrolled=False).post('/api/control/v1/paired-dispatch/poll', headers=HEADERS, json={'schema': 1}).status_code == 401


@pytest.mark.parametrize('document', [{'schema': True}, {'schema': 1, 'extra': 1}, [], {'schema': 2}])
def test_dispatch_malformed(tmp_path, document):
    client = client_for(ApplicationDispatch(tmp_path/'app.db'))
    assert client.post('/api/control/v1/paired-dispatch/poll', headers=HEADERS, json=document).status_code == 422


def test_dispatch_size_and_media_limits(tmp_path):
    client = client_for(ApplicationDispatch(tmp_path/'app.db'))
    url = '/api/control/v1/paired-dispatch/complete'
    response = client.post(url, headers={**HEADERS, 'content-type': 'application/json'}, content=b'x'*16385)
    assert response.status_code == 413
    assert client.post(url, headers=HEADERS, content='{}').status_code == 415
    assert client.post(url, headers=HEADERS, json={'schema': 1, 'request_id': 'request', 'lease_token': 'lease', 'result': {}}).status_code == 422


def test_optional_channels_and_heartbeat_error_compatibility():
    def invalid_heartbeat(*_):
        raise ValueError('Invalid heartbeat document')
    app = create_app(proxy_secret='legacy-secret', allow_legacy_proxy_secret=True,
                     identify=lambda _: 'peer', heartbeat=invalid_heartbeat,
                     messages=None, files=None, subject_allowed=lambda _: True)
    client = TestClient(app, client=('127.0.0.1', 50000))
    headers = {**HEADERS, 'X-CFD-Worker-Proxy': 'legacy-secret'}
    for channel in ('paired-read', 'paired-upload'):
        assert client.post('/api/control/v1/'+channel+'/poll', headers=headers, json={'schema': 1}).status_code == 404
    response = client.post('/api/control/v1/heartbeat', headers=headers, json={'schema': 1})
    assert response.status_code == 422
    assert response.json()['error'] == 'invalid_heartbeat'
    denied = client.post('/api/control/v1/heartbeat', headers=HEADERS, json={'schema': 1})
    assert denied.status_code == 401
    assert len(denied.headers['X-Request-ID']) == 32
    with pytest.raises(ValueError):
        create_app(proxy_secret='legacy-secret', identify=lambda _: 'peer', heartbeat=invalid_heartbeat,
                   messages=None, files=None, subject_allowed=lambda _: True)
