from concurrent.futures import ThreadPoolExecutor
import time
import pytest
from peerlink.paired_read_transport import PairedReadTransport, PairedReadUnavailable, PairedReadInvalid

SUBJECT = 'a' * 32


def claim(transport):
    for _ in range(100):
        work = transport.poll('worker', 'cert')
        if work:
            return work
        time.sleep(.05)
    raise AssertionError('No queued request')


def test_cross_instance_scoped_one_use_reply(tmp_path):
    portal = PairedReadTransport(tmp_path/'reads.db', timeout=15)
    worker = PairedReadTransport(portal.path)
    assert not portal.available('worker')
    worker.poll('worker', 'cert')
    with ThreadPoolExecutor() as pool:
        future = pool.submit(portal.request, 'worker', SUBJECT, 'roots', {})
        work = claim(worker)
        assert work['subject_id'] == SUBJECT
        assert worker.poll('worker', 'cert') is None
        for target, cert, token in [('other','cert',work['lease_token']), ('worker','other',work['lease_token']), ('worker','cert','forged')]:
            with pytest.raises(PermissionError):
                worker.complete(target,cert,work['request_id'],token,result={})
        worker.complete('worker','cert',work['request_id'],work['lease_token'],result={'roots': []})
        with pytest.raises(PermissionError):
            worker.complete('worker','cert',work['request_id'],work['lease_token'],result={})
        assert future.result() == {'roots': []}


def test_timeout_and_expired_claim(tmp_path):
    transport = PairedReadTransport(tmp_path/'reads.db', timeout=5.0, presence_ttl=1.0)
    transport.poll('worker','cert')
    with ThreadPoolExecutor() as pool:
        future=pool.submit(transport.request,'worker',SUBJECT,'roots',{})
        work=claim(transport)
        with pytest.raises(PairedReadUnavailable,match='deadline'):
            future.result()
        with pytest.raises(PermissionError):
            transport.complete('worker','cert',work['request_id'],work['lease_token'],result={})
    assert not transport.available('worker')
    with pytest.raises(PairedReadUnavailable):
        transport.request('worker',SUBJECT,'roots',{})


@pytest.mark.parametrize('operation,payload', [('execute',{}),('roots',{'command':'bad'}),('preview',{'submission':'bad'})])
def test_only_fixed_read_contract(tmp_path,operation,payload):
    with pytest.raises(PairedReadInvalid):
        PairedReadTransport(tmp_path/'reads.db').request('worker',SUBJECT,operation,payload)


def test_explicit_application_messages_roundtrip_and_field_validation(tmp_path):
    schemas = {'status': {'state'}, 'message': {'text'}}
    portal = PairedReadTransport(tmp_path/'messages.db', allowed_operations=schemas)
    schemas['status'].add('accidental_mutation')
    worker = PairedReadTransport(portal.path)
    worker.poll('worker', 'cert')
    with ThreadPoolExecutor() as pool:
        future = pool.submit(portal.request, 'worker', SUBJECT, 'status', {'state': 'ready'})
        work = claim(worker)
        assert work['payload'] == {'state': 'ready'}
        worker.complete('worker', 'cert', work['request_id'], work['lease_token'], result={'accepted': True})
        assert future.result() == {'accepted': True}
    for operation, payload in [('unknown', {}), ('message', {'command': 'bad'}), ('roots', {})]:
        with pytest.raises(PairedReadInvalid):
            portal.request('worker', SUBJECT, operation, payload)


@pytest.mark.parametrize('schemas', [[], {'': set()}, {'message': 'text'}, {'message': {1}}])
def test_reject_invalid_application_schemas(tmp_path, schemas):
    with pytest.raises(ValueError):
        PairedReadTransport(tmp_path/'invalid.db', allowed_operations=schemas)
