import concurrent.futures

import pytest

from peerlink.heartbeat import (
    Heartbeat, HeartbeatDenied, HeartbeatInvalid, HeartbeatReplay,
    HeartbeatSequenceStore, HeartbeatStore,
)


def test_restart_replay_and_freshness(tmp_path):
    path = tmp_path / "peers.db"
    store = HeartbeatStore(path, freshness_seconds=30)
    store.register("peer-a", "a" * 64, certificate_not_after=200)
    assert not store.status("peer-a", now=99).online
    accepted = store.record("a" * 64, Heartbeat(1, "0.1.0", {"ready": True}), now=100)
    assert accepted.online and accepted.sequence == 1
    restarted = HeartbeatStore(path)
    assert restarted.lookup("A" * 64, now=100) == "peer-a"
    with pytest.raises(HeartbeatReplay):
        restarted.record("a" * 64, Heartbeat(1, "0.1.0", {}), now=101)
    assert restarted.status("peer-a", now=129).online
    assert not restarted.status("peer-a", now=130).online
    assert not restarted.status("peer-a", now=99).online
    assert restarted.status("peer-a", now=140).status == {"ready": True}


def test_identity_expiry_and_revocation(tmp_path):
    store = HeartbeatStore(tmp_path / "peers.db")
    store.register("peer-a", "a" * 64, certificate_not_after=200)
    for certificate, now in [("b" * 64, 100), ("a" * 64, 200)]:
        with pytest.raises(HeartbeatDenied):
            store.record(certificate, Heartbeat(1, "1", {}), now=now)
    store.revoke("peer-a")
    with pytest.raises(HeartbeatDenied):
        store.lookup("a" * 64, now=100)


@pytest.mark.parametrize("body", [b'{}', b'{"schema":1,"sequence":true,"agent_version":"1","status":{}}', b'x' * 4097])
def test_invalid_wire(body):
    with pytest.raises(HeartbeatInvalid):
        Heartbeat.from_bytes(body)


def test_sequence_concurrent_restart(tmp_path):
    path = tmp_path / "sequence.db"
    store = HeartbeatSequenceStore(path)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
        values = list(executor.map(lambda _: store.reserve(), range(24)))
    assert sorted(values) == list(range(1, 25))
    assert HeartbeatSequenceStore(path).reserve() == 25


def test_atomic_replay_across_store_instances(tmp_path):
    path = tmp_path / "peers.db"
    store = HeartbeatStore(path)
    store.register("peer-a", "a" * 64, certificate_not_after=200)

    def send(_):
        try:
            HeartbeatStore(path).record("a" * 64, Heartbeat(1, "1", {}), now=100)
            return True
        except HeartbeatReplay:
            return False

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        assert sum(executor.map(send, range(8))) == 1


def test_receipt_is_accepted_snapshot(tmp_path, monkeypatch):
    store = HeartbeatStore(tmp_path / "peers.db")
    store.register("peer-a", "a" * 64, certificate_not_after=200)
    def advancing_status(*args, **kwargs):
        raise AssertionError("A receipt must not read a later transaction")
    monkeypatch.setattr(store, "status", advancing_status)
    receipt = store.record("a" * 64, Heartbeat(1, "1", {"ready": True}), now=100)
    assert receipt.sequence == 1 and receipt.status == {"ready": True}


def test_validate_receipt():
    from peerlink.heartbeat import validate_receipt
    body = b'{"ok":true,"data":{"target_id":"peer-a","accepted_sequence":1}}'
    assert validate_receipt(body, target_id="peer-a", sequence=1)["accepted_sequence"] == 1
    with pytest.raises(HeartbeatInvalid):
        validate_receipt(body, target_id="peer-a", sequence=2)
    with pytest.raises(HeartbeatInvalid):
        validate_receipt(body.replace(b':1}', b':true}'), target_id="peer-a", sequence=1)
