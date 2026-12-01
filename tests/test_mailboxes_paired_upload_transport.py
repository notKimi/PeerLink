from concurrent.futures import ThreadPoolExecutor
import sqlite3
import time
import pytest
from peerlink.paired_upload_transport import PairedUploadTransport
from peerlink.paired_read_transport import PairedReadInvalid, PairedReadUnavailable


@pytest.mark.parametrize('inline', [False, True], ids=['separate-payload', 'inflight-inline'])
def test_restart_reads_and_cleans_both_binary_payload_layouts(tmp_path, inline):
    path = tmp_path / 'restart.db'
    mailbox = PairedUploadTransport(path)
    data = b'x' * (4 * 1024 * 1024)
    request_id = 'd' * 32
    certificate = 'b' * 64
    payload = '{"transfer_id":"' + 'c'*32 + '","file_id":"file","offset":0}'
    with mailbox._db() as db:
        assert db.execute('PRAGMA foreign_keys').fetchone()[0] == 1
        db.execute('INSERT INTO paired_upload_requests(id,target,certificate,subject,operation,payload,expires,chunk) VALUES(?,?,?,?,?,?,?,?)',
            (request_id, 'worker', certificate, 'a'*32, 'upload_chunk', payload, time.time()+30, data if inline else None))
        if not inline:
            db.execute('INSERT INTO paired_upload_chunks VALUES(?,?)', (request_id, data))
    # A new transport owns no original process-local state or connection.
    restarted = PairedUploadTransport(path)
    work = restarted.poll('worker', certificate, binary_chunks=True)
    assert work['_chunk'] == data
    restarted.complete('worker', certificate, request_id, work['lease_token'], result={'received_bytes':len(data)})
    with restarted._db() as db:
        db.execute('DELETE FROM paired_upload_requests WHERE id=?', (request_id,))
        assert db.execute('SELECT count(*) FROM paired_upload_chunks').fetchone()[0] == 0
        assert db.execute('PRAGMA foreign_key_check').fetchall() == []


def test_expiry_after_restart_removes_parent_and_separate_payload_atomically(tmp_path):
    path = tmp_path / 'expire.db'
    mailbox = PairedUploadTransport(path)
    with mailbox._db() as db:
        db.execute('INSERT INTO paired_upload_requests(id,target,certificate,subject,operation,payload,expires) VALUES(?,?,?,?,?,?,?)',
            ('d'*32, 'worker', 'b'*64, 'a'*32, 'upload_chunk', '{}', time.time()-1))
        db.execute('INSERT INTO paired_upload_chunks VALUES(?,?)', ('d'*32, b'x'*4096))
    restarted = PairedUploadTransport(path)
    assert restarted.poll('worker', 'b'*64, binary_chunks=True) is None
    with restarted._db() as db:
        assert db.execute('SELECT count(*) FROM paired_upload_requests').fetchone()[0] == 0
        assert db.execute('SELECT count(*) FROM paired_upload_chunks').fetchone()[0] == 0
        with pytest.raises(sqlite3.IntegrityError):
            db.execute('INSERT INTO paired_upload_chunks VALUES(?,?)', ('missing', b'x'))


def test_payload_insert_failure_rolls_back_the_request(tmp_path):
    mailbox = PairedUploadTransport(tmp_path / 'atomic.db')
    mailbox.poll('worker', 'b'*64, binary_chunks=True)
    with mailbox._db() as db:
        db.execute('INSERT INTO paired_upload_binary SELECT target,certificate,1,4194304,seen FROM paired_upload_presence')
        db.executescript("CREATE TRIGGER reject_payload BEFORE INSERT ON paired_upload_chunks BEGIN SELECT RAISE(ABORT, 'test payload storage failure'); END;")
    with pytest.raises(sqlite3.IntegrityError, match='test payload storage failure'):
        mailbox.request('worker', 'a'*32, 'upload_chunk',
            {'transfer_id':'c'*32, 'file_id':'file', 'offset':0, 'data':b'x'*4096})
    with mailbox._db() as db:
        assert db.execute('SELECT count(*) FROM paired_upload_requests').fetchone()[0] == 0
        assert db.execute('SELECT count(*) FROM paired_upload_chunks').fetchone()[0] == 0


def test_old_connection_without_foreign_keys_cleans_payload_and_releases_quota(tmp_path, monkeypatch):
    from peerlink import paired_upload_transport as module
    path = tmp_path / 'rollback.db'
    mailbox = PairedUploadTransport(path, timeout=.1)
    mailbox.poll('worker', 'b'*64)
    monkeypatch.setattr(module, 'MAX_QUEUED_BYTES', 4096)
    with mailbox._db() as db:
        db.execute('INSERT INTO paired_upload_requests(id,target,certificate,subject,operation,payload,expires) VALUES(?,?,?,?,?,?,?)',
            ('d'*32, 'worker', 'b'*64, 'a'*32, 'upload_chunk', '{}', time.time()+30))
        db.execute('INSERT INTO paired_upload_chunks VALUES(?,?)', ('d'*32, b'x'*4094))
    # The original released writer never enabled FK enforcement. Persistent
    # triggers must still remove bytes on its normal parent-row cleanup.
    with sqlite3.connect(path) as old:
        assert old.execute('PRAGMA foreign_keys').fetchone()[0] == 0
        old.execute('DELETE FROM paired_upload_requests WHERE id=?', ('d'*32,))
    restarted = PairedUploadTransport(path, timeout=.1)
    with restarted._db() as db:
        assert db.execute('SELECT count(*) FROM paired_upload_chunks').fetchone()[0] == 0
        assert db.execute('PRAGMA foreign_key_check').fetchall() == []
    # Enqueue passes the byte budget and times out only because no worker polls.
    with pytest.raises(PairedReadUnavailable, match='did not respond'):
        restarted.request('worker', 'a'*32, 'upload_capabilities', {})


@pytest.mark.parametrize('inline', [False, True])
def test_byte_budget_counts_both_payload_layouts(tmp_path, monkeypatch, inline):
    from peerlink import paired_upload_transport as module
    mailbox = PairedUploadTransport(tmp_path / 'budget.db')
    mailbox.poll('worker', 'b'*64)
    monkeypatch.setattr(module, 'MAX_QUEUED_BYTES', 4096)
    with mailbox._db() as db:
        db.execute('INSERT INTO paired_upload_requests(id,target,certificate,subject,operation,payload,expires,chunk) VALUES(?,?,?,?,?,?,?,?)',
            ('d'*32, 'worker', 'b'*64, 'a'*32, 'upload_chunk', '{}', time.time()+30, b'x'*4094 if inline else None))
        if not inline:
            db.execute('INSERT INTO paired_upload_chunks VALUES(?,?)', ('d'*32, b'x'*4094))
    with pytest.raises(PairedReadUnavailable, match='byte budget'):
        mailbox.request('worker', 'a'*32, 'upload_capabilities', {})


def test_poll_commits_while_another_connection_holds_a_read_snapshot(tmp_path):
    path = tmp_path / 'reader.db'
    mailbox = PairedUploadTransport(path)
    with sqlite3.connect(path) as reader:
        reader.execute('BEGIN')
        reader.execute('SELECT * FROM paired_upload_presence').fetchall()
        assert mailbox.poll('worker', 'b' * 64) is None
        # The older snapshot remains independent of the presence commit.
        assert reader.execute('SELECT count(*) FROM paired_upload_presence').fetchone()[0] == 0
    assert mailbox.available('worker')


def test_result_read_remains_available_during_an_exclusive_writer(tmp_path):
    path = tmp_path / 'writer.db'
    mailbox = PairedUploadTransport(path)
    with sqlite3.connect(path) as writer:
        writer.execute('BEGIN EXCLUSIVE')
        writer.execute('INSERT INTO paired_upload_presence VALUES(?,?,?)', ('worker', 'cert', time.time()))
        with mailbox._db() as reader:
            assert reader.execute('SELECT result,error FROM paired_upload_requests WHERE id=?', ('missing',)).fetchone() is None


def test_write_contention_is_bounded_and_preserves_full_durability(tmp_path):
    path = tmp_path / 'busy.db'
    mailbox = PairedUploadTransport(path)
    with mailbox._db() as db:
        assert db.execute('PRAGMA journal_mode').fetchone()[0] == 'wal'
        assert db.execute('PRAGMA synchronous').fetchone()[0] == 2
    with sqlite3.connect(path) as writer:
        writer.execute('BEGIN IMMEDIATE')
        began = time.monotonic()
        with pytest.raises(PairedReadUnavailable, match='mailbox is busy'):
            mailbox.poll('worker', 'b' * 64)
        assert time.monotonic() - began < 5
    assert mailbox.poll('worker', 'b' * 64) is None


def test_non_contention_database_failure_is_not_hidden(tmp_path):
    mailbox = PairedUploadTransport(tmp_path / 'broken.db')
    with pytest.raises(sqlite3.OperationalError, match='no such table'):
        with mailbox._db() as db:
            db.execute('SELECT * FROM missing_table')


def test_cleanup_contention_preserves_original_unavailable_error(tmp_path, monkeypatch):
    from contextlib import contextmanager
    path = tmp_path / 'cleanup.db'
    mailbox = PairedUploadTransport(path, timeout=2.0)
    mailbox.poll('worker', 'b' * 64)
    original_db = mailbox._db
    calls = 0
    @contextmanager
    def contended_cleanup():
        nonlocal calls
        calls += 1
        # Enqueue succeeds; result SELECT reports the original failure; cleanup is busy.
        if calls == 2:
            raise PairedReadUnavailable('original result read unavailable')
        if calls == 3:
            error = sqlite3.OperationalError('database is locked')
            error.sqlite_errorcode = sqlite3.SQLITE_BUSY
            raise error
        with original_db() as db:
            yield db
    monkeypatch.setattr(mailbox, '_db', contended_cleanup)
    with pytest.raises(PairedReadUnavailable, match='original result read unavailable'):
        mailbox.request('worker', 'a' * 32, 'upload_capabilities', {})
    with sqlite3.connect(path) as db:
        assert db.execute('SELECT count(*) FROM paired_upload_requests').fetchone()[0] == 1
    # Existing expiry sweep eventually discards the undeliverable request.
    monkeypatch.setattr(mailbox, '_db', original_db)
    with sqlite3.connect(path) as db:
        db.execute('UPDATE paired_upload_requests SET expires=?', (time.time()-1,))
    mailbox.poll('worker', 'b' * 64)
    with sqlite3.connect(path) as db:
        assert db.execute('SELECT count(*) FROM paired_upload_requests').fetchone()[0] == 0


def test_transfer_channel_is_distinct_bounded_and_discards_delivered_bytes(tmp_path):
    path = tmp_path / 'uploads.sqlite3'
    mailbox = PairedUploadTransport(path, timeout=15)
    subject = 'a' * 32
    with pytest.raises(PairedReadUnavailable):
        mailbox.request('worker', subject, 'upload_capabilities', {})
    mailbox.poll('worker', 'b' * 64)
    payload = {'transfer_id':'c'*32, 'file_id':'file', 'offset':0, 'data_base64':'YQ=='}
    with ThreadPoolExecutor() as pool:
        request = pool.submit(mailbox.request, 'worker', subject, 'upload_chunk', payload)
        work = None
        for _ in range(100):
            work = mailbox.poll('worker', 'b' * 64)
            if work:
                break
            time.sleep(.01)
        assert work['payload'] == payload
        with pytest.raises(PermissionError):
            mailbox.complete('worker', 'd'*64, work['request_id'], work['lease_token'], result={})
        mailbox.complete('worker', 'b'*64, work['request_id'], work['lease_token'], result={'received_bytes':1})
        assert request.result() == {'received_bytes':1}
    with sqlite3.connect(path) as db:
        assert db.execute('SELECT count(*) FROM paired_upload_requests').fetchone()[0] == 0
    with pytest.raises(PairedReadInvalid):
        mailbox.request('worker', subject, 'preview', {})
    with pytest.raises(PairedReadInvalid):
        mailbox.request('worker', subject, 'upload_chunk', {**payload,'data_base64':'A' * 200000})


def test_removed_subject_request_is_denied_before_worker_receives_it(tmp_path):
    mailbox = PairedUploadTransport(tmp_path / 'channel.db', timeout=2)
    mailbox.poll('worker', 'b'*64)
    with ThreadPoolExecutor() as pool:
        result = pool.submit(mailbox.request, 'worker', 'a'*32, 'upload_capabilities', {})
        for _ in range(100):
            mailbox.poll('worker', 'b'*64, subject_allowed=lambda _: False)
            if result.done():
                break
            time.sleep(.01)
        from peerlink.paired_read_transport import PairedReadDenied
        with pytest.raises(PairedReadDenied):
            result.result()


def test_existing_mailbox_migrates_and_binary_delivery_is_negotiated(tmp_path):
    path = tmp_path / 'old.db'
    with sqlite3.connect(path) as db:
        db.executescript('''CREATE TABLE paired_upload_presence (
            target TEXT PRIMARY KEY, certificate TEXT NOT NULL, seen REAL NOT NULL);
            CREATE TABLE paired_upload_requests (
            id TEXT PRIMARY KEY,target TEXT NOT NULL,certificate TEXT NOT NULL,
            subject TEXT NOT NULL,operation TEXT NOT NULL,payload TEXT NOT NULL,
            expires REAL NOT NULL,lease TEXT,result TEXT,error TEXT);''')
    mailbox = PairedUploadTransport(path, timeout=2)
    certificate = 'b' * 64
    mailbox.poll('worker', certificate, binary_chunks=True)
    data = b'x' * (4 * 1024 * 1024)
    transfer_id = 'cccccccc-cccc-cccc-cccc-cccccccccccc'
    payload = dict(transfer_id=transfer_id, file_id='file', offset=0, data=data)
    with pytest.raises(PairedReadInvalid):
        mailbox.request('worker', 'a'*32, 'upload_chunk', payload)
    with ThreadPoolExecutor() as pool:
        future = pool.submit(mailbox.request, 'worker', 'a'*32, 'upload_capabilities', {})
        for _ in range(100):
            work = mailbox.poll('worker', certificate, binary_chunks=True)
            if work:
                break
            time.sleep(.01)
        mailbox.complete('worker', certificate, work['request_id'], work['lease_token'],
                         result={'protocol_version':1, 'binary_chunks':True, 'max_chunk_bytes':len(data)})
        future.result()
        assert mailbox.chunk_limit('worker') == len(data)
        empty = pool.submit(mailbox.request, 'worker', 'a'*32, 'upload_chunk', {**payload, 'data':b''})
        for _ in range(100):
            work = mailbox.poll('worker', certificate, binary_chunks=True)
            if work:
                break
            time.sleep(.01)
        assert '_chunk' not in work
        assert work['payload'] == {'transfer_id':transfer_id, 'file_id':'file', 'offset':0, 'data_base64':''}
        mailbox.complete('worker', certificate, work['request_id'], work['lease_token'], result={'received_bytes':0})
        assert empty.result() == {'received_bytes':0}
        for negotiated in (True, False):
            future = pool.submit(mailbox.request, 'worker', 'a'*32, 'upload_chunk', payload)
            for _ in range(100):
                work = mailbox.poll('worker', certificate, binary_chunks=negotiated)
                if work or future.done():
                    break
                time.sleep(.01)
            if negotiated:
                assert work['_chunk'] == data
                assert work['payload'] == {'transfer_id':transfer_id, 'file_id':'file', 'offset':0}
                with mailbox._db() as db:
                    assert db.execute('SELECT chunk FROM paired_upload_requests WHERE id=?', (work['request_id'],)).fetchone()[0] is None
                    assert db.execute('SELECT length(chunk) FROM paired_upload_chunks WHERE request_id=?', (work['request_id'],)).fetchone()[0] == len(data)
                mailbox.complete('worker', certificate, work['request_id'], work['lease_token'], result={'received_bytes':len(data)})
                assert future.result()['received_bytes'] == len(data)
                with mailbox._db() as db:
                    assert db.execute('SELECT count(*) FROM paired_upload_chunks').fetchone()[0] == 0
            else:
                assert work is None
                with pytest.raises(PairedReadInvalid):
                    future.result()
    mailbox.poll('worker', 'd'*64, binary_chunks=True)
    assert mailbox.chunk_limit('worker') == 128*1024


def test_old_presence_writer_invalidates_binary_readiness(tmp_path):
    path = tmp_path / 'rollback.db'
    mailbox = PairedUploadTransport(path)
    mailbox.poll('worker', 'cert', binary_chunks=True)
    with sqlite3.connect(path) as db:
        db.execute('INSERT INTO paired_upload_binary SELECT target,certificate,1,4194304,seen FROM paired_upload_presence')
    assert mailbox.chunk_limit('worker') == 4194304
    # Exact original controller writer remains usable after the migration.
    with sqlite3.connect(path) as db:
        db.execute('INSERT OR REPLACE INTO paired_upload_presence VALUES(?,?,?)', ('worker','cert',time.time()+.001))
    assert mailbox.chunk_limit('worker') == 131072
    with sqlite3.connect(path) as db:
        db.execute('UPDATE paired_upload_binary SET seen=(SELECT seen FROM paired_upload_presence)')
    assert mailbox.chunk_limit('worker') == 4194304
    mailbox.poll('worker', 'cert')
    assert mailbox.chunk_limit('worker') == 131072
