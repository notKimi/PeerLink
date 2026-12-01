"""Separate bounded mailbox for explicitly enabled worker file transfers.

Only the authenticated controller worker API may invoke poll/complete. Portal
requests and control replies can live in separate processes sharing this file.
Callers authenticate the peer before passing its identity to this mailbox.
"""
from __future__ import annotations

import json
import base64
import binascii
from pathlib import Path
from contextlib import contextmanager
import secrets
import re
import sqlite3
import time
import uuid

OPERATIONS = frozenset({'upload_capabilities','upload_create','upload_list','upload_status','upload_offset','upload_chunk','upload_finalize','upload_promote','upload_cancel'})
MAX_DECLARATION_BYTES = 64 * 1024
MAX_CHUNK_BYTES = 128 * 1024
MAX_BINARY_CHUNK_BYTES = 4 * 1024 * 1024
BINARY_MEDIA_TYPE = 'application/vnd.cfdqueue.chunk-v1'
PROTOCOL_HEADER = 'X-CFDQueue-Upload-Protocol'
MAX_QUEUED_BYTES = 32 * 1024 * 1024
MAX_REPLY_BYTES = 256 * 1024
MAX_READ_TIMEOUT_SECONDS = 30
READ_BUDGET_HEADER = "X-CFDQueue-Read-Remaining-Ms"


from peerlink.paired_read_transport import PairedReadUnavailable, PairedReadDenied, PairedReadInvalid


def transfer_json(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def _sqlite_busy(error):
    return getattr(error, 'sqlite_errorcode', 0) & 255 in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}


class PairedUploadTransport:
    def __init__(self, path: Path, *, timeout: float = 15.0, presence_ttl: float = 30.0):
        if not 0 < timeout <= MAX_READ_TIMEOUT_SECONDS or not 0 < presence_ttl <= 60:
            raise ValueError('Invalid mailbox timing')
        self.path = Path(path)
        self.timeout = timeout
        self.presence_ttl = presence_ttl
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            # Result readers must not block presence/lease commits, or vice versa.
            # Keep FULL synchronization: a committed lease/chunk remains durable.
            if db.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower() != 'wal':
                raise PairedReadUnavailable('Transfer mailbox WAL mode is unavailable')
            db.executescript('''
                CREATE TABLE IF NOT EXISTS paired_upload_presence (
                    target TEXT PRIMARY KEY, certificate TEXT NOT NULL, seen REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS paired_upload_requests (
                    id TEXT PRIMARY KEY, target TEXT NOT NULL, certificate TEXT NOT NULL,
                    subject TEXT NOT NULL, operation TEXT NOT NULL, payload TEXT NOT NULL,
                    expires REAL NOT NULL, lease TEXT, result TEXT, error TEXT);
                CREATE INDEX IF NOT EXISTS paired_reads_target ON paired_upload_requests(target);
                CREATE TABLE IF NOT EXISTS paired_upload_binary (
                    target TEXT PRIMARY KEY, certificate TEXT NOT NULL,
                    binary_chunks INTEGER NOT NULL DEFAULT 0, chunk_limit INTEGER NOT NULL DEFAULT 131072, seen REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS paired_upload_chunks (
                    request_id TEXT PRIMARY KEY REFERENCES paired_upload_requests(id) ON DELETE CASCADE,
                    chunk BLOB NOT NULL);
                CREATE TRIGGER IF NOT EXISTS paired_upload_chunks_parent_delete
                    AFTER DELETE ON paired_upload_requests BEGIN
                    DELETE FROM paired_upload_chunks WHERE request_id=OLD.id;
                END;
            ''')
            db.execute('BEGIN IMMEDIATE')
            for table, column, declaration in (
                ('paired_upload_requests', 'chunk', 'BLOB'),
            ):
                if column not in {row[1] for row in db.execute('PRAGMA table_info(' + table + ')')}:
                    db.execute('ALTER TABLE ' + table + ' ADD COLUMN ' + column + ' ' + declaration)

    @contextmanager
    def _db(self):
        connection = sqlite3.connect(self.path, timeout=2.0)
        try:
            connection.execute('PRAGMA foreign_keys=ON')
            connection.execute('PRAGMA synchronous=FULL')
            with connection:
                yield connection
        except sqlite3.OperationalError as exc:
            if _sqlite_busy(exc):
                raise PairedReadUnavailable('Transfer mailbox is busy') from exc
            raise
        finally:
            connection.close()

    def available(self, target_id: str) -> bool:
        with self._db() as db:
            row = db.execute('SELECT seen FROM paired_upload_presence WHERE target=?', (target_id,)).fetchone()
        return row is not None and time.time() - row[0] < self.presence_ttl

    def request(self, target_id: str, subject_id: str, operation: str, payload: dict) -> dict:
        if operation not in OPERATIONS or not isinstance(payload, dict):
            raise PairedReadInvalid('Unsupported transfer request')
        if not isinstance(subject_id, str) or re.fullmatch(r'[0-9a-f]{32}', subject_id) is None:
            raise PairedReadInvalid('Invalid subject')
        expected = {'upload_capabilities': set(), 'upload_create': {'transfer_id','destination_root_id','destination_relative_directory','files'}, 'upload_list': {'limit'}, 'upload_status': {'transfer_id'}, 'upload_offset': {'transfer_id','file_id'}, 'upload_chunk': {'transfer_id','file_id','offset','data_base64'}, 'upload_finalize': {'transfer_id'}, 'upload_promote': {'transfer_id'}, 'upload_cancel': {'transfer_id'}}[operation]
        chunk = None
        if operation == 'upload_chunk' and set(payload) == {'transfer_id','file_id','offset','data'}:
            chunk = payload['data']
            if not isinstance(chunk, bytes):
                raise PairedReadInvalid('Invalid chunk bytes')
            payload = {key: value for key, value in payload.items() if key != 'data'}
            expected = {'transfer_id','file_id','offset'}
        if set(payload) != expected:
            raise PairedReadInvalid('Invalid transfer fields')
        if operation == 'upload_chunk':
            if (not isinstance(payload['transfer_id'], str) or re.fullmatch(r'(?:[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})', payload['transfer_id']) is None
                    or not isinstance(payload['file_id'], str) or not 1 <= len(payload['file_id']) <= 255
                    or type(payload['offset']) is not int or payload['offset'] < 0):
                raise PairedReadInvalid('Invalid chunk binding')
            if chunk is None:
                try:
                    if not isinstance(payload['data_base64'], str) or len(payload['data_base64']) > 175000:
                        raise ValueError()
                    legacy = base64.b64decode(payload['data_base64'], validate=True)
                except (ValueError, binascii.Error):
                    raise PairedReadInvalid('Invalid chunk encoding')
                if len(legacy) > MAX_CHUNK_BYTES:
                    raise PairedReadInvalid('Chunk too large')
            elif len(chunk) > MAX_BINARY_CHUNK_BYTES:
                raise PairedReadInvalid('Chunk too large')
            if chunk == b'':
                # Empty PATCH retains the service's legacy JSON semantics.
                payload = {**payload, 'data_base64': ''}
                chunk = None
        encoded = transfer_json(payload)
        control_limit = 192 * 1024 if operation == 'upload_chunk' else MAX_DECLARATION_BYTES
        if len(encoded.encode()) > control_limit:
            raise PairedReadInvalid('Transfer request too large')
        request_id = uuid.uuid4().hex
        deadline = time.monotonic() + self.timeout
        now = time.time()
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM paired_upload_requests WHERE expires < ?', (now,))
            presence = db.execute('SELECT p.certificate,p.seen,COALESCE(b.binary_chunks,0),COALESCE(b.chunk_limit,131072) FROM paired_upload_presence p LEFT JOIN paired_upload_binary b ON b.target=p.target AND b.certificate=p.certificate AND b.seen=p.seen WHERE p.target=?', (target_id,)).fetchone()
            if presence is None or now - presence[1] >= self.presence_ttl:
                raise PairedReadUnavailable('Paired worker has no recent transfer poll')
            if chunk is not None:
                if len(chunk) > (presence[3] if presence[2] else MAX_CHUNK_BYTES):
                    raise PairedReadInvalid('Worker chunk limit exceeded')
                if not presence[2]:
                    payload = {**payload, 'data_base64': base64.b64encode(chunk).decode('ascii')}
                    encoded, chunk = transfer_json(payload), None
            if db.execute('SELECT COUNT(*) FROM paired_upload_requests WHERE target=?', (target_id,)).fetchone()[0] >= 64:
                raise PairedReadUnavailable('Paired worker transfer queue is full')
            if db.execute('SELECT COUNT(*) FROM paired_upload_requests').fetchone()[0] >= 256:
                raise PairedReadUnavailable('Transfer queue is full')
            stored_bytes = 'length(payload)+COALESCE(length(chunk),0)+COALESCE((SELECT length(c.chunk) FROM paired_upload_chunks c WHERE c.request_id=paired_upload_requests.id),0)'
            queued = db.execute('SELECT COALESCE(SUM(' + stored_bytes + '),0) FROM paired_upload_requests WHERE target=?', (target_id,)).fetchone()[0]
            total = db.execute('SELECT COALESCE(SUM(' + stored_bytes + '),0) FROM paired_upload_requests').fetchone()[0]
            size = len(encoded.encode()) + len(chunk or b'')
            if queued + size > MAX_QUEUED_BYTES or total + size > 4 * MAX_QUEUED_BYTES:
                raise PairedReadUnavailable('Transfer queue byte budget exceeded')
            db.execute('INSERT INTO paired_upload_requests(id,target,certificate,subject,operation,payload,expires,chunk) VALUES(?,?,?,?,?,?,?,?)',
                       (request_id,target_id,presence[0],subject_id,operation,encoded,now+self.timeout,None))
            if chunk is not None:
                # Keep large immutable bytes out of the record rewritten for leases/results.
                # Parent and payload become visible together and expire together.
                db.execute('INSERT INTO paired_upload_chunks(request_id,chunk) VALUES(?,?)', (request_id,chunk))
        try:
            while time.monotonic() < deadline:
                with self._db() as db:
                    row = db.execute('SELECT result,error FROM paired_upload_requests WHERE id=?', (request_id,)).fetchone()
                if row and row[1]:
                    exception = {'denied': PairedReadDenied, 'invalid': PairedReadInvalid}.get(row[1], PairedReadUnavailable)
                    raise exception('Paired worker transfer ' + row[1])
                if row and row[0] is not None:
                    return json.loads(row[0])
                time.sleep(min(0.05, max(0, deadline-time.monotonic())))
            raise PairedReadUnavailable('Paired worker did not respond before the transfer deadline')
        finally:
            try:
                with self._db() as db:
                    db.execute('DELETE FROM paired_upload_requests WHERE id=?', (request_id,))
            except PairedReadUnavailable:
                # Preserve the reply/original failure. The existing expiry sweep
                # reclaims this bounded row without acknowledging undelivered work.
                pass
            except sqlite3.OperationalError as exc:
                if not _sqlite_busy(exc):
                    raise

    def poll(self, target_id: str, certificate: str, *, subject_allowed=None, binary_chunks=False) -> dict | None:
        now = time.time()
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM paired_upload_requests WHERE expires < ?', (now,))
            db.execute('INSERT OR REPLACE INTO paired_upload_presence VALUES(?,?,?)', (target_id,certificate,now))
            db.execute('DELETE FROM paired_upload_binary WHERE target=? AND (certificate<>? OR ?=0)', (target_id,certificate,int(binary_chunks)))
            if binary_chunks:
                db.execute('UPDATE paired_upload_binary SET seen=? WHERE target=? AND certificate=?', (now,target_id,certificate))
            row = db.execute('SELECT id,subject,operation,payload,expires FROM paired_upload_requests WHERE target=? AND certificate=? AND lease IS NULL AND error IS NULL AND result IS NULL ORDER BY expires LIMIT 1', (target_id,certificate)).fetchone()
            if row is None:
                return None
            if subject_allowed is not None and not subject_allowed(row[1]):
                db.execute('UPDATE paired_upload_requests SET error=? WHERE id=?', ('denied', row[0]))
                return None
            chunk = None
            if row[2] == 'upload_chunk':
                # Existing in-flight rows retain their inline payload until normal cleanup.
                chunk = db.execute('SELECT COALESCE(c.chunk,r.chunk) FROM paired_upload_requests r LEFT JOIN paired_upload_chunks c ON c.request_id=r.id WHERE r.id=?', (row[0],)).fetchone()[0]
                if chunk is not None and not binary_chunks:
                    if len(chunk) > MAX_CHUNK_BYTES:
                        db.execute('UPDATE paired_upload_requests SET error=? WHERE id=?', ('invalid', row[0]))
                        return None
            lease = secrets.token_urlsafe(32)
            db.execute('UPDATE paired_upload_requests SET lease=? WHERE id=?', (lease,row[0]))
        work = dict(request_id=row[0],lease_token=lease,target_id=target_id,subject_id=row[1],operation=row[2],payload=json.loads(row[3]),expires_at=row[4])
        if chunk is not None:
            if binary_chunks:
                work['_chunk'] = chunk
            else:
                work['payload']['data_base64'] = base64.b64encode(chunk).decode('ascii')
        return work

    def complete(self, target_id: str, certificate: str, request_id: str, lease_token: str, *, result: dict | None = None, error: str | None = None) -> None:
        if (result is None) == (error is None) or (result is not None and not isinstance(result,dict)) or (error is not None and error not in {'denied','unavailable','invalid'}):
            raise PairedReadInvalid('Invalid transfer completion')
        encoded = None if result is None else transfer_json(result)
        if encoded is not None and len(encoded.encode()) > MAX_REPLY_BYTES - 1024:
            raise PairedReadInvalid('Transfer completion too large')
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT lease,operation FROM paired_upload_requests WHERE id=? AND target=? AND certificate=? AND expires>? AND result IS NULL AND error IS NULL', (request_id,target_id,certificate,time.time())).fetchone()
            if row is None or row[0] is None or not secrets.compare_digest(row[0],lease_token):
                raise PermissionError('Transfer completion is not an active claim')
            db.execute('UPDATE paired_upload_requests SET result=?,error=? WHERE id=?', (encoded,error,request_id))
            if row[1] == 'upload_capabilities' and result is not None:
                limit = result.get('max_chunk_bytes', MAX_CHUNK_BYTES)
                ready = result.get('protocol_version') == 1 and result.get('binary_chunks') is True and type(limit) is int and 0 < limit <= MAX_BINARY_CHUNK_BYTES
                db.execute('INSERT OR REPLACE INTO paired_upload_binary SELECT target,certificate,?,?,seen FROM paired_upload_presence WHERE target=? AND certificate=?', (int(ready), limit if ready else MAX_CHUNK_BYTES, target_id, certificate))

    def chunk_limit(self, target_id):
        with self._db() as db:
            row = db.execute('SELECT p.seen,b.binary_chunks,b.chunk_limit FROM paired_upload_presence p JOIN paired_upload_binary b ON b.target=p.target AND b.certificate=p.certificate AND b.seen=p.seen WHERE p.target=?', (target_id,)).fetchone()
        return row[2] if row and row[1] and time.time() - row[0] < self.presence_ttl else MAX_CHUNK_BYTES
