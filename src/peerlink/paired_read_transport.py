"""Bounded durable mailbox for paired requests and application messages.

Only the authenticated controller worker API may invoke poll/complete. Portal
requests and control replies can live in separate processes sharing this file.
Callers authenticate the peer before passing its identity to this mailbox.
``allowed_operations`` opts into exact application-defined payload field sets.
"""
from __future__ import annotations

import json
from pathlib import Path
from contextlib import contextmanager
import secrets
import re
import sqlite3
import time
import uuid

OPERATIONS = frozenset({'roots', 'entries', 'capabilities', 'preview', 'jobs', 'job_detail', 'resources'})
MAX_REPLY_BYTES = 256 * 1024
MAX_READ_TIMEOUT_SECONDS = 30
READ_BUDGET_HEADER = "X-CFDQueue-Read-Remaining-Ms"


class PairedReadUnavailable(RuntimeError):
    pass


class PairedReadDenied(RuntimeError):
    pass


class PairedReadInvalid(ValueError):
    pass


class PairedReadTransport:
    def __init__(self, path: Path, *, timeout: float = 15.0, presence_ttl: float = 30.0,
                 allowed_operations: dict[str, set[str] | frozenset[str]] | None = None):
        if not 0 < timeout <= MAX_READ_TIMEOUT_SECONDS or not 0 < presence_ttl <= 60:
            raise ValueError('Invalid mailbox timing')
        self.path = Path(path)
        self.timeout = timeout
        self.presence_ttl = presence_ttl
        # Explicit schemas let applications exchange their own messages. The
        # historical contract remains the default for existing callers.
        self.allowed_operations = None
        if allowed_operations is not None:
            if not isinstance(allowed_operations, dict):
                raise ValueError('Invalid operation schemas')
            for name, fields in allowed_operations.items():
                if not isinstance(name, str) or not name or len(name) > 128:
                    raise ValueError('Invalid operation name')
                if not isinstance(fields, (set, frozenset)) or any(
                    not isinstance(field, str) for field in fields
                ):
                    raise ValueError('Invalid operation fields')
            self.allowed_operations = {name: frozenset(fields) for name, fields in allowed_operations.items()}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS paired_read_presence (
                    target TEXT PRIMARY KEY, certificate TEXT NOT NULL, seen REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS paired_read_requests (
                    id TEXT PRIMARY KEY, target TEXT NOT NULL, certificate TEXT NOT NULL,
                    subject TEXT NOT NULL, operation TEXT NOT NULL, payload TEXT NOT NULL,
                    expires REAL NOT NULL, lease TEXT, result TEXT, error TEXT);
                CREATE INDEX IF NOT EXISTS paired_reads_target ON paired_read_requests(target);
            ''')

    @contextmanager
    def _db(self):
        connection = sqlite3.connect(self.path, timeout=2.0)
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def available(self, target_id: str) -> bool:
        with self._db() as db:
            row = db.execute('SELECT seen FROM paired_read_presence WHERE target=?', (target_id,)).fetchone()
        return row is not None and time.time() - row[0] < self.presence_ttl

    def request(self, target_id: str, subject_id: str, operation: str, payload: dict) -> dict:
        operations = OPERATIONS if self.allowed_operations is None else self.allowed_operations
        if operation not in operations or not isinstance(payload, dict):
            raise PairedReadInvalid('Unsupported read request')
        if not isinstance(subject_id, str) or re.fullmatch(r'[0-9a-f]{32}', subject_id) is None:
            raise PairedReadInvalid('Invalid subject')
        expected = self.allowed_operations[operation] if self.allowed_operations is not None else {'roots': set(), 'capabilities': set(), 'entries': {'root_id', 'path'}, 'preview': {'submission'}, 'jobs': {'limit', 'offset', 'status', 'simulator', 'priority', 'search', 'sort', 'expected_revision'}, 'job_detail': {'job_id'}, 'resources': set()}[operation]
        legacy_contract = self.allowed_operations is None
        if legacy_contract and operation == 'jobs':
            expected.add('mine')
        if (set(payload) - expected if legacy_contract and operation == 'jobs' else set(payload) != expected):
            raise PairedReadInvalid('Invalid read payload fields')
        if legacy_contract and operation == 'entries' and any(not isinstance(payload[key], str) or len(payload[key]) > 2048 for key in expected):
            raise PairedReadInvalid('Invalid directory request')
        if legacy_contract and operation == 'preview' and not isinstance(payload['submission'], dict):
            raise PairedReadInvalid('Invalid preview request')
        encoded = json.dumps(payload, allow_nan=False)
        if len(encoded.encode()) > 4096:
            raise PairedReadInvalid('Read request too large')
        request_id = uuid.uuid4().hex
        deadline = time.monotonic() + self.timeout
        now = time.time()
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM paired_read_requests WHERE expires < ?', (now,))
            presence = db.execute('SELECT certificate,seen FROM paired_read_presence WHERE target=?', (target_id,)).fetchone()
            if presence is None or now - presence[1] >= self.presence_ttl:
                raise PairedReadUnavailable('Paired worker has no recent read poll')
            if db.execute('SELECT COUNT(*) FROM paired_read_requests WHERE target=?', (target_id,)).fetchone()[0] >= 64:
                raise PairedReadUnavailable('Paired worker read queue is full')
            db.execute('INSERT INTO paired_read_requests(id,target,certificate,subject,operation,payload,expires) VALUES(?,?,?,?,?,?,?)',
                       (request_id,target_id,presence[0],subject_id,operation,encoded,now+self.timeout))
        try:
            while time.monotonic() < deadline:
                with self._db() as db:
                    row = db.execute('SELECT result,error FROM paired_read_requests WHERE id=?', (request_id,)).fetchone()
                if row and row[1]:
                    exception = {'denied': PairedReadDenied, 'invalid': PairedReadInvalid}.get(row[1], PairedReadUnavailable)
                    raise exception('Paired worker read ' + row[1])
                if row and row[0] is not None:
                    return json.loads(row[0])
                time.sleep(min(0.05, max(0, deadline-time.monotonic())))
            raise PairedReadUnavailable('Paired worker did not respond before the read deadline')
        finally:
            with self._db() as db:
                db.execute('DELETE FROM paired_read_requests WHERE id=?', (request_id,))

    def poll(self, target_id: str, certificate: str) -> dict | None:
        now = time.time()
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM paired_read_requests WHERE expires < ?', (now,))
            db.execute('INSERT OR REPLACE INTO paired_read_presence VALUES(?,?,?)', (target_id,certificate,now))
            row = db.execute('SELECT id,subject,operation,payload,expires FROM paired_read_requests WHERE target=? AND certificate=? AND lease IS NULL ORDER BY expires LIMIT 1', (target_id,certificate)).fetchone()
            if row is None:
                return None
            lease = secrets.token_urlsafe(32)
            db.execute('UPDATE paired_read_requests SET lease=? WHERE id=?', (lease,row[0]))
        return dict(request_id=row[0],lease_token=lease,target_id=target_id,subject_id=row[1],operation=row[2],payload=json.loads(row[3]),expires_at=row[4])

    def complete(self, target_id: str, certificate: str, request_id: str, lease_token: str, *, result: dict | None = None, error: str | None = None) -> None:
        if (result is None) == (error is None) or (result is not None and not isinstance(result,dict)) or (error is not None and error not in {'denied','unavailable','invalid'}):
            raise PairedReadInvalid('Invalid read completion')
        encoded = None if result is None else json.dumps(result, allow_nan=False)
        if encoded is not None and len(encoded.encode()) > MAX_REPLY_BYTES - 1024:
            raise PairedReadInvalid('Read completion too large')
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT lease FROM paired_read_requests WHERE id=? AND target=? AND certificate=? AND expires>? AND result IS NULL AND error IS NULL', (request_id,target_id,certificate,time.time())).fetchone()
            if row is None or row[0] is None or not secrets.compare_digest(row[0],lease_token):
                raise PermissionError('Read completion is not an active claim')
            db.execute('UPDATE paired_read_requests SET result=?,error=? WHERE id=?', (encoded,error,request_id))
