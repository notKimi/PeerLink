"""Bounded heartbeat documents and durable authenticated peer presence.

The caller authenticates the connection before passing its certificate digest.
Identity binding, revocation, expiry and sequence admission are persisted here.
Receive timestamps come from the receiving peer's clock.
"""

from __future__ import annotations

import json
import math
import re
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

MAX_SEQUENCE = (1 << 63) - 1
MAX_HEARTBEAT_BYTES = 4096


class HeartbeatInvalid(ValueError):
    pass


class HeartbeatDenied(PermissionError):
    pass


class HeartbeatReplay(HeartbeatInvalid):
    pass


def validate_sequence(sequence: int, previous: int = 0) -> int:
    """Validate a bounded sequence and enforce strict progress."""
    if type(sequence) is not int or not 1 <= sequence <= MAX_SEQUENCE:
        raise HeartbeatInvalid("Sequence is outside protocol bounds")
    if sequence <= previous:
        raise HeartbeatReplay("Heartbeat sequence did not advance")
    return sequence


def validate_receipt(payload: bytes, *, target_id: str, sequence: int) -> dict:
    """Validate the classic and standalone heartbeat acknowledgement envelope."""
    validate_sequence(sequence)
    if len(payload) > MAX_HEARTBEAT_BYTES:
        raise HeartbeatInvalid("Heartbeat receipt exceeds protocol size")
    try:
        document = json.loads(payload)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise HeartbeatInvalid("Invalid heartbeat receipt") from exc
    data = document.get("data") if isinstance(document, dict) else None
    if (not isinstance(document, dict) or set(document) != {"ok", "data"}
            or document["ok"] is not True or not isinstance(data, dict)
            or set(data) != {"target_id", "accepted_sequence"}
            or data["target_id"] != target_id or type(data["accepted_sequence"]) is not int
            or data["accepted_sequence"] != sequence):
        raise HeartbeatInvalid("Invalid heartbeat receipt")
    return data


def _fingerprint(value: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-fA-F]{64}", value) is None:
        raise HeartbeatDenied("Invalid authenticated certificate digest")
    return value.lower()


def _timestamp(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise HeartbeatInvalid("Invalid timestamp")
    return float(value)


@dataclass(frozen=True)
class Heartbeat:
    sequence: int
    agent_version: str
    status: dict
    schema: int = 1

    def to_bytes(self) -> bytes:
        if type(self.schema) is not int or self.schema != 1:
            raise HeartbeatInvalid("Unsupported heartbeat schema")
        validate_sequence(self.sequence)
        if not isinstance(self.agent_version, str) or re.fullmatch(r"[A-Za-z0-9.+_-]{1,32}", self.agent_version) is None:
            raise HeartbeatInvalid("Invalid agent version")
        if not isinstance(self.status, dict):
            raise HeartbeatInvalid("Status must be a JSON object")
        try:
            body = json.dumps({"schema": self.schema, "sequence": self.sequence,
                               "agent_version": self.agent_version, "status": self.status},
                              ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        except (ValueError, TypeError, RecursionError) as exc:
            raise HeartbeatInvalid("Invalid JSON status") from exc
        if len(body) > MAX_HEARTBEAT_BYTES:
            raise HeartbeatInvalid("Heartbeat exceeds protocol size")
        return body

    @classmethod
    def from_bytes(cls, body: bytes) -> Heartbeat:
        if len(body) > MAX_HEARTBEAT_BYTES:
            raise HeartbeatInvalid("Heartbeat exceeds protocol size")
        try:
            value = json.loads(body)
            if not isinstance(value, dict) or set(value) != {"schema", "sequence", "agent_version", "status"}:
                raise HeartbeatInvalid("Invalid heartbeat fields")
            heartbeat = cls(**value)
            heartbeat.to_bytes()
            return heartbeat
        except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
            raise HeartbeatInvalid("Invalid heartbeat document") from exc


@dataclass(frozen=True)
class PeerStatus:
    peer_id: str
    sequence: int
    received_at: float | None
    online: bool
    status: dict


class HeartbeatStore:
    def __init__(self, path: Path, *, freshness_seconds: float = 30.0):
        self.path = Path(path)
        self.freshness_seconds = _timestamp(freshness_seconds)
        if self.freshness_seconds <= 0:
            raise HeartbeatInvalid("Freshness must be positive")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS peers (id TEXT PRIMARY KEY, certificate TEXT UNIQUE NOT NULL, expires REAL NOT NULL, active INTEGER NOT NULL, sequence INTEGER NOT NULL DEFAULT 0, received REAL, document BLOB)")

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.path, timeout=15)
        try:
            with db:
                yield db
        finally:
            db.close()

    def register(self, peer_id: str, certificate_sha256: str, *, certificate_not_after: float) -> None:
        """Register a new verified identity. Existing identities require explicit revocation."""
        if not isinstance(peer_id, str) or not 1 <= len(peer_id) <= 128:
            raise HeartbeatInvalid("Invalid peer ID")
        fingerprint = _fingerprint(certificate_sha256)
        expires = _timestamp(certificate_not_after)
        with self._db() as db:
            db.execute("INSERT INTO peers(id,certificate,expires,active) VALUES(?,?,?,1)", (peer_id, fingerprint, expires))

    def revoke(self, peer_id: str) -> None:
        with self._db() as db:
            db.execute("UPDATE peers SET active=0 WHERE id=?", (peer_id,))

    def lookup(self, certificate_sha256: str, *, now: float | None = None) -> str:
        """Return the active peer ID for a transport-authenticated digest."""
        fingerprint = _fingerprint(certificate_sha256)
        checked_at = _timestamp(time.time() if now is None else now)
        with self._db() as db:
            row = db.execute("SELECT id,active,expires FROM peers WHERE certificate=?", (fingerprint,)).fetchone()
        if row is None or not row[1] or row[2] <= checked_at:
            raise HeartbeatDenied("Peer identity is inactive or expired")
        return row[0]

    def record_bytes(self, certificate_sha256: str, body: bytes, *, decoder=Heartbeat.from_bytes, now: float | None = None) -> PeerStatus:
        """Decode through an optional application wire adapter, then admit atomically.

        An adapter may validate a legacy flat schema and return a Heartbeat with
        application fields in status. The same wire size bound applies.
        """
        if len(body) > MAX_HEARTBEAT_BYTES:
            raise HeartbeatInvalid("Heartbeat exceeds protocol size")
        return self.record(certificate_sha256, decoder(body), now=now)

    def record(self, certificate_sha256: str, heartbeat: Heartbeat, *, now: float | None = None) -> PeerStatus:
        fingerprint = _fingerprint(certificate_sha256)
        checked_at = _timestamp(time.time() if now is None else now)
        body = heartbeat.to_bytes()
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT id,expires,active,sequence FROM peers WHERE certificate=?", (fingerprint,)).fetchone()
            if row is None or not row[2] or row[1] <= checked_at:
                raise HeartbeatDenied("Peer identity is inactive or expired")
            validate_sequence(heartbeat.sequence, row[3])
            db.execute("UPDATE peers SET sequence=?,received=?,document=? WHERE id=?", (heartbeat.sequence, checked_at, body, row[0]))
        # Return the admitted document, even if another writer immediately advances.
        return PeerStatus(row[0], heartbeat.sequence, checked_at, True, Heartbeat.from_bytes(body).status)

    def status(self, peer_id: str, *, now: float | None = None) -> PeerStatus:
        checked_at = _timestamp(time.time() if now is None else now)
        with self._db() as db:
            row = db.execute("SELECT sequence,received,document,active,expires FROM peers WHERE id=?", (peer_id,)).fetchone()
        if row is None:
            raise KeyError(peer_id)
        online = bool(row[3] and row[4] > checked_at and row[1] is not None and 0 <= checked_at - row[1] < self.freshness_seconds)
        return PeerStatus(peer_id, row[0], row[1], online, Heartbeat.from_bytes(row[2]).status if row[2] else {})


class HeartbeatSequenceStore:
    """Reserve increasing numbers in a dedicated SQLite file before sending."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS heartbeat_sequence (id INTEGER PRIMARY KEY CHECK(id=1), value INTEGER NOT NULL)")
            db.execute("INSERT OR IGNORE INTO heartbeat_sequence VALUES(1,0)")

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.path, timeout=15)
        try:
            with db:
                yield db
        finally:
            db.close()

    def reserve(self) -> int:
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            value = db.execute("SELECT value FROM heartbeat_sequence WHERE id=1").fetchone()[0]
            if not 0 <= value < MAX_SEQUENCE:
                raise HeartbeatInvalid("Heartbeat sequence exhausted")
            db.execute("UPDATE heartbeat_sequence SET value=? WHERE id=1", (value + 1,))
        return value + 1
