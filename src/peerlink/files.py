"""Durable receiving side for authorized resumable file transfers.

Derived from the paired upload workflow. State and destination directories must
be private to the host process. Each transfer publishes its own UUID directory.
"""
from __future__ import annotations

from contextlib import contextmanager
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat
import shutil
import tempfile
from uuid import UUID


def _relative(value, *, empty=False):
    if not isinstance(value, str) or (not value and not empty):
        raise ValueError("Expected a relative path")
    if not value and empty:
        return ""
    parts = value.split("/")
    if (len(value) > 2048 or len(parts) > 64 or any(
        part in {"", ".", ".."} or part.endswith((" ", "."))
        or re.search(r'[\\:<>"|?*\x00-\x1f]', part)
        or part.split(".")[0].upper() in {"CON", "PRN", "AUX", "NUL", *(
            f"{prefix}{number}" for prefix in ("COM", "LPT") for number in range(1, 10))}
        for part in parts
    )):
        raise ValueError("Unsafe relative path")
    return str(PurePosixPath(value))


def _safe_directory(root, relative):
    current = root
    for part in [None, *PurePosixPath(relative).parts]:
        if part is not None:
            current = current / part
        info = current.lstat()
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & 1024):
            raise ValueError("Destination must be an ordinary directory")
    return current


def _safe_ancestors(path):
    for parent in [*reversed(path.parents), path]:
        _safe_directory(parent, "")


def _make_directories(root, relative):
    current = _safe_directory(root, "")
    for part in PurePosixPath(relative).parts:
        candidate = current / part
        try:
            candidate.mkdir()
        except FileExistsError:
            pass
        current = _safe_directory(current, part)
    return current


class FileReceiver:
    """Host-owned roots and subject grants are checked on every operation.

    The authenticated transport supplies subject. The caller must protect the
    state and receiving roots against changes by other local users.
    """

    def __init__(self, state_dir, roots, grants, *, max_total_bytes=1024**3,
                 max_chunk_bytes=4 * 1024**2, max_sessions=1000):
        self.state_dir = Path(state_dir).absolute()
        self.roots = {key: Path(path).absolute() for key, path in roots.items()}
        for path in self.roots.values():
            _safe_ancestors(path)
            if path == self.state_dir or path in self.state_dir.parents or self.state_dir in path.parents:
                raise ValueError("State and receiving roots must be separate")
        _make_directories(Path(self.state_dir.anchor), self.state_dir.relative_to(self.state_dir.anchor))
        self.grants = grants
        if type(max_total_bytes) is not int or not 0 < max_total_bytes < 2**63:
            raise ValueError("Invalid transfer size limit")
        if type(max_chunk_bytes) is not int or not 0 < max_chunk_bytes <= 4 * 1024**2:
            raise ValueError("Invalid chunk size limit")
        self.max_total_bytes = max_total_bytes
        self.max_chunk_bytes = max_chunk_bytes
        if type(max_sessions) is not int or not 1 <= max_sessions <= 10000:
            raise ValueError("Invalid session limit")
        self.max_sessions = max_sessions
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS transfers (id TEXT PRIMARY KEY, subject TEXT, root TEXT, declaration TEXT, state TEXT)")

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.state_dir / "transfers.db", timeout=30)
        try:
            db.execute("PRAGMA synchronous=FULL")
            with db:
                yield db
        finally:
            db.close()

    def _authorize(self, subject, root):
        if root not in self.roots or root not in self.grants.get(subject, ()):
            raise PermissionError("Transfer access denied")

    def handle(self, subject, operation, payload):
        """Return the paired mailbox result envelope, including byte chunks."""
        try:
            return {"ok": True, "data": self.handle_data(subject, operation, payload)}
        except (ValueError, KeyError, TypeError, OSError):
            return {"ok": False, "error": "denied"}

    def handle_data(self, subject, operation, payload):
        """Return data for a transport handler, raising on a rejected request."""
        try:
            if not isinstance(payload, dict) or not isinstance(subject, str) or not isinstance(operation, str):
                raise ValueError("Invalid transfer request")
            return self._handle(subject, operation, payload)
        except PermissionError:
            raise
        except (KeyError, TypeError, AttributeError, OSError, sqlite3.Error) as exc:
            raise ValueError("Transfer request could not be completed") from exc

    def cleanup(self, transfer_id):
        """Host-only removal of terminal staging and receipts, releasing quota.

        Removing a receipt ends retry/idempotency guarantees for its UUID.
        The caller should preserve audit records before invoking this method.
        """
        if not isinstance(transfer_id, str) or str(UUID(transfer_id)) != transfer_id:
            raise ValueError("Invalid transfer ID")
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT state FROM transfers WHERE id=?", (transfer_id,)).fetchone()
            if row is None:
                return
            if row[0] not in {"cancelled", "promoted"}:
                raise ValueError("Only terminal transfers can be cleaned up")
            _safe_ancestors(self.state_dir)
            directory = self.state_dir / transfer_id
            if directory.exists():
                _safe_directory(self.state_dir, transfer_id)
                shutil.rmtree(directory)
            db.execute("DELETE FROM transfers WHERE id=?", (transfer_id,))

    def _handle(self, subject, operation, payload):
        _safe_ancestors(self.state_dir)
        allowed = sorted(set(self.grants.get(subject, ())).intersection(self.roots))
        if not allowed:
            raise PermissionError("Transfer access denied")
        if operation == "upload_capabilities":
            return {"protocol_version": 1, "allowed_root_ids": allowed, "binary_chunks": True,
                    "max_chunk_bytes": self.max_chunk_bytes, "max_declaration_bytes": 65536,
                    "max_file_count": 1000, "max_file_bytes": self.max_total_bytes,
                    "max_session_bytes": self.max_total_bytes}
        if operation == "upload_list":
            limit = payload.get("limit", 50)
            if type(limit) is not int or not 1 <= limit <= 100:
                raise ValueError("Invalid list limit")
            with self._db() as db:
                rows = db.execute("SELECT id,root,state FROM transfers WHERE subject=? ORDER BY rowid DESC LIMIT ?",
                                  (subject, self.max_sessions)).fetchall()
            return {"sessions": [{"transfer_id": identity, "session_id": identity,
                                   "destination_root_id": root, "status": state}
                                  for identity, root, state in rows if root in allowed][:limit]}
        transfer = payload["transfer_id"]
        if type(transfer) is not str or str(UUID(transfer)) != transfer:
            raise ValueError("Invalid transfer ID")
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT subject,root,declaration,state FROM transfers WHERE id=?", (transfer,)).fetchone()
            if operation == "upload_create":
                root = payload["destination_root_id"]
                self._authorize(subject, root)
                relative = _relative(payload["destination_relative_directory"], empty=True)
                _safe_directory(self.roots[root], relative)
                files = payload["files"]
                if not isinstance(files, list) or not 1 <= len(files) <= 1000:
                    raise ValueError("Invalid manifest")
                if len(json.dumps(payload).encode()) > 65536:
                    raise ValueError("Manifest too large")
                paths = set()
                for item in files:
                    path = _relative(item["relative_path"])
                    if path.casefold() in paths or any(
                            path.casefold().startswith(old + "/") or old.startswith(path.casefold() + "/")
                            for old in paths):
                        raise ValueError("Conflicting paths")
                    paths.add(path.casefold())
                    if (type(item["size_bytes"]) is not int or item["size_bytes"] < 0
                            or not isinstance(item["sha256"], str)
                            or not re.fullmatch("[0-9a-f]{64}", item["sha256"])):
                        raise ValueError("Invalid file declaration")
                if sum(item["size_bytes"] for item in files) > self.max_total_bytes:
                    raise ValueError("Transfer exceeds size limit")
                declaration = json.dumps({"destination_relative_directory": relative, "files": files}, sort_keys=True)
                if row:
                    if row[:3] != (subject, root, declaration):
                        raise ValueError("Transfer ID already used")
                else:
                    existing = db.execute("SELECT declaration FROM transfers").fetchall()
                    occupied = sum(sum(item["size_bytes"] for item in json.loads(record[0])["files"])
                                   for record in existing)
                    requested = sum(item["size_bytes"] for item in files)
                    if len(existing) >= self.max_sessions or occupied + requested > self.max_total_bytes:
                        raise ValueError("Receiver storage limit reached")
                    directory = self.state_dir / transfer
                    _make_directories(self.state_dir, transfer)
                    for index in range(len(files)):
                        (directory / str(index)).touch(exist_ok=True)
                    db.execute("INSERT INTO transfers VALUES (?,?,?,?,?)", (transfer, subject, root, declaration, "uploading"))
                    row = (subject, root, declaration, "uploading")
            if not row or row[0] != subject:
                raise PermissionError("Transfer access denied")
            _, root, declaration, state = row
            self._authorize(subject, root)
            manifest = json.loads(declaration)
            directory = self.state_dir / transfer
            _safe_directory(self.state_dir, transfer)
            files = manifest["files"]
            if operation in {"upload_offset", "upload_chunk"}:
                index = int(payload["file_id"])
                if str(index) != str(payload["file_id"]) or not 0 <= index < len(files):
                    raise ValueError("Invalid file ID")
                part = directory / str(index)
                offset = part.stat().st_size
                if operation == "upload_chunk":
                    if state != "uploading":
                        raise ValueError("Transfer is closed")
                    data = payload.get("data_bytes")
                    if data is None:
                        data = base64.b64decode(payload["data_base64"], validate=True)
                    position = payload["offset"]
                    if (type(data) is not bytes or not 0 < len(data) <= self.max_chunk_bytes
                            or type(position) is not int or position < 0 or position > offset
                            or position + len(data) > files[index]["size_bytes"]):
                        raise ValueError("Invalid chunk")
                    with part.open("r+b") as stream:
                        stream.seek(position)
                        if position < offset:
                            if stream.read(len(data)) != data:
                                raise ValueError("Retry chunk differs")
                        else:
                            stream.write(data)
                            stream.flush()
                            os.fsync(stream.fileno())
                    offset = part.stat().st_size
                return {"file_id": str(index), "offset": offset, "received_bytes": offset,
                        "size_bytes": files[index]["size_bytes"]}
            if operation == "upload_finalize":
                if state not in {"uploading", "ready"}:
                    raise ValueError("Transfer is closed")
                for index, item in enumerate(files):
                    part = directory / str(index)
                    with part.open("rb") as stream:
                        digest = hashlib.file_digest(stream, "sha256").hexdigest()
                    if part.stat().st_size != item["size_bytes"] or digest != item["sha256"]:
                        raise ValueError("File verification failed")
                state = "ready"
            elif operation == "upload_promote":
                if state not in {"ready", "promoted"}:
                    raise ValueError("Transfer is not verified")
                parent = _safe_directory(self.roots[root], manifest["destination_relative_directory"])
                destination = parent / transfer
                # The private state directory journals ownership before copying.
                marker = directory / "destination"
                if not marker.exists():
                    destination.mkdir()
                    marker.write_text(str(destination), encoding="utf8")
                if marker.read_text(encoding="utf8") != str(destination):
                    raise ValueError("Destination changed")
                _safe_directory(parent, transfer)
                for index, item in enumerate(files):
                    output = destination / item["relative_path"]
                    relative_parent = str(PurePosixPath(item["relative_path"]).parent)
                    _make_directories(destination, "" if relative_parent == "." else relative_parent)
                    if output.exists():
                        info = output.lstat()
                        if (not stat.S_ISREG(info.st_mode) or output.is_symlink()
                                or getattr(info, "st_file_attributes", 0) & 1024):
                            raise ValueError("Destination conflict")
                        with output.open("rb") as stream:
                            if hashlib.file_digest(stream, "sha256").hexdigest() != item["sha256"]:
                                raise ValueError("Destination conflict")
                        continue
                    descriptor, temporary_name = tempfile.mkstemp(prefix=".peerlink-", dir=output.parent)
                    temporary = Path(temporary_name)
                    try:
                        with os.fdopen(descriptor, "wb") as target, (directory / str(index)).open("rb") as source:
                            shutil.copyfileobj(source, target)
                            target.flush()
                            os.fsync(target.fileno())
                        os.link(temporary, output)
                    finally:
                        temporary.unlink(missing_ok=True)
                state = "promoted"
            elif operation == "upload_cancel":
                if state == "promoted":
                    raise ValueError("Transfer is published")
                state = "cancelled"
            elif operation not in {"upload_create", "upload_status"}:
                raise ValueError("Unsupported upload operation")
            db.execute("UPDATE transfers SET state=? WHERE id=?", (state, transfer))
            return {"transfer_id": transfer, "session_id": transfer, "status": state, "destination_root_id": root,
                    "destination_relative_directory": manifest["destination_relative_directory"],
                    "published_relative_directory": str(PurePosixPath(manifest["destination_relative_directory"]) / transfer) if state == "promoted" else None,
                    "files": [{**item, "file_id": str(index), "offset": (directory / str(index)).stat().st_size}
                              for index, item in enumerate(files)]}
