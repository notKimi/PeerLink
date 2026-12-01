"""Bounded binary framing and compatibility negotiation on the worker connection."""
import io
import json
from email.message import Message
from types import SimpleNamespace

import pytest

from peerlink.client import PeerConnection as WorkerReadConnection


def exchange(monkeypatch, body, *, binary=True, marker=True, channel="paired-upload", size=None):
    headers = Message()
    headers["Content-Type"] = "application/vnd.cfdqueue.chunk-v1" if binary else "application/json"
    headers["Content-Length"] = str(len(body) if size is None else size)
    if marker:
        headers["X-CFDQueue-Upload-Protocol"] = "binary-v1"
    stream = io.BytesIO(body)
    response = SimpleNamespace(status=200, headers=headers, read=stream.read)
    sent = []
    connection = SimpleNamespace(request=lambda *args: sent.append(args),
                                 getresponse=lambda: response, close=lambda: None)
    monkeypatch.setattr("http.client.HTTPSConnection", lambda *args, **kwargs: connection)
    worker = WorkerReadConnection.__new__(WorkerReadConnection)
    worker.host, worker.port, worker.context = "controller", 443, None
    worker.binary_uploads = False
    result = worker._exchange(channel, "poll", {"schema": 1}, 192 * 1024)
    return worker, result, sent


def frame(payload=None, raw=b"chunk"):
    message = {"ok": True, "data": {"schema": 1, "request": {
        "operation": "upload_chunk", "payload": payload or {"transfer_id": "t", "file_id": "f", "offset": 0}}}}
    metadata = json.dumps(message).encode()
    return len(metadata).to_bytes(4, "big") + metadata + raw


def test_binary_frame(monkeypatch):
    worker, (data, _), sent = exchange(monkeypatch, frame(raw=b"x" * (4 * 1024 * 1024)))
    assert len(data["request"]["payload"]["data_bytes"]) == 4 * 1024 * 1024
    assert worker.binary_uploads
    assert sent[0][3]["Accept"] == "application/vnd.cfdqueue.chunk-v1"


@pytest.mark.parametrize("marker", [True, False])
def test_json_compatibility(monkeypatch, marker):
    worker, (data, _), _ = exchange(monkeypatch,
        b'{"ok":true,"data":{"schema":1,"request":null}}', binary=False, marker=marker)
    assert data["request"] is None
    assert worker.binary_uploads is marker


@pytest.mark.parametrize("body", [b"", b"\x00\x00", (16385).to_bytes(4, "big"),
    frame(raw=b""), frame(raw=b"x" * (4 * 1024 * 1024 + 1)),
    frame(payload={"data_base64": "eA=="})], ids=["empty", "short", "metadata-limit", "empty-chunk", "chunk-limit", "base64"])
def test_invalid_frames(monkeypatch, body):
    with pytest.raises(ValueError):
        exchange(monkeypatch, body)


def test_binary_forbidden_on_read_channel(monkeypatch):
    with pytest.raises(ValueError):
        exchange(monkeypatch, frame(), channel="paired-read")


def test_json_limit_preserved(monkeypatch):
    with pytest.raises(OSError):
        exchange(monkeypatch, b"x" * (192 * 1024 + 1), binary=False)


def test_truncated_binary_chunk(monkeypatch):
    body = frame()
    with pytest.raises(ValueError, match="Truncated upload chunk"):
        exchange(monkeypatch, body[:-1], size=len(body))


def test_binary_requires_protocol_marker(monkeypatch):
    with pytest.raises(ValueError, match="framing"):
        exchange(monkeypatch, frame(), marker=False)
