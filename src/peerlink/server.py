"""Controller endpoints behind a mutually authenticated reverse proxy."""
from __future__ import annotations

import hmac
import json
import re
import time
import uuid
from ipaddress import ip_address

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from .heartbeat import HeartbeatReplay
from .paired_read_transport import MAX_REPLY_BYTES, READ_BUDGET_HEADER, PairedReadUnavailable
from .paired_upload_transport import BINARY_MEDIA_TYPE, PROTOCOL_HEADER, transfer_json


def _error(code, name):
    headers = {"X-Request-ID": uuid.uuid4().hex} if code == 401 else None
    return JSONResponse({"ok": False, "error": name}, status_code=code, headers=headers)


def create_app(*, proxy_secret, identify, heartbeat, messages, files, subject_allowed, dispatch=None,
               allow_legacy_proxy_secret=False):
    """identify(fingerprint) returns the enrolled target ID or raises PermissionError.
    heartbeat(fingerprint, document) returns receipt data. Both callbacks run in threads.
    The caller supplies the current subject grant check for pending file transfers.
    Optional dispatch supplies durable poll/complete methods and owns execution
    policy and receipts. Its poll receives the current subject grant callback.
    Existing integrations may opt into their original nonempty ASCII proxy secret.
    """
    minimum_secret_length = 1 if allow_legacy_proxy_secret else 32
    if not isinstance(proxy_secret, str) or not proxy_secret.isascii() or len(proxy_secret) < minimum_secret_length:
        raise ValueError("Use an ASCII proxy secret of at least 32 characters")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.post("/api/control/v1/{endpoint:path}")
    async def exchange(endpoint: str, request: Request):
        pulse = endpoint == "heartbeat"
        channel, _, action = endpoint.partition("/")
        channels = {"paired-read": messages, "paired-upload": files, "paired-dispatch": dispatch}
        if not pulse and (channels.get(channel) is None or action not in {"poll", "complete"}):
            return _error(404, "unknown_endpoint")
        try:
            local = request.client is not None and ip_address(request.client.host).is_loopback
        except ValueError:
            local = False
        header = request.headers.getlist("x-cfd-worker-proxy")
        fingerprint = request.headers.getlist("x-cfd-worker-certificate")
        if (not local or len(header) != 1 or not header[0].isascii()
                or not hmac.compare_digest(header[0], proxy_secret)
                or len(fingerprint) != 1 or not re.fullmatch("[0-9a-fA-F]{64}", fingerprint[0])):
            return _error(401, "worker_authentication_failed")
        certificate = fingerprint[0].lower()
        try:
            target = await run_in_threadpool(identify, certificate)
        except PermissionError:
            return _error(401, "worker_authentication_failed")
        if not target:
            return _error(401, "worker_authentication_failed")

        limit = 16384 if channel == "paired-dispatch" else MAX_REPLY_BYTES if action == "complete" else 4096
        sizes = request.headers.getlist("content-length")
        if (len(sizes) != 1 or not re.fullmatch("[0-9]{1,8}", sizes[0]) or int(sizes[0]) > limit):
            return _error(413, "invalid_request")
        if request.headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json":
            return _error(415, "invalid_request")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > limit:
                return _error(413, "invalid_request")
            body.extend(chunk)
        try:
            document = json.loads(body)
            if not isinstance(document, dict) or type(document.get("schema")) != int or document["schema"] != 1:
                raise ValueError()
            if pulse:
                receipt = await run_in_threadpool(heartbeat, certificate, document)
                return {"ok": True, "data": receipt}

            upload = channel == "paired-upload"
            dispatching = channel == "paired-dispatch"
            mailbox = channels[channel]
            if action == "complete":
                fields = {"schema", "request_id", "lease_token"}
                if dispatching:
                    fields.add("subject_id")
                if set(document) not in (fields | {"result"}, fields | {"error"}):
                    raise ValueError()
                if any(not isinstance(document[name], str) for name in ("request_id", "lease_token")):
                    raise ValueError()
                identity = (document["subject_id"],) if dispatching else ()
                await run_in_threadpool(mailbox.complete, target, certificate,
                                        document["request_id"], document["lease_token"], *identity,
                                        result=document.get("result"), error=document.get("error"))
                return {"ok": True, "data": {"accepted": True}}
            if set(document) != {"schema"}:
                raise ValueError()
            headers = {}
            options = {}
            if dispatching:
                work = await run_in_threadpool(mailbox.poll, target, certificate, subject_allowed=subject_allowed)
                return {"ok": True, "data": {"schema": 1, "request": work}}
            if upload:
                accepts = request.headers.get("accept", "").split(",")
                options = dict(subject_allowed=subject_allowed, binary_chunks=BINARY_MEDIA_TYPE in map(str.strip, accepts))
                headers[PROTOCOL_HEADER] = "binary-v1"
            work = await run_in_threadpool(mailbox.poll, target, certificate, **options)
            envelope = {"ok": True, "data": {"schema": 1, "request": work}}
            if work is not None:
                remaining = max(0, min(30, work["expires_at"] - time.time()))
                headers[READ_BUDGET_HEADER] = str(int(1000 * remaining))
                raw = work.pop("_chunk", None)
                if raw is not None:
                    meta = transfer_json(envelope).encode()
                    return Response(len(meta).to_bytes(4, "big") + meta + raw, headers=headers, media_type=BINARY_MEDIA_TYPE)
            return JSONResponse(envelope, headers=headers)
        except HeartbeatReplay:
            return _error(409, "heartbeat_replayed")
        except PermissionError:
            claim_error = "dispatch_claim_rejected" if channel == "paired-dispatch" else "read_claim_rejected"
            return _error(401 if pulse else 409, "worker_authentication_failed" if pulse else claim_error)
        except (ValueError, TypeError, RecursionError):
            return _error(422, "invalid_heartbeat" if pulse else "invalid_request")
        except PairedReadUnavailable:
            return _error(503, "temporarily_unavailable")
    return app
