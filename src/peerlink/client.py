"""Outbound peer connection using the provisioned CA and client certificate."""
from __future__ import annotations

import http.client
import json
import math
import re
import ssl
import time
from urllib.parse import urlsplit

from .heartbeat import MAX_HEARTBEAT_BYTES, validate_receipt
from .paired_read_transport import MAX_REPLY_BYTES, MAX_READ_TIMEOUT_SECONDS, READ_BUDGET_HEADER
from .paired_upload_transport import MAX_BINARY_CHUNK_BYTES


class PeerConnection:
    def __init__(self, url, target_id, *, ca_file, cert_file, key_file):
        origin = urlsplit(url)
        if (origin.scheme != "https" or not origin.hostname or origin.username is not None
                or origin.password is not None or origin.path not in ("", "/") or origin.query or origin.fragment):
            raise ValueError("Use an HTTPS origin")
        self.host, self.port = origin.hostname, origin.port or 443
        self.target_id = target_id
        self.binary_uploads = False
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.load_verify_locations(cafile=str(ca_file))
        self.context.load_cert_chain(cert_file, key_file)

    def heartbeat(self, document):
        """Send a standalone or adapter-specific heartbeat and verify its receipt."""
        payload = json.dumps(document, allow_nan=False, separators=(",", ":")).encode()
        if len(payload) > 4096 or type(document.get("sequence")) is not int:
            raise ValueError("Invalid heartbeat")
        connection = http.client.HTTPSConnection(self.host, self.port, context=self.context, timeout=5)
        try:
            connection.request("POST", "/api/control/v1/heartbeat", payload, {"Content-Type": "application/json"})
            response = connection.getresponse()
            if response.status != 200:
                raise OSError(f"Heartbeat rejected (HTTP {response.status})")
            body = response.read(MAX_HEARTBEAT_BYTES + 1)
            return validate_receipt(body, target_id=self.target_id, sequence=document["sequence"])
        finally:
            connection.close()

    def serve_once(self, channel, handler):
        """Poll once. handler(subject_id, operation, payload) returns a result dictionary."""
        if channel not in {"paired-read", "paired-upload"}:
            raise ValueError("Unknown mailbox")
        started = time.monotonic()
        data, budgets = self._exchange(channel, "poll", {"schema": 1}, 192 * 1024)
        if (set(data) != {"schema", "request"} or type(data["schema"]) is not int or data["schema"] != 1):
            raise ValueError("Invalid poll response")
        job = data["request"]
        if job is None:
            return False
        fields = {"target_id", "subject_id", "request_id", "lease_token", "operation", "payload", "expires_at"}
        if (not isinstance(job, dict) or set(job) != fields or job["target_id"] != self.target_id
                or any(not isinstance(job[k], str) for k in ("subject_id", "request_id", "lease_token", "operation"))
                or not re.fullmatch("[0-9a-f]{32}", job["subject_id"]) or not re.fullmatch("[0-9a-f]{32}", job["request_id"])
                or not re.fullmatch("[a-zA-Z0-9_-]{43}", job["lease_token"]) or not isinstance(job["payload"], dict)
                or type(job["expires_at"]) not in (int, float) or not math.isfinite(job["expires_at"])):
            raise ValueError("Invalid peer request")
        if len(budgets) != 1 or not re.fullmatch("[0-9]{1,5}", budgets[0]) or int(budgets[0]) > 30000:
            raise ValueError("Invalid request time budget")
        deadline = started + int(budgets[0]) / 1000
        if time.monotonic() >= deadline:
            return False
        reply = {"schema": 1, "request_id": job["request_id"], "lease_token": job["lease_token"]}
        try:
            reply["result"] = handler(job["subject_id"], job["operation"], job["payload"])
            if not isinstance(reply["result"], dict):
                raise TypeError("Expected a dictionary from the handler")
        except PermissionError:
            reply["error"] = "denied"
        except ValueError:
            reply["error"] = "invalid"
        if time.monotonic() >= deadline:
            return False
        receipt, _ = self._exchange(channel, "complete", reply, 16384)
        if set(receipt) != {"accepted"} or receipt["accepted"] is not True:
            raise ValueError("Invalid completion receipt")
        return True


    def poll_read(self):
        # Starting the budget before the round trip counts time spent in transit.
        started = time.monotonic()
        data, budgets = self._exchange("paired-read", "poll", {"schema": 1}, 16384)
        if not budgets:
            return data, None
        if (len(budgets) != 1 or not re.fullmatch(r"0|[1-9][0-9]{0,4}", budgets[0])
                or int(budgets[0]) > MAX_READ_TIMEOUT_SECONDS * 1000):
            raise ValueError("Invalid controller folder-read time budget")
        return data, started + int(budgets[0]) / 1000

    def post(self, action, payload):
        data, _ = self._exchange("paired-read", action, payload, 16384)
        return data

    def post_dispatch(self, action, payload):
        data, _ = self._exchange("paired-dispatch", action, payload, MAX_REPLY_BYTES)
        return data

    def _exchange(self, channel, action, payload, reply_limit):
        if channel not in {"paired-read", "paired-upload", "paired-dispatch"} or action not in {"poll", "complete"}:
            raise ValueError("Unsupported worker operation")
        data = json.dumps(payload, ensure_ascii=channel != "paired-upload", allow_nan=False, separators=(",", ":")).encode()
        if len(data) > MAX_REPLY_BYTES:
            raise ValueError("Worker message exceeds the transport limit")
        connection = http.client.HTTPSConnection(self.host, self.port, context=self.context, timeout=5)
        try:
            upload_poll = channel == "paired-upload" and action == "poll"
            connection.request("POST", f"/api/control/v1/{channel}/{action}", data,
                               {"Content-Type": "application/json", "Accept":
                                "application/vnd.cfdqueue.chunk-v1" if upload_poll else "application/json"})
            response = connection.getresponse()
            if response.status != 200:
                raise OSError("Controller did not accept the worker exchange")
            binary = response.headers.get("Content-Type", "").split(";", 1)[0].strip() == "application/vnd.cfdqueue.chunk-v1"
            if binary:
                if not upload_poll:
                    raise ValueError("Unexpected binary worker response")
                sizes = response.headers.get_all("Content-Length", [])
                if (len(sizes) != 1 or not re.fullmatch(r"[1-9][0-9]{0,7}", sizes[0])
                        or response.headers.get("Transfer-Encoding") is not None
                        or response.headers.get("X-CFDQueue-Upload-Protocol") != "binary-v1"):
                    raise ValueError("Invalid binary upload framing")
                frame_size = int(sizes[0])
                if not 4 < frame_size <= 4 + 16384 + MAX_BINARY_CHUNK_BYTES:
                    raise ValueError("Upload frame exceeds limit")
                prefix = response.read(4)
                if len(prefix) != 4:
                    raise ValueError("Truncated upload frame")
                length = int.from_bytes(prefix, "big")
                if not 0 < length <= 16384:
                    raise ValueError("Upload metadata exceeds limit")
                metadata = response.read(length)
                if len(metadata) != length:
                    raise ValueError("Truncated upload metadata")
                message = json.loads(metadata.decode("utf-8"))
                chunk_size = frame_size - 4 - length
                if not 0 < chunk_size <= MAX_BINARY_CHUNK_BYTES:
                    raise ValueError("Upload chunk exceeds limit")
                chunk = response.read(chunk_size)
                if len(chunk) != chunk_size:
                    raise ValueError("Truncated upload chunk")
                envelope = message.get("data") if isinstance(message, dict) else None
                job = envelope.get("request") if isinstance(envelope, dict) else None
                if (not isinstance(job, dict) or job.get("operation") != "upload_chunk"
                        or not isinstance(job.get("payload"), dict)
                        or set(job["payload"]) != {"transfer_id", "file_id", "offset"}):
                    raise ValueError("Invalid binary upload metadata")
                job["payload"]["data_bytes"] = chunk
            else:
                body = response.read(reply_limit + 1)
                if len(body) > reply_limit:
                    raise OSError("Controller did not accept the worker exchange")
                message = json.loads(body)
            if (not isinstance(message, dict) or message.get("ok") is not True
                    or not isinstance(message.get("data"), dict)):
                raise ValueError("Invalid worker receipt")
            if upload_poll:
                self.binary_uploads = response.headers.get("X-CFDQueue-Upload-Protocol") == "binary-v1"
            return message["data"], response.headers.get_all(READ_BUDGET_HEADER, [])
        finally:
            connection.close()
