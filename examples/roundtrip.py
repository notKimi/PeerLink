"""Exercise two processes over a mutually authenticated HTTPS link on loopback."""
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
from threading import Thread
import time
from uuid import uuid4

import uvicorn

from demo_identity import identities
from peerlink.client import PeerConnection
from peerlink.files import FileReceiver
from peerlink.heartbeat import Heartbeat, HeartbeatSequenceStore, HeartbeatStore
from peerlink.paired_read_transport import PairedReadTransport
from peerlink.paired_upload_transport import PairedUploadTransport
from peerlink.server import create_app


def connection(directory, url, identity):
    return PeerConnection(url, "worker", ca_file=directory / "ca.crt",
                          cert_file=directory / (identity + ".crt"), key_file=directory / (identity + ".key"))


def worker(directory, url, subject, stop):
    peer = connection(directory, url, "worker")
    sequence = HeartbeatSequenceStore(directory / "sequence.db")
    receiver = FileReceiver(directory / "partial", {"inbox": directory / "inbox"}, {subject: {"inbox"}})

    def handle_message(sender, operation, payload):
        if sender != subject or operation != "echo":
            raise PermissionError()
        return {"reply": payload["text"]}

    next_heartbeat = 0
    while not stop.is_set():
        if time.monotonic() >= next_heartbeat:
            document = Heartbeat(sequence.reserve(), "1.0", {"state": "ready"})
            peer.heartbeat(json.loads(document.to_bytes()))
            next_heartbeat = time.monotonic() + 3
        peer.serve_once("paired-read", handle_message)
        peer.serve_once("paired-upload", receiver.handle_data)
        stop.wait(.03)


def _listener():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    return sock


def run(directory, caddy):
    subject = uuid4().hex
    (directory / "inbox").mkdir()
    cert, expiry = identities(directory)
    peers = HeartbeatStore(directory / "peers.db", freshness_seconds=30)
    peers.register("worker", cert, certificate_not_after=expiry)
    messages = PairedReadTransport(directory / "messages.db", allowed_operations={"echo": {"text"}}, timeout=25)
    files = PairedUploadTransport(directory / "files.db", timeout=25)

    def heartbeat(fingerprint, document):
        accepted = peers.record(fingerprint, Heartbeat.from_bytes(json.dumps(document).encode()))
        return {"target_id": accepted.peer_id, "accepted_sequence": accepted.sequence}

    secret = secrets.token_urlsafe(32)
    app = create_app(proxy_secret=secret, identify=peers.lookup, heartbeat=heartbeat,
                     messages=messages, files=files, subject_allowed=lambda sender: sender == subject)
    with _listener() as backend:
        address = backend.getsockname()[1]
        with _listener() as frontend:
            port = frontend.getsockname()[1]
        config = uvicorn.Config(app, log_level="warning", proxy_headers=False)
        server = uvicorn.Server(config)
        thread = Thread(target=server.run, kwargs={"sockets": [backend]}, daemon=True)
        thread.start()
        url = f"https://localhost:{port}"
        env = {**os.environ, "PEERLINK_PORT": str(port), "PEERLINK_BACKEND_PORT": str(address),
               "PEERLINK_PROXY_SECRET": secret, "XDG_DATA_HOME": str(directory), "XDG_CONFIG_HOME": str(directory)}
        ctx = multiprocessing.get_context("spawn")
        stop = ctx.Event()
        client = ctx.Process(target=worker, args=(directory, url, subject, stop))
        try:
            with subprocess.Popen([caddy, "run", "--adapter", "caddyfile", "--config",
                                   str(Path(__file__).with_name("Caddyfile").resolve())],
                                  cwd=directory, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proxy:
                try:
                    deadline = time.monotonic() + 20
                    while True:
                        if proxy.poll() is not None or time.monotonic() >= deadline:
                            raise RuntimeError("The demonstration TLS proxy failed to start")
                        try:
                            with socket.create_connection(("127.0.0.1", port), .1):
                                break
                        except OSError:
                            time.sleep(.1)
                    client.start()
                    deadline = time.monotonic() + 30
                    while not (messages.available("worker") and files.available("worker")):
                        if client.exitcode is not None or time.monotonic() >= deadline:
                            raise RuntimeError("Worker failed to check in")
                        time.sleep(.1)
                    status = peers.status("worker")
                    assert status.online and status.status == {"state": "ready"}
                    print("Heartbeat accepted. Worker status is ready.", flush=True)
                    probe = {"schema": 1, "sequence": 1, "agent_version": "1.0", "status": {}}
                    for identity, expected in (("worker", "409"), ("unregistered", "401")):
                        try:
                            connection(directory, url, identity).heartbeat(probe)
                        except OSError as error:
                            if expected not in str(error):
                                raise
                        else:
                            raise AssertionError("Unexpected heartbeat acceptance")
                    assert messages.request("worker", subject, "echo", {"text": "hello"}) == {"reply": "hello"}
                    print("Message and reply delivered.", flush=True)
                    transfer = str(uuid4())
                    content = os.urandom(300 * 1024)
                    digest = hashlib.sha256(content).hexdigest()

                    def upload(operation, **payload):
                        return files.request("worker", subject, "upload_" + operation, payload)

                    assert upload("capabilities")["binary_chunks"]
                    assert files.chunk_limit("worker") >= 256 * 1024
                    upload("create", transfer_id=transfer, destination_root_id="inbox",
                           destination_relative_directory="", files=[
                               {"relative_path": "sample.bin", "size_bytes": len(content), "sha256": digest}])
                    upload("chunk", transfer_id=transfer, file_id="0", offset=0, data=content[:256 * 1024])
                    offset = upload("offset", transfer_id=transfer, file_id="0")["offset"]
                    assert offset == 256 * 1024
                    upload("chunk", transfer_id=transfer, file_id="0", offset=offset, data=content[offset:])
                    upload("finalize", transfer_id=transfer)
                    upload("promote", transfer_id=transfer)
                    assert hashlib.sha256((directory / "inbox" / transfer / "sample.bin").read_bytes()).hexdigest() == digest
                    print("300 KiB file resumed and verified at the receiver.", flush=True)
                finally:
                    stop.set()
                    if client.pid is not None:
                        client.join(10)
                        if client.is_alive():
                            client.terminate()
                            client.join()
                    proxy.terminate()
        finally:
            server.should_exit = True
            thread.join(10)


if __name__ == "__main__":
    executable = os.environ.get("PEERLINK_CADDY") or shutil.which("caddy")
    if not executable:
        raise SystemExit("Install Caddy 2 or set PEERLINK_CADDY to its executable")
    with tempfile.TemporaryDirectory(prefix="peerlink-") as temporary:
        run(Path(temporary), executable)
