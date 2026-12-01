# CFD PeerLink

PeerLink lets an application talk to a machine that connects back to it. The worker sends a heartbeat with its status, polls for messages and file transfers, and returns replies over mutually authenticated HTTPS. The controller can tell when a worker goes quiet and can resume an interrupted upload from the worker's recorded offset.

PeerLink grew out of CFD Queue Manager's paired-worker protocol. It runs independently as a Python library. Applications supply their own message handlers, access grants and, if needed, job execution.

## Try two peers on one computer

Use Python 3.11 or later and Caddy with the file trust-pool module. The example has been exercised with Caddy 2.11.4. From a checkout, with your Python environment activated, run

```sh
python -m pip install ".[server,test]"
python examples/roundtrip.py
```

Put the Caddy executable on your PATH or set `PEERLINK_CADDY` to its full path. The example creates a temporary CA, enrolls a worker, and starts the controller and worker in separate processes on loopback. It checks the worker's status, rejects a replay and an unenrolled certificate, sends an echo request, then transfers a 300 KiB file in two chunks and checks the received SHA-256. It removes its temporary identities and data on exit. [Runnable example](examples/roundtrip.py)

Run the unit tests with `python -m pytest`. To install the library from the published source tag in another project, use

```sh
python -m pip install "cfd-peerlink @ git+https://github.com/notKimi/cfd-peerlink.git@v0.1.0"
```

## What travels over the link

| Channel | Direction | How delivery works |
| --- | --- | --- |
| Heartbeat and status | Worker to controller | Each heartbeat carries a durable, increasing sequence number. The controller identifies the worker by its enrolled certificate, records its own receive time, and acknowledges that exact sequence. |
| Application messages | Controller request, worker reply | The controller queues a named operation and JSON payload. The authenticated worker claims it and replies before the deadline. The claim is bound to the peer, certificate and lease token. |
| Files | Controller to receiving worker | The sender declares relative paths, sizes and SHA-256 digests, sends chunks and asks for the saved offset after an interruption. The receiver verifies every file before publishing it. |
| Application dispatch | Controller request, worker receipt | An optional application-provided dispatch store supplies durable poll and completion operations. The application owns its receipt history and decides how to act on a message. |

### Heartbeat and presence

`HeartbeatSequenceStore.reserve()` allocates the next number before transmission. The worker sends `{"schema":1,"sequence":1,"agent_version":"1.0","status":{"state":"ready"}}` through `PeerConnection.heartbeat()`. The controller uses `HeartbeatStore.register()` to bind a peer ID to the SHA-256 fingerprint and expiry of its certificate. Its `status(peer_id)` reports the most recent accepted sequence, receive time, status object and online flag. Freshness defaults to 30 seconds. Choose an interval shorter than that window and keep the sequence file across worker restarts.

### Messages

Create a `PairedReadTransport` with explicit operation and field names. The controller passes the ID of the authenticated application user, represented by 32 lowercase hexadecimal characters. The worker handler checks that user's permission for the requested operation.

```python
messages = PairedReadTransport(db_path, allowed_operations={"echo": {"text"}})
# In the controller process, while the worker is polling
reply = messages.request("worker", subject_id, "echo", {"text": "hello"})

# In the worker's poll loop
connection.serve_once("paired-read", handle_message)
```

The mailbox bounds the request lifetime. A timeout can occur after the worker handles a request and before its reply arrives. Applications with side effects should store a stable application request ID and make retries idempotent.

### Files

Configure `FileReceiver(state_dir, roots, grants)` with host-owned destinations and per-subject root IDs. The receiving worker calls `connection.serve_once("paired-upload", receiver.handle_data)`. The controller uses `PairedUploadTransport.request()` to negotiate capabilities, create a transfer, send chunks, finalize and promote. Binary-capable peers negotiate up to 4 MiB per chunk. The protocol also supports 128 KiB JSON/base64 chunks.

The standalone receiver publishes into a transfer-specific UUID directory. It verifies the manifest before promotion and uses hard links to publish each complete file without overwriting existing data. Use a destination filesystem that supports hard links. Treat a transfer as published after a successful promotion receipt. `receiver.cleanup(transfer_id)` releases retained staging and quota for promoted or cancelled transfers and discards their retry receipts. A process failure between reserving the destination directory and recording its ownership can require local reconciliation. [Receiver implementation](src/peerlink/files.py)

## Connecting two machines

Provision a server certificate with the controller's DNS name and a distinct client certificate for each worker. Give each side its own key and the appropriate CA trust. Register the worker certificate fingerprint and expiry with the controller. Bind the Python app to loopback, disable forwarded client-address rewriting in the ASGI server, and expose only the mTLS proxy. The example Caddy configuration replaces the client-certificate and proxy-authentication headers before forwarding a request. Both the proxy and the Python app need the same private proxy secret. [Example proxy configuration](examples/Caddyfile)

The controller calls `create_app()` with identity lookup, heartbeat admission, the two mailboxes and a subject access check. Each worker uses `PeerConnection(https_origin, peer_id, ca_file=..., cert_file=..., key_file=...)`. Use separate host-owned directories for identities, databases, staging and each receiving root. The caller controls enrollment, certificate renewal, subject permissions, operation handlers, heartbeat cadence and cleanup.

## CFD Queue compatibility

The HTTP paths, certificate headers, leased mailbox envelopes and binary framing follow the classic paired protocol. Existing consumers can keep their flat heartbeat model, sequence file, application database and grants through adapters. The standalone heartbeat uses a generic status object and the standalone file receiver uses its own storage format. Moving an existing installation to these stores requires an explicit migration.

[MIT license](LICENSE)
