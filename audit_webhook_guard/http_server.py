"""Local loopback HTTP(S) webhook servers for end-to-end validator tests."""

from __future__ import annotations

import json
import socket
import ssl
import subprocess
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .batching import BatchAck, BatchEnvelope
from .model import AuditEvent
from .webhook import WebhookSink


@dataclass
class ServerFault:
    latency_s: float = 0.0
    close_connection: bool = False
    hang_gate: threading.Event | None = None
    hang_timeout_s: float = 3.0


def ack_to_wire(ack: BatchAck) -> dict[str, Any]:
    return {
        "batchId": ack.batch_id,
        "accepted": ack.accepted,
        "status": ack.status,
        "serverGeneration": ack.server_generation,
        "acceptedKeys": list(ack.accepted_keys),
        "duplicateKeys": list(ack.duplicate_keys),
        "errorCode": ack.error_code,
        "errorMessage": ack.error_message,
    }


def envelope_from_wire(data: dict[str, Any]) -> BatchEnvelope:
    events = tuple(AuditEvent.from_wire(item) for item in data.get("events", ()))
    return BatchEnvelope(
        batch_id=str(data["batchId"]),
        endpoint_generation=int(data["endpointGeneration"]),
        policy_generation=int(data["policyGeneration"]),
        created_monotonic=float(data.get("createdMonotonic", time.monotonic())),
        events=events,
        lane=str(data.get("lane", "critical")),
    )


class _TLSThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], handler: type, ssl_context: ssl.SSLContext | None = None):
        self.ssl_context = ssl_context
        self.facade: "WebhookHttpServer | None" = None
        super().__init__(address, handler)

    def get_request(self):  # type: ignore[override]
        sock, addr = self.socket.accept()
        if self.ssl_context is not None:
            sock = self.ssl_context.wrap_socket(sock, server_side=True)
        return sock, addr


class _Handler(BaseHTTPRequestHandler):
    server: _TLSThreadingHTTPServer

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    @property
    def facade(self) -> "WebhookHttpServer":
        assert self.server.facade is not None
        return self.server.facade

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] == "/healthz":
            self._send_json(200, {"ok": True, "generation": self.facade.generation})
        else:
            self._send_json(404, {"ok": False, "errorCode": "NOT_FOUND"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] != "/audit":
            self._send_json(404, {"ok": False, "errorCode": "NOT_FOUND"})
            return
        facade = self.facade
        fault = facade.fault
        with facade._active_lock:
            facade.active_handlers += 1
            facade.peak_active_handlers = max(
                facade.peak_active_handlers, facade.active_handlers
            )
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            if fault.latency_s > 0:
                time.sleep(fault.latency_s)
            if fault.hang_gate is not None:
                fault.hang_gate.wait(timeout=fault.hang_timeout_s)
            if fault.close_connection:
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.connection.close()
                self.close_connection = True
                return
            try:
                data = json.loads(raw.decode("utf-8"))
                envelope = envelope_from_wire(data)
            except (UnicodeDecodeError, json.JSONDecodeError, KeyError, ValueError) as exc:
                self._send_json(
                    400,
                    {
                        "batchId": "",
                        "accepted": False,
                        "status": "rejected",
                        "errorCode": "BAD_ENVELOPE",
                        "errorMessage": str(exc),
                    },
                )
                return
            endpoint = facade.endpoint
            if endpoint is None:
                self._send_json(
                    500,
                    {"batchId": "", "accepted": False, "status": "error",
                     "errorCode": "NO_ENDPOINT", "errorMessage": "server endpoint unbound"},
                )
                return
            ack = facade.sink.post(endpoint, envelope)
            http_status = 200
            if ack.status == "stale_generation":
                http_status = 409
            elif ack.status == "rejected":
                http_status = 422
            self._send_json(http_status, ack_to_wire(ack))
        except Exception as exc:  # pragma: no cover - defensive server boundary
            facade.handler_errors += 1
            try:
                self._send_json(
                    500,
                    {
                        "batchId": "",
                        "accepted": False,
                        "status": "error",
                        "errorCode": "SERVER_ERROR",
                        "errorMessage": str(exc),
                    },
                )
            except OSError:
                pass
        finally:
            with facade._active_lock:
                facade.active_handlers -= 1


class WebhookHttpServer:
    """A running loopback webhook backed by a :class:`WebhookSink`."""

    def __init__(
        self,
        sink: WebhookSink,
        endpoint: Any = None,
        *,
        fault: ServerFault | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
    ):
        self.sink = sink
        self.endpoint = endpoint
        self.fault = fault or ServerFault()
        self.host = host
        self._tls_context: ssl.SSLContext | None = None
        self._server = _TLSThreadingHTTPServer((host, port), _Handler)
        self._server.facade = self
        self.thread = threading.Thread(
            target=self._server.serve_forever,
            name=f"webhook-http-gen-{self.generation}",
            daemon=True,
        )
        self.active_handlers = 0
        self.peak_active_handlers = 0
        self.handler_errors = 0
        self._active_lock = threading.Lock()
        self.certfile: str | None = None
        self.keyfile: str | None = None
        self._tls_enabled = False

    @property
    def generation(self) -> int:
        return int(self.endpoint.generation) if self.endpoint is not None else 0

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    @property
    def url(self) -> str:
        scheme = "https" if self._tls_enabled else "http"
        return f"{scheme}://{self.host}:{self.port}/audit"

    def start(self) -> "WebhookHttpServer":
        self.thread.start()
        return self

    def enable_tls(self, certfile: str, keyfile: str) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=certfile, keyfile=keyfile)
        self._tls_context = context
        self._server.ssl_context = context
        self._tls_enabled = True
        self.certfile = certfile
        self.keyfile = keyfile

    def stop(self) -> None:
        try:
            self._server.shutdown()
        finally:
            self._server.server_close()

    def snapshot(self) -> dict[str, Any]:
        with self._active_lock:
            return {
                "generation": self.generation,
                "url": self.url,
                "active_handlers": self.active_handlers,
                "peak_active_handlers": self.peak_active_handlers,
                "handler_errors": self.handler_errors,
            }


def generate_self_signed_cert(
    directory: str | Path,
    *,
    name: str,
    san_ip: str = "127.0.0.1",
) -> tuple[str, str, str]:
    """Generate a self-signed cert/key with openssl.

    Returns ``(certfile, keyfile, fingerprint_sha256_hex)``.
    """

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    keyfile = directory / f"{name}.key"
    certfile = directory / f"{name}.crt"
    subject = f"/CN=kube-audit-webhook-{name}"
    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        str(keyfile),
        "-out",
        str(certfile),
        "-days",
        "1",
        "-subj",
        subject,
        "-addext",
        f"subjectAltName=IP:{san_ip}",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"openssl cert generation failed: {proc.stderr}")
    fingerprint = subprocess.run(
        ["openssl", "x509", "-in", str(certfile), "-noout", "-fingerprint", "-sha256"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    digest = (
        fingerprint.split("=", 1)[-1].replace(":", "").lower()
        if "=" in fingerprint
        else ""
    )
    return str(certfile), str(keyfile), digest
