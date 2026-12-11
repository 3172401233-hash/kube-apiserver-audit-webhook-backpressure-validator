"""Stdlib HTTP(S) transport for audit batches.

The transport enforces bounded socket timeouts so a disconnected or hung
webhook can never block request threads indefinitely. Connection concurrency
is bounded by the pipeline's :class:`ConnectionPool`; this class only performs
one bounded request per call.
"""

from __future__ import annotations

import http.client
import json
import ssl
import urllib.parse
from typing import Any

from .batching import BatchAck, BatchEnvelope
from .errors import WebhookUnavailable
from .limits import Limits
from .model import WebhookEndpoint


class HttpWebhookTransport:
    def __init__(
        self,
        limits: Limits | None = None,
        *,
        ssl_context: ssl.SSLContext | None = None,
        path: str = "/audit",
    ):
        self.limits = limits or Limits()
        self.ssl_context = ssl_context
        self.path = path
        self.calls = 0

    def _connect(self, endpoint: WebhookEndpoint) -> http.client.HTTPConnection:
        parsed = urllib.parse.urlparse(endpoint.url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        timeout = self.limits.read_timeout_s
        if parsed.scheme == "https":
            context = self.ssl_context or ssl.create_default_context()
            return http.client.HTTPSConnection(
                host, port, timeout=timeout, context=context
            )
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def send(self, endpoint: WebhookEndpoint, envelope: BatchEnvelope) -> BatchAck:
        self.calls += 1
        body = json.dumps(envelope.to_wire(), sort_keys=True).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "X-Audit-Batch-Id": envelope.batch_id,
            "X-Audit-Endpoint-Generation": str(envelope.endpoint_generation),
            "X-Audit-Policy-Generation": str(envelope.policy_generation),
            "X-Audit-Lane": envelope.lane,
        }
        conn = self._connect(endpoint)
        try:
            try:
                conn.request("POST", self.path, body=body, headers=headers)
                response = conn.getresponse()
                raw = response.read()
                status_code = response.status
            except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
                raise WebhookUnavailable(
                    f"HTTP send to {endpoint.url} failed: {exc}"
                ) from exc
            if status_code >= 500 or status_code in {408, 429}:
                raise WebhookUnavailable(
                    f"webhook returned {status_code}: {raw[:200]!r}"
                )
            try:
                payload: dict[str, Any] = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise WebhookUnavailable(
                    f"invalid ack JSON from {endpoint.url}: {raw[:200]!r}"
                ) from exc
            return BatchAck(
                batch_id=str(payload.get("batchId", envelope.batch_id)),
                accepted=bool(payload.get("accepted", False)),
                status=str(payload.get("status", "error")),
                server_generation=payload.get("serverGeneration"),
                accepted_keys=tuple(payload.get("acceptedKeys", ())),
                duplicate_keys=tuple(payload.get("duplicateKeys", ())),
                error_code=str(payload.get("errorCode", "")),
                error_message=str(payload.get("errorMessage", "")),
            )
        finally:
            conn.close()

    def healthcheck(self, endpoint: WebhookEndpoint, timeout: float = 1.0) -> bool:
        parsed = urllib.parse.urlparse(endpoint.url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            if parsed.scheme == "https":
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    host,
                    port,
                    timeout=min(timeout, self.limits.connect_timeout_s + 0.2),
                    context=self.ssl_context or ssl.create_default_context(),
                )
            else:
                conn = http.client.HTTPConnection(
                    host,
                    port,
                    timeout=min(timeout, self.limits.connect_timeout_s + 0.2),
                )
            try:
                conn.request("GET", "/healthz")
                response = conn.getresponse()
                response.read()
                return 200 <= response.status < 500
            finally:
                conn.close()
        except (OSError, http.client.HTTPException, ssl.SSLError):
            return False

    def close(self) -> None:
        return None
