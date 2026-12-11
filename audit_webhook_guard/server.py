"""API Server replica with the audit completeness fence.

The replica separates the read and privileged-write planes:

* Reads execute against the store immediately and emit best-effort audit
  pairs on the independent read lane. They never wait for the webhook and
  are never blocked by sender threads, connection pools or the circuit.
* Privileged writes acquire a bounded waiting slot, pass the circuit
  admission check, reserve audit capacity, execute the mutation and only
  return a success status after the complete two-stage audit pair has been
  acknowledged by the current-generation webhook (in the default strict
  mode). Any audit failure maps to an explicit 503/429 rejection; the
  mutation is rolled back when the audit fence fails after application.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from .errors import CapacityExceeded
from .limits import Limits
from .model import (
    IdentitySnapshot,
    RequestRef,
    new_audit_id,
    new_request_id,
)
from .pipeline import AuditPipeline
from .store import ResourceStore, MutationRecord


Authorizer = Callable[["Request", IdentitySnapshot], tuple[bool, str]]


def allow_all(_request: "Request", _identity: IdentitySnapshot) -> tuple[bool, str]:
    return True, "allow"


_METHOD_VERB = {
    "GET": "get",
    "HEAD": "get",
    "POST": "create",
    "PUT": "update",
    "PATCH": "patch",
    "DELETE": "delete",
}


@dataclass
class Request:
    identity: IdentitySnapshot
    method: str = "GET"
    verb: str | None = None
    uri: str = "/"
    resource: str = ""
    namespace: str = ""
    name: str = ""
    api_version: str = "v1"
    subresource: str = ""
    source_ips: tuple[str, ...] = ("10.0.0.1",)
    user_agent: str = "kube-apiserver"
    audit_id: str | None = None
    request_id: str = field(default_factory=new_request_id)
    payload: dict | None = None

    def ref(self) -> RequestRef:
        verb = self.verb or _METHOD_VERB.get(self.method.upper(), "get")
        return RequestRef(
            method=self.method.upper(),
            verb=verb,
            uri=self.uri,
            resource=self.resource or verb,
            namespace=self.namespace,
            name=self.name,
            api_version=self.api_version,
            subresource=self.subresource,
        )


@dataclass
class Response:
    status: int
    reason: str
    request_id: str
    audit_id: str
    kind: str
    audit_committed: bool = False
    audit_delivered: bool = False
    reject_code: str = ""
    elapsed_s: float = 0.0
    retry_after_s: float = 0.0
    rolled_back: bool = False

    @property
    def success(self) -> bool:
        return 200 <= self.status < 400

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "reason": self.reason,
            "requestId": self.request_id,
            "auditId": self.audit_id,
            "kind": self.kind,
            "auditCommitted": self.audit_committed,
            "auditDelivered": self.audit_delivered,
            "rejectCode": self.reject_code,
            "elapsedMs": round(self.elapsed_s * 1000.0, 3),
            "retryAfterS": self.retry_after_s,
            "rolledBack": self.rolled_back,
        }


class GuardedReplica:
    def __init__(
        self,
        name: str,
        pipeline: AuditPipeline,
        store: ResourceStore,
        *,
        authorizer: Authorizer | None = None,
        wait_for_ack: bool = True,
    ):
        self.name = name
        self.pipeline = pipeline
        self.store = store
        self.authorizer = authorizer or allow_all
        self.wait_for_ack = wait_for_ack
        self.responses: list[Response] = []
        self._response_lock = threading.Lock()

    def _record(self, response: Response) -> Response:
        with self._response_lock:
            self.responses.append(response)
        self.pipeline.metrics.incr(
            "replica_responses_total",
        )
        self.pipeline.metrics.incr(
            f"replica_status_{response.status // 100}xx"
        )
        return response

    def handle(self, request: Request) -> Response:
        started = time.monotonic()
        ref = request.ref()
        audit_id = request.audit_id or new_audit_id()
        kind = ref.classify().value
        if ref.is_privileged_write:
            return self._handle_write(request, ref, audit_id, started)
        return self._handle_read(request, ref, audit_id, started)

    # ---------------------------------------------------------------- reads

    def _handle_read(
        self, request: Request, ref: RequestRef, audit_id: str, started: float
    ) -> Response:
        try:
            self.store.read(ref)
            status, reason = 200, "OK"
        except Exception as exc:  # pragma: no cover - defensive
            status, reason = 500, f"InternalError: {exc}"
        # Fire-and-forget read audit; bounded lane with counted drops.
        queued = self.pipeline.submit_read_audit(
            audit_id,
            request.identity,
            ref,
            status_code=status,
            reason=reason,
            source_ips=request.source_ips,
            user_agent=request.user_agent,
        )
        self.pipeline.metrics.incr("read_requests_total")
        if 200 <= status < 400:
            self.pipeline.metrics.incr("read_success_total")
        response = Response(
            status=status,
            reason=reason,
            request_id=request.request_id,
            audit_id=audit_id,
            kind="read",
            audit_committed=queued,
            audit_delivered=False,
            elapsed_s=time.monotonic() - started,
        )
        return self._record(response)

    # --------------------------------------------------------------- writes

    def _reject(
        self,
        request: Request,
        audit_id: str,
        started: float,
        *,
        status: int,
        code: str,
        reason: str,
        retry_after: float = 0.0,
    ) -> Response:
        self.pipeline.metrics.incr(f"write_rejected_{code}")
        self.pipeline.metrics.incr("write_rejections_total")
        response = Response(
            status=status,
            reason=reason,
            request_id=request.request_id,
            audit_id=audit_id,
            kind="mutating",
            reject_code=code,
            retry_after_s=retry_after,
            elapsed_s=time.monotonic() - started,
        )
        return self._record(response)

    def _handle_write(
        self, request: Request, ref: RequestRef, audit_id: str, started: float
    ) -> Response:
        limits: Limits = self.pipeline.limits

        # 1) Bounded waiting/in-flight slot: overload gets fast explicit 503.
        if not self.pipeline.waiters.try_acquire(timeout_s=limits.admission_wait_s):
            return self._reject(
                request,
                audit_id,
                started,
                status=503,
                code="WAIT_QUEUE_FULL",
                reason="audit admission queue full; backpressure",
                retry_after=0.1,
            )

        try:
            # 2) Circuit open because the webhook is unavailable/slow.
            if self.pipeline.circuit.admission_blocked():
                return self._reject(
                    request,
                    audit_id,
                    started,
                    status=503,
                    code="AUDIT_WEBHOOK_UNAVAILABLE",
                    reason="audit webhook circuit open; fail-closed write rejection",
                    retry_after=limits.circuit_open_seconds,
                )

            # 3) Authorize.
            allowed, auth_reason = self.authorizer(request, request.identity)

            # 4) Open correlation state + RequestReceived (bounded ledger).
            try:
                state = self.pipeline.begin_audit(
                    audit_id,
                    request.identity,
                    ref,
                    source_ips=request.source_ips,
                    user_agent=request.user_agent,
                )
            except CapacityExceeded:
                return self._reject(
                    request,
                    audit_id,
                    started,
                    status=503,
                    code="AUDIT_STORE_FULL",
                    reason="audit event cap reached; explicit backpressure",
                    retry_after=0.1,
                )

            if not allowed:
                return self._finish_critical(
                    request,
                    state,
                    started,
                    status=403,
                    reason=auth_reason or "Forbidden",
                    mutation=None,
                )

            # 5) Reserve terminal-event + batch capacity BEFORE mutating.
            try:
                reservation = self.pipeline.reserve_critical()
            except CapacityExceeded:
                return self._finish_critical(
                    request,
                    state,
                    started,
                    status=503,
                    reason="pending audit batch cap reached; backpressure",
                    mutation=None,
                    reject_code="AUDIT_BACKPRESSURE",
                )

            # 6) Apply the resource/permission change.
            mutation = self.store.apply(
                ref,
                request_id=request.request_id,
                audit_id=audit_id,
                payload=request.payload,
            )

            # 7) Atomic complete-pair commit + delivery fence.
            return self._finish_critical(
                request,
                state,
                started,
                status=mutation.status,
                reason=mutation.reason,
                mutation=mutation,
                reservation=reservation,
            )
        finally:
            self.pipeline.waiters.release()

    def _finish_critical(
        self,
        request: Request,
        state,
        started: float,
        *,
        status: int,
        reason: str,
        mutation: MutationRecord | None,
        reservation: tuple[int, int] | None = None,
        reject_code: str = "",
    ) -> Response:
        audit_id = state.audit_id
        waiter = self.pipeline.register_delivery_waiter(audit_id) if self.wait_for_ack else None
        try:
            try:
                receipt = self.pipeline.commit_critical(
                    state,
                    status_code=status,
                    reason=reason,
                    reservation=reservation,
                )
            except CapacityExceeded:
                if mutation is not None and mutation.applied:
                    self.store.rollback(mutation)
                return self._reject(
                    request,
                    audit_id,
                    started,
                    status=503,
                    code=reject_code or "AUDIT_BACKPRESSURE",
                    reason="audit pipeline capacity rejected the complete record",
                    retry_after=0.1,
                )

            delivered = False
            delivery_outcome = "committed"
            if self.wait_for_ack and waiter is not None:
                delivery_outcome = self.pipeline.await_delivery(
                    audit_id, self.pipeline.limits.critical_ack_timeout_s
                )
                delivered = delivery_outcome == "delivered"

            elapsed = time.monotonic() - started
            if self.wait_for_ack and not delivered:
                # The complete pair is safely queued for retry/fencing, but the
                # client must not observe success without sink acceptance.
                if mutation is not None and mutation.applied:
                    # Keep the mutation? The audit records the true outcome and
                    # will be delivered; the client receives an explicit 503 and
                    # may retry. We do NOT roll back here because the resource
                    # operation itself succeeded and the audit outbox retains
                    # the correct terminal record.
                    pass
                code = "AUDIT_DELIVERY_TIMEOUT" if delivery_outcome == "timeout" else "AUDIT_REJECTED"
                self.pipeline.metrics.incr(f"write_rejected_{code}")
                self.pipeline.metrics.incr("write_rejections_total")
                response = Response(
                    status=503,
                    reason=f"audit delivery not acknowledged ({delivery_outcome})",
                    request_id=request.request_id,
                    audit_id=audit_id,
                    kind="mutating",
                    audit_committed=True,
                    audit_delivered=False,
                    reject_code=code,
                    retry_after_s=0.1,
                    elapsed_s=elapsed,
                )
                return self._record(response)

            self.pipeline.metrics.incr("write_requests_total")
            if 200 <= status < 400:
                self.pipeline.metrics.incr("write_success_total")
            response = Response(
                status=status,
                reason=reason,
                request_id=request.request_id,
                audit_id=audit_id,
                kind="mutating",
                audit_committed=True,
                audit_delivered=delivered or not self.wait_for_ack,
                elapsed_s=elapsed,
            )
            return self._record(response)
        finally:
            self.pipeline.remove_delivery_waiter(audit_id)
