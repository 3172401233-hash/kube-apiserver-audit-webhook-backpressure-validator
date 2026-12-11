"""Bounded correlation ledger.

The ledger is the single place where an ``audit_id`` is bound to the
authenticated identity and request description of exactly one API request.
Both audit stages must carry the identical frozen values; any attempt to
finalize a request with a different identity/URI raises
:class:`CorrelationMismatch` instead of writing the stage into another
request's record.

Memory is hard-capped: adding an event or a request state beyond the limits
raises :class:`CapacityExceeded`.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Iterator

from .errors import CapacityExceeded, CorrelationMismatch
from .limits import Limits
from .model import AuditEvent, AuditStage, IdentitySnapshot, RequestRef


@dataclass
class RequestAuditState:
    """Mutable per-request correlation state (events themselves immutable)."""

    audit_id: str
    identity: IdentitySnapshot
    request: RequestRef
    policy_generation: int
    received: AuditEvent | None = None
    completed: AuditEvent | None = None
    client_status: int | None = None
    client_success: bool | None = None
    committed_batch_id: str | None = None
    delivery_state: str = "open"  # open | committed | delivered | rejected
    delivered_generations: set[int] = field(default_factory=set)
    created_monotonic: float = 0.0

    @property
    def is_complete(self) -> bool:
        return self.received is not None and self.completed is not None

    def stage_events(self) -> tuple[AuditEvent, ...]:
        return tuple(event for event in (self.received, self.completed) if event)


class AuditLedger:
    def __init__(self, limits: Limits, name: str = "ledger"):
        self.limits = limits
        self.name = name
        self._lock = threading.RLock()
        self._events: dict[str, AuditEvent] = {}
        self._requests: dict[str, RequestAuditState] = {}
        self._event_order: list[str] = []
        self.peak_events = 0
        self.peak_requests = 0

    @property
    def event_count(self) -> int:
        with self._lock:
            return len(self._events)

    @property
    def request_count(self) -> int:
        with self._lock:
            return len(self._requests)

    def add_event(self, event: AuditEvent) -> None:
        with self._lock:
            if event.event_key in self._events:
                # Idempotent re-delivery of the same immutable stage.
                return
            if len(self._events) >= self.limits.max_audit_events:
                raise CapacityExceeded(
                    "audit_events", self.limits.max_audit_events, len(self._events)
                )
            self._events[event.event_key] = event
            self._event_order.append(event.event_key)
            if len(self._events) > self.peak_events:
                self.peak_events = len(self._events)

    def begin(
        self,
        audit_id: str,
        identity: IdentitySnapshot,
        request: RequestRef,
        policy_generation: int,
        *,
        now_ns: int,
        monotonic_now: float = 0.0,
        source_ips: tuple[str, ...] = (),
        user_agent: str = "kube-apiserver",
    ) -> RequestAuditState:
        """Create the canonical correlation state and record RequestReceived."""

        with self._lock:
            if audit_id in self._requests:
                raise CorrelationMismatch(f"duplicate audit_id {audit_id}")
            if len(self._requests) >= self.limits.max_tracked_requests:
                raise CapacityExceeded(
                    "tracked_requests",
                    self.limits.max_tracked_requests,
                    len(self._requests),
                )
            state = RequestAuditState(
                audit_id=audit_id,
                identity=identity,
                request=request,
                policy_generation=policy_generation,
                created_monotonic=monotonic_now,
            )
            received = AuditEvent(
                audit_id=audit_id,
                stage=AuditStage.REQUEST_RECEIVED,
                identity=identity,
                request=request,
                timestamp_ns=now_ns,
                received_timestamp_ns=now_ns,
                policy_generation=policy_generation,
                source_ips=source_ips,
                user_agent=user_agent,
            )
            self.add_event(received)
            state.received = received
            self._requests[audit_id] = state
            if len(self._requests) > self.peak_requests:
                self.peak_requests = len(self._requests)
            return state

    def finalize(
        self,
        state: RequestAuditState,
        *,
        status_code: int,
        reason: str,
        now_ns: int,
    ) -> AuditEvent:
        """Attach ResponseComplete, validating identity and request binding."""

        with self._lock:
            if state.received is None:
                raise CorrelationMismatch(
                    f"audit {state.audit_id} finalized without received stage"
                )
            terminal = AuditEvent(
                audit_id=state.audit_id,
                stage=AuditStage.RESPONSE_COMPLETE,
                identity=state.identity,
                request=state.request,
                timestamp_ns=now_ns,
                received_timestamp_ns=state.received.received_timestamp_ns,
                policy_generation=state.policy_generation,
                source_ips=state.received.source_ips,
                user_agent=state.received.user_agent,
                response_status=status_code,
                response_reason=reason,
            )
            # Defensive validation: the terminal event must be bound to the
            # exact same identity and request as the received stage.
            if terminal.identity != state.identity:
                raise CorrelationMismatch(
                    f"identity rebound for audit {state.audit_id}: "
                    f"{terminal.identity!r} != {state.identity!r}"
                )
            if terminal.request != state.request:
                raise CorrelationMismatch(
                    f"request rebound for audit {state.audit_id}: "
                    f"{terminal.request!r} != {state.request!r}"
                )
            self.add_event(terminal)
            state.completed = terminal
            state.client_status = status_code
            state.client_success = 200 <= status_code < 400
            return terminal

    def get(self, audit_id: str) -> RequestAuditState | None:
        with self._lock:
            return self._requests.get(audit_id)

    def event(self, event_key: str) -> AuditEvent | None:
        with self._lock:
            return self._events.get(event_key)

    def all_events(self) -> list[AuditEvent]:
        with self._lock:
            return [self._events[key] for key in self._event_order]

    def all_states(self) -> list[RequestAuditState]:
        with self._lock:
            return list(self._requests.values())

    def states(self) -> Iterator[RequestAuditState]:
        return iter(self.all_states())

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "events": len(self._events),
                "requests": len(self._requests),
                "peak_events": self.peak_events,
                "peak_requests": self.peak_requests,
                "max_audit_events": self.limits.max_audit_events,
                "max_tracked_requests": self.limits.max_tracked_requests,
            }
