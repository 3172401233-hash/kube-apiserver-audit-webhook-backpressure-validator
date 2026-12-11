"""In-process audit webhook receiver and transport.

``WebhookSink`` is the authoritative audit backend in the validator. It is
generation-aware and performs the same checks a correct webhook receiver
must perform:

* rejects batches pinned to a generation the server no longer serves
  (cert/endpoint rotation fencing);
* validates that all stages of one ``audit_id`` carry identical identity and
  request descriptors (no cross-request writes);
* deduplicates immutable events by ``event_key`` with fingerprint conflict
  detection (safe at-least-once redelivery after fencing);
* applies scripted slowdown / outage faults for deterministic chaos.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .batching import BatchAck, BatchEnvelope
from .errors import WebhookUnavailable
from .model import AuditEvent, WebhookEndpoint


LatencySpec = float | Callable[[BatchEnvelope], float]


@dataclass
class SinkFault:
    """Scripted webhook faults for chaos scenarios."""

    latency_s: LatencySpec = 0.0
    down_generations: set[int] = field(default_factory=set)
    # When True, an old generation is still accepted during the drain window.
    serve_draining_generations: bool = True
    # Hard hang: posts block until released (used by explicit blocking tests).
    hang_generations: set[int] = field(default_factory=set)
    hang_gate: threading.Event | None = None

    def latency_for(self, envelope: BatchEnvelope) -> float:
        if callable(self.latency_s):
            return max(0.0, float(self.latency_s(envelope)))
        return max(0.0, float(self.latency_s))


@dataclass
class ReceivedBatch:
    seq: int
    batch_id: str
    endpoint_generation: int
    server_active_generation: int
    lane: str
    status: str
    event_keys: tuple[str, ...]
    accepted_keys: tuple[str, ...]
    duplicate_keys: tuple[str, ...]
    error_code: str
    error_message: str
    received_monotonic: float
    latency_s: float


class WebhookSink:
    """Thread-safe simulated audit webhook backend."""

    def __init__(
        self,
        name: str = "audit-webhook-sink",
        active_generation: int = 1,
        fault: SinkFault | None = None,
    ):
        self.name = name
        self._lock = threading.RLock()
        self.active_generation = active_generation
        self.fault = fault or SinkFault()
        self.received_batches: list[ReceivedBatch] = []
        self.accepted_events: dict[str, AuditEvent] = {}
        self.events_by_audit: dict[str, dict[str, AuditEvent]] = {}
        self.batch_seq = 0
        self.posts_total = 0
        self.posts_accepted = 0
        self.posts_stale = 0
        self.posts_rejected = 0
        self.posts_errors = 0
        self.bytes_seen = 0

    def set_active_generation(self, generation: int) -> None:
        with self._lock:
            self.active_generation = generation

    def set_fault(self, fault: SinkFault) -> None:
        with self._lock:
            self.fault = fault

    def healthcheck(self, endpoint: WebhookEndpoint, timeout: float = 1.0) -> bool:
        fault = self.fault
        if endpoint.generation in fault.down_generations:
            return False
        return True

    def _generation_decision(
        self, endpoint: WebhookEndpoint, envelope: BatchEnvelope
    ) -> tuple[str, str]:
        """Return (status, error_code) for generation fencing."""

        active = self.active_generation
        batch_gen = envelope.endpoint_generation
        if batch_gen == active and endpoint.generation == active:
            return ("ok", "", "")
        if batch_gen == active:
            # Batch targets the active generation even if the transport
            # descriptor differs (e.g. in-place URL/cert rotation).
            return ("ok", "", "")
        if batch_gen < active and self.fault.serve_draining_generations:
            return ("draining", "", "")
        if batch_gen < active:
            return (
                "stale_generation",
                "STALE_GENERATION",
                f"batch generation {batch_gen} is retired; "
                f"active generation is {active}",
            )
        return (
            "rejected",
            "FUTURE_GENERATION",
            f"batch generation {batch_gen} newer than server {active}",
        )

    def post(
        self, endpoint: WebhookEndpoint, envelope: BatchEnvelope
    ) -> BatchAck:
        start = time.monotonic()
        with self._lock:
            fault = self.fault
            self.posts_total += 1
            self.bytes_seen += sum(len(event.to_wire().__str__()) for event in envelope.events)

            if endpoint.generation in fault.down_generations:
                self.posts_errors += 1
                raise WebhookUnavailable(
                    f"{self.name}: endpoint gen {endpoint.generation} unreachable"
                )

            if endpoint.generation in fault.hang_generations and fault.hang_gate is not None:
                # Simulate a disconnected/hung socket: block until released or
                # the caller's transport timeout would fire. The in-process
                # transport relies on the pipeline's timeout wrapper; keep
                # this bounded by the gate so tests never hang forever.
                fault.hang_gate.wait(timeout=2.0)

            latency = fault.latency_for(envelope)
        if latency > 0:
            time.sleep(latency)

        with self._lock:
            decision, code, message = self._generation_decision(endpoint, envelope)
            accepted_keys: list[str] = []
            duplicate_keys: list[str] = []
            status = "accepted"
            error_code = ""
            error_message = ""

            if decision == "stale_generation":
                status = "stale_generation"
                error_code = code
                error_message = message
                self.posts_stale += 1
            elif decision == "rejected":
                status = "rejected"
                error_code = code
                error_message = message
                self.posts_rejected += 1
            else:
                # Validate correlation consistency and idempotently accept.
                conflict = self._validate_correlation(envelope)
                if conflict is not None:
                    status = "rejected"
                    error_code = "CORRELATION_CONFLICT"
                    error_message = conflict
                    self.posts_rejected += 1
                else:
                    for event in envelope.events:
                        existing = self.accepted_events.get(event.event_key)
                        if existing is not None:
                            if existing.fingerprint() != event.fingerprint():
                                status = "rejected"
                                error_code = "EVENT_FINGERPRINT_CONFLICT"
                                error_message = (
                                    f"event key {event.event_key} reused with "
                                    "different content"
                                )
                                self.posts_rejected += 1
                                break
                            duplicate_keys.append(event.event_key)
                            continue
                        self.accepted_events[event.event_key] = event
                        self.events_by_audit.setdefault(event.audit_id, {})[
                            event.stage.value
                        ] = event
                        accepted_keys.append(event.event_key)
                    else:
                        if duplicate_keys and not accepted_keys:
                            status = "duplicate"
                        self.posts_accepted += 1

            self.batch_seq += 1
            self.received_batches.append(
                ReceivedBatch(
                    seq=self.batch_seq,
                    batch_id=envelope.batch_id,
                    endpoint_generation=envelope.endpoint_generation,
                    server_active_generation=self.active_generation,
                    lane=envelope.lane,
                    status=status,
                    event_keys=envelope.event_keys,
                    accepted_keys=tuple(accepted_keys),
                    duplicate_keys=tuple(duplicate_keys),
                    error_code=error_code,
                    error_message=error_message,
                    received_monotonic=time.monotonic(),
                    latency_s=time.monotonic() - start,
                )
            )
            return BatchAck(
                batch_id=envelope.batch_id,
                accepted=status in {"accepted", "duplicate"},
                status=status,
                server_generation=self.active_generation,
                accepted_keys=tuple(accepted_keys),
                duplicate_keys=tuple(duplicate_keys),
                error_code=error_code,
                error_message=error_message,
            )

    def _validate_correlation(self, envelope: BatchEnvelope) -> str | None:
        """Reject batches whose stages disagree on identity/request binding."""

        by_audit: dict[str, list[AuditEvent]] = {}
        for event in envelope.events:
            by_audit.setdefault(event.audit_id, []).append(event)
        for audit_id, events in by_audit.items():
            canonical_identity = events[0].identity
            canonical_request = events[0].request
            for event in events[1:]:
                if event.identity != canonical_identity:
                    return (
                        f"audit {audit_id}: identity mismatch between stages "
                        f"in batch {envelope.batch_id}"
                    )
                if event.request != canonical_request:
                    return (
                        f"audit {audit_id}: request mismatch between stages "
                        f"in batch {envelope.batch_id}"
                    )
            stored = self.events_by_audit.get(audit_id)
            if stored:
                for event in events:
                    prior = stored.get(event.stage.value)
                    if prior is not None and (
                        prior.identity != event.identity
                        or prior.request != event.request
                    ):
                        return (
                            f"audit {audit_id}: event {event.stage.value} for "
                            "this batch disagrees with previously accepted record"
                        )
        return None

    # ---- oracle-facing views -------------------------------------------------

    def complete_audit_ids(self) -> set[str]:
        return {
            audit_id
            for audit_id, stages in self.events_by_audit.items()
            if "RequestReceived" in stages and "ResponseComplete" in stages
        }

    def partial_audit_ids(self) -> dict[str, tuple[str, ...]]:
        return {
            audit_id: tuple(sorted(stages))
            for audit_id, stages in self.events_by_audit.items()
            if not (
                "RequestReceived" in stages and "ResponseComplete" in stages
            )
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "name": self.name,
                "active_generation": self.active_generation,
                "posts_total": self.posts_total,
                "posts_accepted": self.posts_accepted,
                "posts_stale": self.posts_stale,
                "posts_rejected": self.posts_rejected,
                "posts_errors": self.posts_errors,
                "accepted_events": len(self.accepted_events),
                "audit_ids": len(self.events_by_audit),
                "complete_audit_ids": len(self.complete_audit_ids()),
                "partial_audit_ids": len(self.partial_audit_ids()),
                "received_batches": len(self.received_batches),
            }


class InProcessTransport:
    """Transport that delivers batches directly to a :class:`WebhookSink`."""

    def __init__(self, sink: WebhookSink):
        self.sink = sink
        self.calls = 0

    def send(self, endpoint: WebhookEndpoint, envelope: BatchEnvelope) -> BatchAck:
        self.calls += 1
        return self.sink.post(endpoint, envelope)

    def healthcheck(self, endpoint: WebhookEndpoint, timeout: float = 1.0) -> bool:
        return self.sink.healthcheck(endpoint, timeout=timeout)

    def close(self) -> None:
        return None
