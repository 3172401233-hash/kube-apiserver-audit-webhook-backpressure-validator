"""Immutable batch envelopes and the bounded pending-batch queue."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .errors import CapacityExceeded
from .limits import Limits
from .model import AuditEvent, new_batch_id


@dataclass(frozen=True)
class BatchEnvelope:
    """A self-describing, generation-pinned audit batch.

    The envelope carries both the endpoint generation it was sealed for and
    the policy generation of its events. Events are immutable and each has
    its own correlation key, so the receiver can validate and deduplicate
    without relying on array positions or mutable shared context.
    """

    batch_id: str
    endpoint_generation: int
    policy_generation: int
    created_monotonic: float
    events: tuple[AuditEvent, ...]
    lane: str = "critical"  # critical | read

    @classmethod
    def create(
        cls,
        events: tuple[AuditEvent, ...] | list[AuditEvent],
        *,
        endpoint_generation: int,
        policy_generation: int,
        created_monotonic: float | None = None,
        lane: str = "critical",
        batch_id: str | None = None,
    ) -> "BatchEnvelope":
        event_tuple = tuple(events)
        if not event_tuple:
            raise ValueError("cannot seal an empty batch")
        policies = {event.policy_generation for event in event_tuple}
        if len(policies) != 1:
            raise ValueError(f"batch mixes policy generations: {policies}")
        return cls(
            batch_id=batch_id or new_batch_id(),
            endpoint_generation=endpoint_generation,
            policy_generation=policy_generation,
            created_monotonic=(
                time.monotonic() if created_monotonic is None else created_monotonic
            ),
            events=event_tuple,
            lane=lane,
        )

    @property
    def event_keys(self) -> tuple[str, ...]:
        return tuple(event.event_key for event in self.events)

    @property
    def audit_ids(self) -> tuple[str, ...]:
        seen: list[str] = []
        for event in self.events:
            if event.audit_id not in seen:
                seen.append(event.audit_id)
        return tuple(seen)

    def to_wire(self) -> dict[str, Any]:
        return {
            "batchId": self.batch_id,
            "endpointGeneration": self.endpoint_generation,
            "policyGeneration": self.policy_generation,
            "createdMonotonic": self.created_monotonic,
            "lane": self.lane,
            "events": [event.to_wire() for event in self.events],
        }


@dataclass(frozen=True)
class BatchAck:
    batch_id: str
    accepted: bool
    status: str  # accepted | duplicate | stale_generation | rejected | error
    server_generation: int | None = None
    accepted_keys: tuple[str, ...] = ()
    duplicate_keys: tuple[str, ...] = ()
    error_code: str = ""
    error_message: str = ""

    @property
    def is_success(self) -> bool:
        return self.status in {"accepted", "duplicate"}


@dataclass
class PendingBatch:
    envelope: BatchEnvelope
    state: str = "queued"  # queued | sending | acked | failed | fenced
    attempts: int = 0
    last_error: str = ""
    not_before: float = 0.0
    enqueued_monotonic: float = field(default_factory=time.monotonic)
    inflight_started: float = 0.0


class BatchQueue:
    """Thread-safe bounded FIFO of pending batches for one lane."""

    def __init__(self, limits: Limits, lane: str):
        self.limits = limits
        self.lane = lane
        self.capacity = (
            limits.max_pending_batches
            if lane == "critical"
            else limits.max_read_pending_batches
        )
        self._lock = threading.Condition()
        self._queue: list[PendingBatch] = []
        self._inflight: dict[str, PendingBatch] = {}
        self.peak_queued = 0
        self.peak_inflight = 0
        self.peak_outstanding = 0
        self.total_enqueued = 0
        self.total_acked = 0
        self.total_fenced = 0

    def outstanding(self) -> int:
        with self._lock:
            return len(self._queue) + len(self._inflight)

    def enqueue(self, envelope: BatchEnvelope) -> PendingBatch:
        with self._lock:
            outstanding = len(self._queue) + len(self._inflight)
            if outstanding >= self.capacity:
                raise CapacityExceeded(
                    f"pending_batches[{self.lane}]", self.capacity, outstanding
                )
            pending = PendingBatch(envelope=envelope)
            self._queue.append(pending)
            self.total_enqueued += 1
            self.peak_queued = max(self.peak_queued, len(self._queue))
            self.peak_outstanding = max(self.peak_outstanding, outstanding + 1)
            self._lock.notify_all()
            return pending

    def size(self) -> int:
        with self._lock:
            return len(self._queue)

    def inflight_size(self) -> int:
        with self._lock:
            return len(self._inflight)

    def outstanding_generations(self) -> set[int]:
        with self._lock:
            gens = {item.envelope.endpoint_generation for item in self._queue}
            gens.update(item.envelope.endpoint_generation for item in self._inflight.values())
            return gens

    def take_next(self, timeout: float = 0.1, *, now: float | None = None) -> PendingBatch | None:
        """Pop the next due batch for sending; blocks briefly when empty."""

        deadline = time.monotonic() + timeout
        with self._lock:
            while True:
                current = now if now is not None else time.monotonic()
                due_index: int | None = None
                for index, pending in enumerate(self._queue):
                    if pending.not_before <= current:
                        due_index = index
                        break
                if due_index is not None:
                    pending = self._queue.pop(due_index)
                    pending.state = "sending"
                    pending.attempts += 1
                    pending.inflight_started = time.monotonic()
                    self._inflight[pending.envelope.batch_id] = pending
                    self.peak_inflight = max(self.peak_inflight, len(self._inflight))
                    return pending
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._lock.wait(timeout=min(remaining, 0.05))

    def mark_acked(self, pending: PendingBatch, ack: BatchAck) -> None:
        with self._lock:
            self._inflight.pop(pending.envelope.batch_id, None)
            pending.state = "acked"
            self.total_acked += 1
            self._lock.notify_all()

    def resolve_inflight(self, pending: PendingBatch) -> None:
        """Remove an in-flight batch without counting an ack."""

        with self._lock:
            self._inflight.pop(pending.envelope.batch_id, None)
            self._lock.notify_all()

    def requeue(
        self,
        pending: PendingBatch,
        error: str,
        *,
        backoff_s: float,
        now: float | None = None,
    ) -> None:
        with self._lock:
            self._inflight.pop(pending.envelope.batch_id, None)
            pending.state = "queued"
            pending.last_error = error
            current = time.monotonic() if now is None else now
            pending.not_before = current + backoff_s
            self._queue.append(pending)
            self._lock.notify_all()

    def fail_terminal(self, pending: PendingBatch, error: str) -> None:
        with self._lock:
            self._inflight.pop(pending.envelope.batch_id, None)
            pending.state = "failed"
            pending.last_error = error

    def discard_generation(self, generation: int) -> list[PendingBatch]:
        """Remove queued batches pinned to ``generation`` for fencing.

        In-flight batches are left alone: their transport has a hard timeout
        and they finish or fail naturally.
        """

        with self._lock:
            removed: list[PendingBatch] = []
            kept: list[PendingBatch] = []
            for pending in self._queue:
                if pending.envelope.endpoint_generation == generation:
                    pending.state = "fenced"
                    removed.append(pending)
                    self.total_fenced += 1
                else:
                    kept.append(pending)
            self._queue = kept
            self._lock.notify_all()
            return removed

    def inflight_for_generation(self, generation: int) -> list[PendingBatch]:
        with self._lock:
            return [
                pending
                for pending in self._inflight.values()
                if pending.envelope.endpoint_generation == generation
            ]

    def count_generation(self, generation: int) -> int:
        """Number of queued + in-flight batches pinned to a generation."""

        with self._lock:
            return sum(
                1
                for pending in self._queue
                if pending.envelope.endpoint_generation == generation
            ) + sum(
                1
                for pending in self._inflight.values()
                if pending.envelope.endpoint_generation == generation
            )

    def wait_drained(self, timeout_s: float) -> bool:
        """Wait until queue and inflight are empty."""

        deadline = time.monotonic() + timeout_s
        with self._lock:
            while self._queue or self._inflight:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._lock.wait(timeout=min(remaining, 0.05))
            return True

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "queued": len(self._queue),
                "inflight": len(self._inflight),
                "outstanding": len(self._queue) + len(self._inflight),
                "capacity": self.capacity,
                "peak_queued": self.peak_queued,
                "peak_inflight": self.peak_inflight,
                "peak_outstanding": self.peak_outstanding,
                "total_enqueued": self.total_enqueued,
                "total_acked": self.total_acked,
                "total_fenced": self.total_fenced,
            }
