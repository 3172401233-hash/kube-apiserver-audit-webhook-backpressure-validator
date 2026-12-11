"""Audit pipeline: bounded ledger, lanes, senders, fencing and backpressure.

Threading model
---------------

* Request threads only perform bounded in-process bookkeeping and wait on a
  per-request delivery barrier with a hard timeout. They never perform
  unbounded network I/O.
* Background sender workers pop sealed batches and call the transport under
  the bounded connection pool. Socket timeouts are configured on the
  transport.
* The critical lane (privileged writes) has priority and its batches carry
  the complete ``RequestReceived`` + ``ResponseComplete`` pair atomically.
* The read lane is best-effort and never blocks a request; overflow is
  counted explicitly.

Rotation
--------

``rotate`` atomically installs a new endpoint generation, fences queued
old-generation batches and re-seals their immutable events under the active
generation. Old in-flight batches are bounded by transport timeouts; a stale
ack or a send failure against a retired generation triggers the same
regeneration. The receiver deduplicates by event key, so redelivery is safe.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .batching import BatchAck, BatchEnvelope, BatchQueue, PendingBatch
from .clock import MonotonicClock
from .connections import ConnectionPool
from .endpoint import EndpointRegistry, RotationResult
from .errors import (
    AuditBackpressure,
    CapacityExceeded,
    WebhookUnavailable,
)
from .ledger import AuditLedger, RequestAuditState
from .limits import Limits
from .metrics import PipelineMetrics
from .model import AuditEvent, AuditStage, WebhookEndpoint
from .webhook import InProcessTransport, WebhookSink


@dataclass
class CommitReceipt:
    audit_id: str
    batch_id: str
    endpoint_generation: int
    event_keys: tuple[str, ...]
    reserved: bool = True


@dataclass
class DrainReport:
    ok: bool
    timeout_s: float
    critical_outstanding: int
    read_outstanding: int
    terminal_failures: int
    delivered_audit_ids: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "timeoutSeconds": self.timeout_s,
            "criticalOutstanding": self.critical_outstanding,
            "readOutstanding": self.read_outstanding,
            "terminalFailures": self.terminal_failures,
            "deliveredAuditIds": self.delivered_audit_ids,
        }


class WaiterSlots:
    """Hard cap on concurrently waiting/in-flight privileged requests."""

    def __init__(self, limit: int, metrics: PipelineMetrics | None = None):
        self.limit = limit
        self.metrics = metrics
        self._cond = threading.Condition()
        self.active = 0
        self.peak = 0
        self.total_admitted = 0
        self.total_rejected = 0

    def try_acquire(self, timeout_s: float = 0.0) -> bool:
        deadline = time.monotonic() + max(0.0, timeout_s)
        with self._cond:
            while self.active >= self.limit:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self.total_rejected += 1
                    if self.metrics:
                        self.metrics.incr("waiter_slot_rejected")
                    return False
                self._cond.wait(timeout=min(remaining, 0.02))
            self.active += 1
            self.peak = max(self.peak, self.active)
            self.total_admitted += 1
            if self.metrics:
                self.metrics.gauge("waiting_requests_active", self.active)
                self.metrics.gauge("waiting_requests_peak", self.peak)
            return True

    def release(self) -> None:
        with self._cond:
            self.active = max(0, self.active - 1)
            if self.metrics:
                self.metrics.gauge("waiting_requests_active", self.active)
            self._cond.notify_all()

    def snapshot(self) -> dict[str, int]:
        with self._cond:
            return {
                "active": self.active,
                "peak": self.peak,
                "limit": self.limit,
                "total_admitted": self.total_admitted,
                "total_rejected": self.total_rejected,
            }


class CircuitBreaker:
    """Fail-closed admission switch for the critical write lane."""

    def __init__(self, limits: Limits, clock: MonotonicClock, metrics: PipelineMetrics):
        self.limits = limits
        self.clock = clock
        self.metrics = metrics
        self._lock = threading.Lock()
        self.failures = 0
        self.opened_at: float | None = None
        self.opens = 0
        self.half_open = False

    def admission_blocked(self, now: float | None = None) -> bool:
        with self._lock:
            if self.opened_at is None:
                return False
            current = self.clock.now() if now is None else now
            if current - self.opened_at >= self.limits.circuit_open_seconds:
                # Cooldown elapsed: allow one probe (half-open).
                self.half_open = True
                return False
            return True

    def record_success(self) -> None:
        with self._lock:
            if self.opened_at is not None or self.failures:
                self.metrics.incr("circuit_closed_after_recovery")
            self.failures = 0
            self.opened_at = None
            self.half_open = False
            self.metrics.gauge("circuit_open", 0)

    def record_failure(self) -> None:
        with self._lock:
            self.failures += 1
            if self.opened_at is None and (
                self.failures >= self.limits.circuit_failure_threshold
            ):
                self.opened_at = self.clock.now()
                self.opens += 1
                self.metrics.incr("circuit_opens")
                self.metrics.gauge("circuit_open", 1)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "failures": self.failures,
                "open": self.opened_at is not None,
                "opened_at": self.opened_at,
                "opens": self.opens,
                "half_open": self.half_open,
                "threshold": self.limits.circuit_failure_threshold,
                "open_seconds": self.limits.circuit_open_seconds,
            }


class _DeliveryWaiter:
    __slots__ = ("event", "outcome", "ack")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.outcome: str = "pending"
        self.ack: BatchAck | None = None


class AuditPipeline:
    def __init__(
        self,
        limits: Limits,
        endpoint: WebhookEndpoint,
        transport: Any | None = None,
        sink: WebhookSink | None = None,
        *,
        name: str = "apiserver-replica",
        clock: MonotonicClock | None = None,
        metrics: PipelineMetrics | None = None,
        auto_start: bool = True,
    ):
        limits.validate()
        self.limits = limits
        self.name = name
        self.clock = clock or MonotonicClock()
        self.metrics = metrics or PipelineMetrics(name)
        self.registry = EndpointRegistry(endpoint, self.clock)
        self.ledger = AuditLedger(limits, name=f"{name}:ledger")
        self.critical_queue = BatchQueue(limits, "critical")
        self.read_queue = BatchQueue(limits, "read")
        self.pool = ConnectionPool(limits)
        self.waiters = WaiterSlots(limits.max_waiting_requests, self.metrics)
        self.circuit = CircuitBreaker(limits, self.clock, self.metrics)
        if transport is None:
            if sink is None:
                raise ValueError("either transport or sink must be provided")
            transport = InProcessTransport(sink)
        self.transport = transport
        self._stop = threading.Event()
        self._workers: list[threading.Thread] = []
        self._waiters: dict[str, _DeliveryWaiter] = {}
        self._waiters_lock = threading.Lock()
        self._capacity_lock = threading.Lock()
        self._event_reservations = 0
        self._batch_reservations = 0
        self.terminal_failures = 0
        self.delivered_audit_ids: set[str] = set()
        self._delivered_lock = threading.Lock()
        if auto_start:
            self.start()

    # ------------------------------------------------------------------ life

    def start(self) -> None:
        if self._workers:
            return
        for index in range(self.limits.sender_workers):
            worker = threading.Thread(
                target=self._sender_loop,
                args=(index,),
                name=f"{self.name}:audit-sender-{index}",
                daemon=True,
            )
            worker.start()
            self._workers.append(worker)

    def shutdown(self, timeout: float = 2.0) -> None:
        self._stop.set()
        for worker in self._workers:
            worker.join(timeout=timeout)
        self._workers.clear()
        close = getattr(self.transport, "close", None)
        if callable(close):
            close()

    # ------------------------------------------------------------ capacity

    def reserve_critical(self) -> tuple[int, int]:
        """Reserve room for one terminal event and one critical batch."""

        with self._capacity_lock:
            projected_events = self.ledger.event_count + self._event_reservations
            if projected_events >= self.limits.max_audit_events:
                raise CapacityExceeded(
                    "audit_events",
                    self.limits.max_audit_events,
                    self.ledger.event_count,
                )
            outstanding = (
                self.critical_queue.outstanding() + self._batch_reservations
            )
            if outstanding >= self.limits.max_pending_batches:
                raise CapacityExceeded(
                    "pending_batches[critical]",
                    self.limits.max_pending_batches,
                    self.critical_queue.outstanding(),
                )
            self._event_reservations += 1
            self._batch_reservations += 1
            return (self._event_reservations, self._batch_reservations)

    def _consume_reservation(self) -> None:
        with self._capacity_lock:
            self._event_reservations = max(0, self._event_reservations - 1)
            self._batch_reservations = max(0, self._batch_reservations - 1)

    # ------------------------------------------------------------- requests

    def begin_audit(
        self,
        audit_id: str,
        identity: Any,
        request: Any,
        *,
        now_ns: int | None = None,
        source_ips: tuple[str, ...] = (),
        user_agent: str = "kube-apiserver",
    ) -> RequestAuditState:
        endpoint = self.registry.active
        state = self.ledger.begin(
            audit_id,
            identity,
            request,
            endpoint.policy_generation,
            now_ns=self.clock.now_ns() if now_ns is None else now_ns,
            monotonic_now=self.clock.now(),
            source_ips=source_ips,
            user_agent=user_agent,
        )
        self.metrics.incr("audit_requests_begun")
        return state

    def register_delivery_waiter(self, audit_id: str) -> _DeliveryWaiter:
        waiter = _DeliveryWaiter()
        with self._waiters_lock:
            self._waiters[audit_id] = waiter
        return waiter

    def remove_delivery_waiter(self, audit_id: str) -> None:
        with self._waiters_lock:
            self._waiters.pop(audit_id, None)

    def await_delivery(self, audit_id: str, timeout_s: float) -> str:
        with self._waiters_lock:
            waiter = self._waiters.get(audit_id)
        if waiter is None:
            return "missing_waiter"
        if not waiter.event.wait(timeout=max(0.0, timeout_s)):
            return "timeout"
        return waiter.outcome

    def _notify_audit_ids(self, audit_ids: tuple[str, ...], outcome: str, ack: BatchAck) -> None:
        with self._waiters_lock:
            waiters = [(aid, self._waiters.get(aid)) for aid in audit_ids]
        for audit_id, waiter in waiters:
            if waiter is None:
                continue
            waiter.outcome = outcome
            waiter.ack = ack
            waiter.event.set()
            if outcome == "delivered":
                with self._delivered_lock:
                    self.delivered_audit_ids.add(audit_id)

    def commit_critical(
        self,
        state: RequestAuditState,
        *,
        status_code: int,
        reason: str,
        reservation: tuple[int, int] | None = None,
        now_ns: int | None = None,
    ) -> CommitReceipt:
        """Finalize the pair and atomically enqueue the critical batch."""

        try:
            terminal = self.ledger.finalize(
                state,
                status_code=status_code,
                reason=reason,
                now_ns=self.clock.now_ns() if now_ns is None else now_ns,
            )
            events = state.stage_events()
            endpoint = self.registry.active
            envelope = BatchEnvelope.create(
                events,
                endpoint_generation=endpoint.generation,
                policy_generation=state.policy_generation,
                created_monotonic=self.clock.now(),
                lane="critical",
            )
            self.critical_queue.enqueue(envelope)
            state.committed_batch_id = envelope.batch_id
            state.delivery_state = "committed"
            self.metrics.incr("critical_pairs_committed")
            self.metrics.incr("audit_events_recorded", len(events))
            self.metrics.gauge(
                "critical_pending_batches", self.critical_queue.outstanding()
            )
            return CommitReceipt(
                audit_id=state.audit_id,
                batch_id=envelope.batch_id,
                endpoint_generation=envelope.endpoint_generation,
                event_keys=envelope.event_keys,
            )
        finally:
            if reservation is not None:
                self._consume_reservation()

    def submit_read_audit(
        self,
        audit_id: str,
        identity: Any,
        request: Any,
        *,
        status_code: int = 200,
        reason: str = "OK",
        now_ns: int | None = None,
        source_ips: tuple[str, ...] = (),
        user_agent: str = "kube-apiserver",
    ) -> bool:
        """Best-effort read audit pair on the independent read lane.

        Returns True when the pair was queued, False when the bounded read
        lane is full (the drop is counted, never silent and never blocks).
        """

        try:
            now = self.clock.now_ns() if now_ns is None else now_ns
            received = AuditEvent(
                audit_id=audit_id,
                stage=AuditStage.REQUEST_RECEIVED,
                identity=identity,
                request=request,
                timestamp_ns=now,
                received_timestamp_ns=now,
                policy_generation=self.registry.active.policy_generation,
                source_ips=source_ips,
                user_agent=user_agent,
            )
            completed = AuditEvent(
                audit_id=audit_id,
                stage=AuditStage.RESPONSE_COMPLETE,
                identity=identity,
                request=request,
                timestamp_ns=now + 1,
                received_timestamp_ns=now,
                policy_generation=received.policy_generation,
                source_ips=source_ips,
                user_agent=user_agent,
                response_status=status_code,
                response_reason=reason,
            )
            endpoint = self.registry.active
            envelope = BatchEnvelope.create(
                (received, completed),
                endpoint_generation=endpoint.generation,
                policy_generation=received.policy_generation,
                created_monotonic=self.clock.now(),
                lane="read",
            )
            self.read_queue.enqueue(envelope)
            self.metrics.incr("read_audit_pairs_queued")
            self.metrics.gauge("read_pending_batches", self.read_queue.outstanding())
            return True
        except CapacityExceeded:
            self.metrics.incr("read_audit_batches_dropped")
            self.metrics.incr("read_audit_events_dropped", 2)
            return False

    # -------------------------------------------------------------- sender

    def _sender_loop(self, worker_id: int) -> None:
        while not self._stop.is_set():
            pending = self.critical_queue.take_next(timeout=0.05)
            queue = self.critical_queue
            if pending is None:
                pending = self.read_queue.take_next(timeout=0.05)
                queue = self.read_queue
            if pending is None:
                continue
            self._send_one(pending, queue)

    def _send_one(self, pending: PendingBatch, queue: BatchQueue) -> None:
        envelope = pending.envelope
        endpoint = self.registry.get(envelope.endpoint_generation)
        if endpoint is None:
            queue.resolve_inflight(pending)
            queue.requeue(
                pending,
                f"unknown endpoint generation {envelope.endpoint_generation}",
                backoff_s=self.limits.retry_backoff_initial_s,
                now=self.clock.now(),
            )
            return

        # Generation fence at the send boundary: a batch sealed under a
        # retired generation is regenerated under the active generation
        # instead of being transmitted to the old/new endpoint.
        if not self.registry.is_active(envelope.endpoint_generation):
            self._regenerate_to_active(
                pending, queue, reason="rotation-fence-before-send"
            )
            return

        try:
            with self.pool.slot(
                envelope.endpoint_generation, timeout=0.05
            ):
                started = time.monotonic()
                ack = self.transport.send(endpoint, envelope)
                self.metrics.observe_latency(time.monotonic() - started)
        except CapacityExceeded:
            # Connection pool saturated: back off and retry; hard cap holds.
            queue.requeue(
                pending,
                "connection pool saturated",
                backoff_s=self.limits.retry_backoff_initial_s,
                now=self.clock.now(),
            )
            self.metrics.incr("connection_slot_backoff")
            return
        except WebhookUnavailable as exc:
            self.circuit.record_failure()
            self.metrics.incr("batch_send_failures")
            backoff = min(
                self.limits.retry_backoff_max_s,
                self.limits.retry_backoff_initial_s * (2 ** min(pending.attempts, 6)),
            )
            if not self.registry.is_active(envelope.endpoint_generation):
                self._regenerate_to_active(pending, queue, reason=str(exc))
            else:
                queue.requeue(pending, str(exc), backoff_s=backoff, now=self.clock.now())
            return
        except Exception as exc:  # defensive: sender must never die
            self.circuit.record_failure()
            self.metrics.incr("batch_send_errors")
            queue.requeue(
                pending,
                f"unexpected {type(exc).__name__}: {exc}",
                backoff_s=self.limits.retry_backoff_max_s,
                now=self.clock.now(),
            )
            return

        if ack.is_success:
            queue.mark_acked(pending, ack)
            self.circuit.record_success()
            self.metrics.incr(
                "batches_delivered", 1 if ack.status == "accepted" else 0
            )
            self.metrics.incr("batches_duplicate", 1 if ack.status == "duplicate" else 0)
            self.metrics.incr("audit_events_delivered", len(envelope.events))
            for audit_id in envelope.audit_ids:
                state = self.ledger.get(audit_id)
                if state is not None:
                    state.delivery_state = "delivered"
                    state.delivered_generations.add(envelope.endpoint_generation)
            self._notify_audit_ids(envelope.audit_ids, "delivered", ack)
            self.metrics.gauge(
                "critical_pending_batches", self.critical_queue.outstanding()
            )
            self.metrics.gauge("read_pending_batches", self.read_queue.outstanding())
            return

        if ack.status == "stale_generation":
            self.metrics.incr("batches_stale_fenced")
            self._regenerate_to_active(pending, queue, reason=ack.error_code or "STALE_GENERATION")
            return

        # Non-retryable receiver rejection (correlation conflict etc.).
        queue.fail_terminal(pending, ack.error_message or ack.status)
        self.terminal_failures += 1
        self.metrics.incr("batches_rejected_terminal")
        self._notify_audit_ids(envelope.audit_ids, "rejected", ack)

    def _regenerate_to_active(
        self, pending: PendingBatch, queue: BatchQueue, *, reason: str
    ) -> None:
        """Fence an old-generation batch and re-seal its events under active."""

        old_envelope = pending.envelope
        active = self.registry.active
        queue.resolve_inflight(pending)
        try:
            new_envelope = BatchEnvelope.create(
                old_envelope.events,
                endpoint_generation=active.generation,
                policy_generation=old_envelope.policy_generation,
                created_monotonic=self.clock.now(),
                lane=old_envelope.lane,
            )
            target_queue = (
                self.critical_queue if old_envelope.lane == "critical" else self.read_queue
            )
            target_queue.enqueue(new_envelope)
            self.metrics.incr("batches_generation_regenerated")
            self.metrics.incr("events_redelivered_under_new_generation", len(new_envelope.events))
        except CapacityExceeded:
            # Extremely unlikely: the fenced batch just freed one slot. Put
            # the old batch back for retry rather than losing events.
            queue.requeue(
                pending,
                f"regeneration capacity failure after {reason}",
                backoff_s=self.limits.retry_backoff_initial_s,
                now=self.clock.now(),
            )

    # ------------------------------------------------------------- rotation

    def rotate(
        self,
        new_endpoint: WebhookEndpoint,
        *,
        deadline_s: float | None = None,
        probe_timeout_s: float | None = None,
    ) -> RotationResult:
        """Switch endpoint/certificate generation and converge within deadline."""

        deadline = deadline_s or self.limits.rotation_deadline_s
        probe_timeout = probe_timeout_s or min(1.0, deadline)
        record = self.registry.begin_rotation(new_endpoint)
        started = self.clock.now()
        self.metrics.incr("rotations_started")

        # Count old-generation batches still outstanding at the switch. The
        # send boundary regenerates each of them under the active generation
        # (see _send_one); rotation itself never re-enqueues in bulk, which
        # avoids racing the bounded queues under load.
        fenced_batches = sum(
            queue.count_generation(record.old_generation)
            for queue in (self.critical_queue, self.read_queue)
        )
        redelivered_events = 0

        # Give in-flight old-generation sends a bounded moment to finish;
        # transport timeouts guarantee they cannot hang past read_timeout.
        quiesce_deadline = started + min(0.25, deadline / 4)
        while self.clock.now() < quiesce_deadline:
            old_inflight = self.critical_queue.inflight_for_generation(
                record.old_generation
            ) + self.read_queue.inflight_for_generation(record.old_generation)
            if not old_inflight:
                break
            time.sleep(0.005)

        probe_ok = False
        try:
            probe_ok = bool(
                self.transport.healthcheck(new_endpoint, timeout=probe_timeout)
            )
        except Exception:
            probe_ok = False
        if probe_ok:
            self.circuit.record_success()
        else:
            self.circuit.record_failure()

        elapsed = self.clock.now() - started
        converged = probe_ok and elapsed <= deadline
        reason = "ok" if converged else (
            "new endpoint probe failed" if not probe_ok else "deadline exceeded"
        )
        redelivered_events = self.metrics.counter(
            "events_redelivered_under_new_generation"
        )
        result = self.registry.complete_rotation(
            record,
            converged=converged,
            reason=reason,
            probe_ok=probe_ok,
            fenced_batches=fenced_batches,
            redelivered_events=redelivered_events,
        )
        result.deadline_s = deadline
        self.metrics.gauge("rotation_convergence_seconds", record.elapsed_s or elapsed)
        self.metrics.incr("rotations_converged" if converged else "rotations_failed")
        return result

    # ---------------------------------------------------------------- drain

    def drain(self, timeout_s: float = 5.0) -> DrainReport:
        critical_ok = self.critical_queue.wait_drained(timeout_s)
        read_ok = self.read_queue.wait_drained(max(0.1, timeout_s / 2))
        with self._delivered_lock:
            delivered = len(self.delivered_audit_ids)
        return DrainReport(
            ok=critical_ok and self.terminal_failures == 0,
            timeout_s=timeout_s,
            critical_outstanding=self.critical_queue.outstanding(),
            read_outstanding=self.read_queue.outstanding(),
            terminal_failures=self.terminal_failures,
            delivered_audit_ids=delivered,
        )

    def memory_snapshot(self) -> dict[str, Any]:
        """Logical memory usage versus every hard cap."""

        ledger_snap = self.ledger.snapshot()
        return {
            "ledger": ledger_snap,
            "critical_queue": self.critical_queue.snapshot(),
            "read_queue": self.read_queue.snapshot(),
            "connection_pool": self.pool.snapshot(),
            "waiters": self.waiters.snapshot(),
            "circuit": self.circuit.snapshot(),
            "metrics": self.metrics.snapshot(),
            "caps": {
                "max_audit_events": self.limits.max_audit_events,
                "max_pending_batches": self.limits.max_pending_batches,
                "max_webhook_connections": self.limits.max_webhook_connections,
                "max_waiting_requests": self.limits.max_waiting_requests,
                "max_read_queue_events": self.limits.max_read_queue_events,
                "max_read_pending_batches": self.limits.max_read_pending_batches,
            },
        }
