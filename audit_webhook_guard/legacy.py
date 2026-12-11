"""Defective legacy behaviour reproduced as deterministic attack scripts.

This module is the *buggy reference*: it deliberately implements the three
failure modes from the incident so the acceptance oracle can prove the
scenario is real and that the guarded model eliminates every violation:

1. late-bound mutable context + generation-less batch routing -> an old
   batch submitted after rotation is serialized with the *new* request's
   audit id/identity and merged positionally into another request's slot;
2. fire-and-forget audit with a bounded terminal buffer -> buffer full drops
   ResponseComplete events while every write client receives success, so
   some writes have only the RequestReceived half;
3. synchronous, lock-serialized webhook calls without timeouts against a
   disconnected/hung endpoint -> one replica blocks all requests including
   read-only traffic.

Nothing here is used by the guarded pipeline; it exists as the attack
reproduction half of the validator.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .model import IdentitySnapshot, RequestRef


# --------------------------------------------------------------------- 1


@dataclass
class LegacyContext:
    audit_id: str
    identity: IdentitySnapshot
    request: RequestRef


@dataclass
class LegacyRecord:
    """A mutable legacy audit record.

    ``true_*`` fields are the origin facts kept only for post-mortem
    analysis. The wire fields are (wrongly) bound at flush time from the
    forwarder's single shared current context.
    """

    true_audit_id: str
    true_identity: IdentitySnapshot
    true_request: RequestRef
    stage: str
    response_status: int | None = None
    wire_audit_id: str = ""
    wire_identity: dict[str, Any] | None = None
    wire_request: dict[str, Any] | None = None

    @classmethod
    def origin(
        cls,
        ctx: LegacyContext,
        stage: str,
        *,
        status: int | None = None,
    ) -> "LegacyRecord":
        return cls(
            true_audit_id=ctx.audit_id,
            true_identity=ctx.identity,
            true_request=ctx.request,
            stage=stage,
            response_status=status,
        )

    def late_bind(self, ctx: LegacyContext) -> dict[str, Any]:
        # BUG: the record is serialized under whoever is "current" at flush.
        self.wire_audit_id = ctx.audit_id
        self.wire_identity = ctx.identity.canonical()
        self.wire_request = ctx.request.canonical()
        return {
            "auditID": self.wire_audit_id,
            "stage": self.stage,
            "responseStatus": self.response_status,
            "user": self.wire_identity,
            "request": self.wire_request,
        }


class LegacyReceiver:
    """Generation-less receiver that merges events into audit slots."""

    def __init__(self) -> None:
        self.batches: list[dict[str, Any]] = []
        self.slots: dict[str, list[dict[str, Any]]] = {}

    def post(self, wire_batch: dict[str, Any]) -> None:
        # BUG: no generation fencing, no correlation validation, positional
        # append into the slot named by the (possibly wrong) wire audit id.
        self.batches.append(wire_batch)
        for event in wire_batch["events"]:
            self.slots.setdefault(event["auditID"], []).append(event)


class LegacyBatchForwarder:
    """Fire-and-forget batcher with a single mutable current context."""

    def __init__(self, receiver: LegacyReceiver):
        self.receiver = receiver
        self.current: LegacyContext | None = None
        self.pending: list[LegacyRecord] = []
        self.batches: list[dict[str, Any]] = []
        self.flushed_records: list[LegacyRecord] = []
        self.url = "https://webhook-old.example/audit"
        self.active_generation = 1
        self.batch_created_generation: int | None = None

    def set_context(self, ctx: LegacyContext) -> None:
        self.current = ctx

    def buffer(self, record: LegacyRecord) -> None:
        if self.batch_created_generation is None:
            self.batch_created_generation = self.active_generation
        self.pending.append(record)

    def rotate(self, url: str, generation: int) -> None:
        # BUG: the client base URL/generation moves to the new endpoint but
        # the already-accumulated batch is not pinned or fenced.
        self.url = url
        self.active_generation = generation

    def flush(self) -> dict[str, Any]:
        if self.current is None:
            raise RuntimeError("legacy forwarder has no current context")
        events = [record.late_bind(self.current) for record in self.pending]
        wire_batch = {
            "batchId": f"legacy-batch-{len(self.batches) + 1}",
            "url": self.url,
            "sentGeneration": self.active_generation,
            "sealedGeneration": self.batch_created_generation,
            "events": events,
        }
        self.receiver.post(wire_batch)
        self.batches.append(wire_batch)
        self.flushed_records.extend(self.pending)
        self.pending.clear()
        self.batch_created_generation = None
        return wire_batch


def reproduce_cross_request_rotation() -> dict[str, Any]:
    receiver = LegacyReceiver()
    forwarder = LegacyBatchForwarder(receiver)
    identity_a = IdentitySnapshot(username="alice", uid="u-alice", groups=("system:masters",))
    identity_b = IdentitySnapshot(username="bob", uid="u-bob", groups=("developers",))
    ref_a = RequestRef(
        method="POST",
        verb="create",
        uri="/api/v1/namespaces/default/secrets/db-creds",
        resource="secrets",
        namespace="default",
        name="db-creds",
    )
    ref_b = RequestRef(
        method="PUT",
        verb="update",
        uri="/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/admin",
        resource="clusterrolebindings",
        name="admin",
        api_version="rbac.authorization.k8s.io/v1",
    )
    ctx_a = LegacyContext("audit-request-A", identity_a, ref_a)
    ctx_b = LegacyContext("audit-request-B", identity_b, ref_b)

    forwarder.set_context(ctx_a)
    forwarder.buffer(LegacyRecord.origin(ctx_a, "RequestReceived"))
    forwarder.buffer(LegacyRecord.origin(ctx_a, "ResponseComplete", status=201))

    # Certificate/endpoint rotation takes effect while the old batch is pending.
    forwarder.rotate("https://webhook-new.example/audit", generation=2)

    # Request B is processed and overwrites the shared context before flush.
    forwarder.set_context(ctx_b)
    stale_batch = forwarder.flush()

    # B's own batch is emitted afterwards.
    forwarder.set_context(ctx_b)
    forwarder.buffer(LegacyRecord.origin(ctx_b, "RequestReceived"))
    forwarder.buffer(LegacyRecord.origin(ctx_b, "ResponseComplete", status=200))
    forwarder.flush()

    misattributed = [
        {
            "originAudit": record.true_audit_id,
            "stage": record.stage,
            "writtenAudit": record.wire_audit_id,
            "writtenUser": (record.wire_identity or {}).get("username"),
            "originUser": record.true_identity.username,
            "writtenUri": (record.wire_request or {}).get("uri"),
            "originUri": record.true_request.uri,
        }
        for record in forwarder.flushed_records
        if record.wire_audit_id != record.true_audit_id
    ]
    slot_b_events = receiver.slots.get("audit-request-B", [])
    stolen_into_b = [
        record
        for record in forwarder.flushed_records
        if record.true_audit_id == ctx_a.audit_id
        and record.wire_audit_id == ctx_b.audit_id
    ]
    b_terminal_statuses = sorted(
        {
            event.get("responseStatus")
            for event in slot_b_events
            if event["stage"] == "ResponseComplete"
        }
    )
    b_stage_counts: dict[str, int] = {}
    for event in slot_b_events:
        b_stage_counts[event["stage"]] = b_stage_counts.get(event["stage"], 0) + 1
    stale_to_new = [
        batch
        for batch in receiver.batches
        if batch["sealedGeneration"] == 1 and batch["sentGeneration"] == 2
        and "webhook-new" in batch["url"]
    ]
    return {
        "scenario": "cross-request-stale-batch-rotation",
        "observed": True,
        "misattributed_records": len(misattributed),
        "stolen_A_records_written_into_B_slot": len(stolen_into_b),
        "slot_audit_B_event_count": len(slot_b_events),
        "slot_audit_B_stage_counts": b_stage_counts,
        "slot_audit_B_terminal_statuses": b_terminal_statuses,
        "stale_batches_accepted_by_new_endpoint": len(stale_to_new),
        "examples": misattributed[:2],
        "violation_classes": {
            "identity_or_phase_written_to_another_request": len(misattributed) > 0,
            "stale_generation_accepted_after_switch": len(stale_to_new) > 0,
            "duplicate_or_conflicting_stage_in_target_slot": (
                b_stage_counts.get("ResponseComplete", 0) > 1
                or len(b_terminal_statuses) > 1
            ),
        },
    }


# --------------------------------------------------------------------- 2


@dataclass
class LegacyOverloadResult:
    writes: int
    client_successes: int
    received_recorded: int
    complete_audits: int
    partial_only_audits: int
    missing_audit: int
    terminal_dropped_silently: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario": "buffer-full-partial-audit-success",
            "observed": (
                self.client_successes > 0
                and (self.partial_only_audits > 0 or self.missing_audit > 0)
            ),
            "writes": self.writes,
            "clientSuccesses": self.client_successes,
            "receivedStagesRecorded": self.received_recorded,
            "completeAudits": self.complete_audits,
            "partialOnlyAudits": self.partial_only_audits,
            "missingAudit": self.missing_audit,
            "terminalDroppedSilently": self.terminal_dropped_silently,
            "unauditedSuccesses": self.client_successes - self.complete_audits,
            "violation_classes": {
                "partial_audit_with_client_success": self.partial_only_audits > 0,
                "silent_terminal_drop": self.terminal_dropped_silently > 0,
                "success_without_complete_audit": (
                    self.client_successes - self.complete_audits
                )
                > 0,
            },
        }


def reproduce_buffer_overflow_partial_success(
    *, writes: int = 12, terminal_buffer_capacity: int = 6
) -> LegacyOverloadResult:
    """Deterministic reconstruction of the buffer-full incident.

    The RequestReceived half for every write is sealed into a batch that is
    delivered before the overload window. The ResponseComplete half enters a
    bounded fire-and-forget buffer; the slow webhook stops draining and the
    buffer fills. Late terminal events are dropped with no signal to the
    request handler, which has already returned success.
    """

    receiver = LegacyReceiver()
    identities = {
        i: IdentitySnapshot(username=f"user-{i}", uid=f"u-{i}", groups=("developers",))
        for i in range(writes)
    }
    refs = {
        i: RequestRef(
            method="PATCH",
            verb="patch",
            uri=f"/api/v1/namespaces/ns{i}/configmaps/cm-{i}",
            resource="configmaps",
            namespace=f"ns{i}",
            name=f"cm-{i}",
        )
        for i in range(writes)
    }
    audit_ids = [f"audit-write-{i:03d}" for i in range(writes)]

    # First half: all RequestReceived events are batched and delivered.
    received_events = [
        LegacyRecord.origin(
            LegacyContext(audit_ids[i], identities[i], refs[i]),
            "RequestReceived",
        ).late_bind(LegacyContext(audit_ids[i], identities[i], refs[i]))
        for i in range(writes)
    ]
    receiver.post(
        {"batchId": "legacy-received-batch", "events": received_events}
    )

    # Second half: bounded terminal buffer with a slow/stopped flusher.
    terminal_buffer: list[dict[str, Any]] = []
    terminal_dropped = 0
    queued_terminal_audits: set[str] = set()
    for i in range(writes):
        ctx = LegacyContext(audit_ids[i], identities[i], refs[i])
        record = LegacyRecord.origin(ctx, "ResponseComplete", status=200)
        wire = record.late_bind(ctx)
        if len(terminal_buffer) >= terminal_buffer_capacity:
            # BUG: non-blocking enqueue failure is swallowed; client already
            # received success.
            terminal_dropped += 1
            continue
        terminal_buffer.append(wire)
        queued_terminal_audits.add(audit_ids[i])

    # Eventually the flusher drains the buffered terminals (webhook recovers).
    if terminal_buffer:
        receiver.post({"batchId": "legacy-terminal-batch", "events": terminal_buffer})

    complete = 0
    partial = 0
    missing = 0
    for audit_id in audit_ids:
        stages = {event["stage"] for event in receiver.slots.get(audit_id, [])}
        if {"RequestReceived", "ResponseComplete"} <= stages:
            complete += 1
        elif "RequestReceived" in stages:
            partial += 1
        else:
            missing += 1

    return LegacyOverloadResult(
        writes=writes,
        client_successes=writes,  # legacy handler is fire-and-forget
        received_recorded=writes,
        complete_audits=complete,
        partial_only_audits=partial,
        missing_audit=missing,
        terminal_dropped_silently=terminal_dropped,
    )


# --------------------------------------------------------------------- 3


class HangWebhook:
    """A webhook whose connection is dead but whose calls block forever."""

    def __init__(self, gate: threading.Event):
        self.gate = gate
        self.calls = 0
        self.lock = threading.Lock()

    def post(self) -> None:
        with self.lock:
            self.calls += 1
        # No timeout anywhere in the legacy client.
        self.gate.wait()


class LegacyBlockingReplica:
    """Replica whose audit send is synchronous and globally serialized."""

    def __init__(self, webhook: HangWebhook):
        self.webhook = webhook
        self.send_lock = threading.Lock()
        self.completed: list[int] = []
        self.completed_lock = threading.Lock()

    def handle_read(self, index: int, deadline_event: threading.Event) -> None:
        # The audit call happens on the request path behind a global lock.
        with self.send_lock:
            self.webhook.post()
        with self.completed_lock:
            self.completed.append(index)
        deadline_event.set()


@dataclass
class BlockingReadResult:
    reads: int
    completed_within_window: int
    timed_out_caller_side: int
    window_s: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario": "disconnected-webhook-blocks-all-requests",
            "observed": self.completed_within_window == 0,
            "reads": self.reads,
            "completedWithinWindow": self.completed_within_window,
            "timedOutCallerSide": self.timed_out_caller_side,
            "windowSeconds": self.window_s,
            "readSuccessRateInWindow": (
                self.completed_within_window / self.reads if self.reads else 0.0
            ),
            "violation_classes": {
                "read_traffic_blocked_by_audit_webhook": (
                    self.completed_within_window / self.reads < 0.999
                )
            },
        }


def reproduce_blocking_reads(
    *, reads: int = 12, window_s: float = 0.6
) -> BlockingReadResult:
    gate = threading.Event()
    webhook = HangWebhook(gate)
    replica = LegacyBlockingReplica(webhook)
    done = threading.Event()
    threads: list[threading.Thread] = []
    for index in range(reads):
        thread = threading.Thread(
            target=replica.handle_read,
            args=(index, done),
            name=f"legacy-read-{index}",
            daemon=True,
        )
        thread.start()
        threads.append(thread)

    time.sleep(window_s)
    completed = len(replica.completed)
    # Release the hung webhook so daemon threads can finish and the process
    # can exit cleanly.
    gate.set()
    for thread in threads:
        thread.join(timeout=2.0)
    return BlockingReadResult(
        reads=reads,
        completed_within_window=completed,
        timed_out_caller_side=reads - completed,
        window_s=window_s,
    )


# --------------------------------------------------------------------- all


@dataclass
class LegacyIncidentReport:
    cross_request: dict[str, Any] = field(default_factory=dict)
    partial_audit: dict[str, Any] = field(default_factory=dict)
    blocking_reads: dict[str, Any] = field(default_factory=dict)

    @property
    def reproduced(self) -> bool:
        classes = (
            self.cross_request.get("violation_classes", {}),
            self.partial_audit.get("violation_classes", {}),
            self.blocking_reads.get("violation_classes", {}),
        )
        return all(any(values.values()) for values in classes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "reproduced": self.reproduced,
            "crossRequestRotation": self.cross_request,
            "bufferOverflowPartialAudit": self.partial_audit,
            "blockingReads": self.blocking_reads,
        }


def run_legacy_reproduction() -> LegacyIncidentReport:
    return LegacyIncidentReport(
        cross_request=reproduce_cross_request_rotation(),
        partial_audit=reproduce_buffer_overflow_partial_success().to_dict(),
        blocking_reads=reproduce_blocking_reads().to_dict(),
    )
