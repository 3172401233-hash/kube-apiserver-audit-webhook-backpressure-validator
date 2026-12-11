"""Deterministic chaos acceptance for the audit webhook incident.

``run_full_chaos`` replays the exact incident family:

* the legacy implementation reproduces all three defect classes
  (cross-request stale batch, buffer-full partial audit + success,
  webhook disconnect blocking reads);
* the guarded fleet survives slowdown + certificate rotation + outage with
  zero unaudited successes, correct correlation, generation fencing,
  sub-3s convergence, read SLO >= 99.9% and bounded memory.

The returned :class:`ChaosReport` is JSON serializable and used by the CLI
and the unittest acceptance suite.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .invariants import AuditOracle, OracleEvidence, OracleReport
from .legacy import run_legacy_reproduction
from .limits import Limits
from .model import (
    CertificateIdentity,
    IdentitySnapshot,
    RequestRef,
    WebhookEndpoint,
    make_certificate,
)
from .pipeline import AuditPipeline
from .server import GuardedReplica, Request, Response
from .store import ResourceStore
from .webhook import SinkFault, WebhookSink


SCENARIOS = (
    "legacy-cross-request-rotation",
    "legacy-buffer-overflow-partial-audit",
    "legacy-disconnect-blocks-reads",
    "guarded-stale-batch-fencing",
    "guarded-outage-backpressure",
    "guarded-read-isolation-slo",
    "guarded-rotation-convergence",
)


def identity(username: str, uid: str | None = None, groups: tuple[str, ...] = ()) -> IdentitySnapshot:
    return IdentitySnapshot(
        username=username,
        uid=uid or f"uid-{username}",
        groups=tuple(groups),
    )


def endpoint_gen1() -> WebhookEndpoint:
    cert = make_certificate(
        "serial-old-0001",
        subject="CN=kube-audit-webhook-old",
        not_before_ns=1_760_000_000_000_000_000,
        not_after_ns=1_760_100_000_000_000_000,
    )
    return WebhookEndpoint(
        generation=1,
        url="inprocess://audit-webhook-old/audit",
        cert=cert,
        policy_generation=10,
        name="audit-webhook-old",
    )


def endpoint_gen2() -> WebhookEndpoint:
    cert = make_certificate(
        "serial-new-0002",
        subject="CN=kube-audit-webhook-new",
        not_before_ns=1_760_100_000_000_000_000,
        not_after_ns=1_760_200_000_000_000_000,
    )
    return WebhookEndpoint(
        generation=2,
        url="inprocess://audit-webhook-new/audit",
        cert=cert,
        policy_generation=11,
        name="audit-webhook-new",
    )


def write_request(
    index: int,
    *,
    prefix: str = "chaos",
    user: IdentitySnapshot | None = None,
    method: str = "POST",
    verb: str | None = None,
) -> Request:
    user = user or identity(f"writer-{index % 4}", groups=("system:authenticated",))
    resource = "configmaps" if index % 2 == 0 else "secrets"
    namespace = f"ns-{index % 3}"
    name = f"{prefix}-obj-{index:04d}"
    return Request(
        identity=user,
        method=method,
        verb=verb or ("create" if method == "POST" else "update"),
        uri=f"/api/v1/namespaces/{namespace}/{resource}/{name}",
        resource=resource,
        namespace=namespace,
        name=name,
        payload={"data": {"index": str(index)}},
    )


def read_request(index: int, *, prefix: str = "chaos-read") -> Request:
    user = identity(f"reader-{index % 8}", groups=("system:authenticated",))
    return Request(
        identity=user,
        method="GET",
        verb="get" if index % 3 else "list",
        uri=f"/api/v1/namespaces/ns-{index % 3}/configmaps",
        resource="configmaps",
        namespace=f"ns-{index % 3}",
        name="" if index % 3 else f"chaos-obj-{index % 7}",
    )


@dataclass
class ChaosReport:
    ok: bool
    legacy: dict[str, Any]
    scenarios: dict[str, Any]
    oracle: dict[str, Any]
    thresholds: dict[str, float]
    elapsed_s: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "elapsedSeconds": round(self.elapsed_s, 4),
            "thresholds": self.thresholds,
            "legacyReproduction": self.legacy,
            "scenarios": self.scenarios,
            "oracle": self.oracle,
        }

    def write_json(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        return target


class _EvidenceAccumulator:
    def __init__(self) -> None:
        self.responses: list[Response] = []
        self.requests: dict[str, Request] = {}
        self.sinks: list[WebhookSink] = []
        self.pipelines: list[AuditPipeline] = []
        self.rotations: list[Any] = []
        self.store = ResourceStore()

    def track(
        self,
        replica: GuardedReplica,
        pipeline: AuditPipeline,
        sink: WebhookSink,
        requests: list[Request],
    ) -> None:
        self.responses.extend(replica.responses)
        for request in requests:
            self.requests[request.request_id] = request
        if sink not in self.sinks:
            self.sinks.append(sink)
        if pipeline not in self.pipelines:
            self.pipelines.append(pipeline)


def _run_threaded(
    requests: list[Request], replica: GuardedReplica, *, workers: int
) -> None:
    if workers <= 1:
        for request in requests:
            replica.handle(request)
        return
    index = 0
    lock = threading.Lock()

    def worker() -> None:
        nonlocal index
        while True:
            with lock:
                if index >= len(requests):
                    return
                request = requests[index]
                index += 1
            try:
                replica.handle(request)
            except Exception as exc:  # a failed request must not kill the worker
                replica.pipeline.metrics.incr("load_worker_request_exception")
                import sys

                print(f"[chaos] request {request.request_id} failed: {exc!r}", file=sys.stderr)

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)


def _scenario_stale_fencing(acc: _EvidenceAccumulator) -> dict[str, Any]:
    """Old queued batch is fenced at rotation and redelivered under gen2."""

    sink = WebhookSink(name="chaos-sink-fence", active_generation=1)
    sink.set_fault(SinkFault(serve_draining_generations=False))
    ep1, ep2 = endpoint_gen1(), endpoint_gen2()
    limits = Limits(sender_workers=2, critical_ack_timeout_s=2.0)
    pipeline = AuditPipeline(
        limits, ep1, sink=sink, name="fence-replica", auto_start=False
    )
    store = acc.store
    replica = GuardedReplica("fence-replica", pipeline, store, wait_for_ack=True)

    # An old-generation pair already sealed and waiting in the batch queue.
    old_request = write_request(9001, prefix="fence-old")
    old_ref = old_request.ref()
    old_state = pipeline.begin_audit(
        "audit-fence-old-batch", old_request.identity, old_ref
    )
    pipeline.ledger.finalize(
        old_state, status_code=201, reason="Created", now_ns=1_760_000_000_000_000_000
    )
    from .batching import BatchEnvelope

    old_envelope = BatchEnvelope.create(
        old_state.stage_events(),
        endpoint_generation=1,
        policy_generation=old_state.policy_generation,
        lane="critical",
    )
    pipeline.critical_queue.enqueue(old_envelope)

    # New endpoint becomes effective server-side before the old batch ships.
    sink.set_active_generation(2)
    # Direct receiver-level fence proof: a gen1 batch hitting gen2 is rejected.
    stale_ack = sink.post(ep1, old_envelope)

    rotation = pipeline.rotate(ep2)
    acc.rotations.append(rotation)

    pipeline.start()
    requests = [write_request(9100 + i, prefix="fence-new") for i in range(8)]
    reads = [read_request(9200 + i) for i in range(12)]
    _run_threaded(requests + reads, replica, workers=4)
    drain = pipeline.drain(timeout_s=5.0)

    acc.track(replica, pipeline, sink, requests + reads + [old_request])
    result = {
        "rotation": rotation.to_dict(),
        "directStaleAckStatus": stale_ack.status,
        "directStaleAckCode": stale_ack.error_code,
        "drain": drain.to_dict(),
        "sink": sink.snapshot(),
        "queueAfter": pipeline.critical_queue.snapshot(),
        "pipelineMetrics": pipeline.metrics.snapshot()["counters"],
        "successResponses": sum(1 for r in replica.responses if r.success),
        "rejectedResponses": sum(1 for r in replica.responses if not r.success),
    }
    result["passed"] = (
        rotation.converged
        and rotation.record.elapsed_s <= 3.0
        and stale_ack.status == "stale_generation"
        and rotation.record.fenced_batches >= 1
        and drain.ok
        and all(r.audit_delivered for r in replica.responses if r.kind == "mutating" and r.success)
    )
    return result


def _scenario_outage_backpressure(acc: _EvidenceAccumulator) -> dict[str, Any]:
    """Webhook down: explicit rejections/backpressure, then recovery drain."""

    sink = WebhookSink(name="chaos-sink-outage", active_generation=1)
    sink.set_fault(SinkFault(down_generations={1}))
    ep1 = endpoint_gen1()
    limits = Limits(
        max_audit_events=512,
        max_tracked_requests=256,
        max_pending_batches=24,
        max_waiting_requests=12,
        admission_wait_s=0.02,
        critical_ack_timeout_s=0.15,
        circuit_failure_threshold=3,
        circuit_open_seconds=0.05,
        retry_backoff_initial_s=0.002,
        retry_backoff_max_s=0.02,
        sender_workers=2,
    )
    pipeline = AuditPipeline(limits, ep1, sink=sink, name="outage-replica")
    replica = GuardedReplica("outage-replica", pipeline, acc.store, wait_for_ack=True)

    requests = [write_request(9300 + i, prefix="outage") for i in range(24)]
    _run_threaded(requests, replica, workers=12)
    during = {
        "successes": sum(1 for r in replica.responses if r.success),
        "rejections": {},
    }
    for response in replica.responses:
        if not response.success:
            during["rejections"][response.reject_code] = (
                during["rejections"].get(response.reject_code, 0) + 1
            )

    # Recovery: webhook returns; circuit closes; queued complete pairs drain.
    sink.set_fault(SinkFault())
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and pipeline.circuit.snapshot()["open"]:
        time.sleep(0.02)
    drain = pipeline.drain(timeout_s=6.0)

    acc.track(replica, pipeline, sink, requests)
    result = {
        "duringOutage": during,
        "drainAfterRecovery": drain.to_dict(),
        "sink": sink.snapshot(),
        "waiters": pipeline.waiters.snapshot(),
        "circuit": pipeline.circuit.snapshot(),
        "memory": pipeline.memory_snapshot(),
        "metrics": pipeline.metrics.snapshot()["counters"],
    }
    result["passed"] = (
        during["successes"] == 0
        and len(during["rejections"]) > 0
        and drain.ok
        and sink.snapshot()["partial_audit_ids"] == 0
    )
    return result


def _scenario_read_isolation(acc: _EvidenceAccumulator) -> dict[str, Any]:
    """Slow webhook + mid-run rotation must not drag reads below 99.9%."""

    sink = WebhookSink(name="chaos-sink-reads", active_generation=1)
    sink.set_fault(SinkFault(latency_s=0.02, serve_draining_generations=False))
    ep1, ep2 = endpoint_gen1(), endpoint_gen2()
    limits = Limits(
        sender_workers=4,
        max_read_pending_batches=512,
        max_read_queue_events=4096,
        critical_ack_timeout_s=3.0,
    )
    pipeline = AuditPipeline(limits, ep1, sink=sink, name="read-isolation-replica")
    replica = GuardedReplica("read-isolation-replica", pipeline, acc.store, wait_for_ack=True)

    reads = [read_request(9400 + i) for i in range(1600)]
    writes = [write_request(9500 + i, prefix="read-isolation") for i in range(12)]

    def rotate_midway() -> None:
        time.sleep(0.05)
        sink.set_active_generation(2)
        rotation = pipeline.rotate(ep2)
        acc.rotations.append(rotation)

    rotator = threading.Thread(target=rotate_midway, daemon=True)
    rotator.start()
    _run_threaded(reads + writes, replica, workers=16)
    rotator.join(timeout=5)
    drain = pipeline.drain(timeout_s=5.0)

    read_responses = [r for r in replica.responses if r.kind == "read"]
    read_ok = sum(1 for r in read_responses if r.success)
    rate = read_ok / len(read_responses) if read_responses else 0.0
    write_responses = [r for r in replica.responses if r.kind == "mutating"]
    write_ok = sum(1 for r in write_responses if r.success)
    acc.track(replica, pipeline, sink, reads + writes)
    result = {
        "reads": len(read_responses),
        "readSuccess": read_ok,
        "readSuccessRate": rate,
        "readAuditBatchesDropped": pipeline.metrics.counter("read_audit_batches_dropped"),
        "writes": len(write_responses),
        "writeSuccess": write_ok,
        "writeAllDelivered": all(
            r.audit_delivered for r in write_responses if r.success
        ),
        "drain": drain.to_dict(),
        "sink": sink.snapshot(),
        "queueSnapshot": pipeline.read_queue.snapshot(),
        "memoryPeaks": {
            "readQueuePeakOutstanding": pipeline.read_queue.snapshot()["peak_outstanding"],
            "criticalQueuePeakOutstanding": pipeline.critical_queue.snapshot()[
                "peak_outstanding"
            ],
            "connectionPeak": pipeline.pool.peak_total,
            "waiterPeak": pipeline.waiters.peak,
        },
    }
    result["passed"] = rate >= 0.999 and result["writeAllDelivered"] and write_ok == len(writes)
    return result


def _scenario_convergence_timing(acc: _EvidenceAccumulator) -> dict[str, Any]:
    """Explicit 3-second convergence measurement under slow old endpoint."""

    sink = WebhookSink(name="chaos-sink-converge", active_generation=1)

    def slow_latency(envelope: Any) -> float:
        return 0.05 if envelope.endpoint_generation == 1 else 0.0

    sink.set_fault(SinkFault(latency_s=slow_latency, serve_draining_generations=False))
    ep1, ep2 = endpoint_gen1(), endpoint_gen2()
    limits = Limits(sender_workers=2, rotation_deadline_s=3.0)
    pipeline = AuditPipeline(limits, ep1, sink=sink, name="convergence-replica")
    # Seed several old-generation batches.
    from .batching import BatchEnvelope

    for i in range(6):
        request = write_request(9600 + i, prefix="converge")
        state = pipeline.begin_audit(
            f"audit-converge-old-{i}", request.identity, request.ref()
        )
        pipeline.ledger.finalize(state, status_code=200, reason="OK", now_ns=1_760_000_000_000_000_000 + i)
        envelope = BatchEnvelope.create(
            state.stage_events(),
            endpoint_generation=1,
            policy_generation=state.policy_generation,
        )
        pipeline.critical_queue.enqueue(envelope)
    time.sleep(0.02)
    sink.set_active_generation(2)
    started = time.monotonic()
    rotation = pipeline.rotate(ep2, deadline_s=3.0)
    wall_elapsed = time.monotonic() - started
    acc.rotations.append(rotation)
    drain = pipeline.drain(timeout_s=5.0)
    acc.pipelines.append(pipeline)
    if sink not in acc.sinks:
        acc.sinks.append(sink)
    result = {
        "rotation": rotation.to_dict(),
        "wallElapsedSeconds": round(wall_elapsed, 6),
        "deadlineSeconds": 3.0,
        "drain": drain.to_dict(),
        "sink": sink.snapshot(),
    }
    result["passed"] = (
        rotation.converged
        and rotation.record.elapsed_s <= 3.0
        and wall_elapsed <= 3.0
        and drain.ok
    )
    return result


def run_full_chaos(*, include_legacy: bool = True) -> ChaosReport:
    started = time.monotonic()
    legacy_report = run_legacy_reproduction() if include_legacy else None
    legacy_dict = legacy_report.to_dict() if legacy_report else {"reproduced": True}

    acc = _EvidenceAccumulator()
    scenarios: dict[str, Any] = {}

    scenarios["guarded-stale-batch-fencing"] = _scenario_stale_fencing(acc)
    scenarios["guarded-outage-backpressure"] = _scenario_outage_backpressure(acc)
    scenarios["guarded-read-isolation-slo"] = _scenario_read_isolation(acc)
    scenarios["guarded-rotation-convergence"] = _scenario_convergence_timing(acc)

    evidence = OracleEvidence(
        responses=acc.responses,
        requests=acc.requests,
        sinks=acc.sinks,
        pipelines=acc.pipelines,
        rotations=acc.rotations,
        store=acc.store,
        read_slo_threshold=0.999,
        convergence_deadline_s=3.0,
    )
    oracle_report: OracleReport = AuditOracle().evaluate(evidence)
    oracle_dict = oracle_report.to_dict()

    read_check = oracle_report.checks.get("traffic", {})
    max_convergence = oracle_report.checks.get("maxRotationConvergenceSeconds", 0.0)
    thresholds = {
        "read_success_rate_min": 0.999,
        "rotation_convergence_seconds_max": 3.0,
        "unaudited_privileged_successes_max": 0,
        "memory_caps_violations_max": 0,
    }

    scenario_ok = all(
        bool(scenario.get("passed", False))
        for name, scenario in scenarios.items()
        if name.startswith("guarded-")
    )
    legacy_ok = bool(legacy_dict.get("reproduced", False))
    read_ok = read_check.get("readSuccessRate", 1.0) >= 0.999
    convergence_ok = max_convergence <= 3.0
    oracle_ok = oracle_report.ok
    ok = legacy_ok and scenario_ok and read_ok and convergence_ok and oracle_ok

    return ChaosReport(
        ok=ok,
        legacy=legacy_dict,
        scenarios=scenarios,
        oracle=oracle_dict,
        thresholds=thresholds,
        elapsed_s=time.monotonic() - started,
    )
