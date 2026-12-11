"""SLO and bounded-memory benchmark for the guarded audit plane.

Load phases mirror the incident:

1. healthy baseline;
2. webhook slowdown combined with certificate/endpoint rotation;
3. webhook outage (connection failures) while read traffic continues.

The benchmark asserts the task's quantitative gates:

* read-only success rate >= 99.9% in every incident phase;
* no privileged write succeeds without delivery confirmation;
* rotation converges within 3 seconds;
* every memory category stays at or below its hard cap.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .chaos import endpoint_gen1, endpoint_gen2, read_request, write_request
from .invariants import AuditOracle, OracleEvidence
from .limits import Limits
from .pipeline import AuditPipeline
from .server import GuardedReplica, Request
from .store import ResourceStore
from .webhook import SinkFault, WebhookSink


@dataclass
class PhaseReport:
    name: str
    reads: int
    read_success: int
    read_rate: float
    read_latency_ms: dict[str, float]
    writes: int
    write_success: int
    write_rejected: int
    write_success_all_delivered: bool
    read_audit_dropped: int
    elapsed_s: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "reads": self.reads,
            "readSuccess": self.read_success,
            "readRate": self.read_rate,
            "readLatencyMs": self.read_latency_ms,
            "writes": self.writes,
            "writeSuccess": self.write_success,
            "writeRejected": self.write_rejected,
            "writeSuccessAllDelivered": self.write_success_all_delivered,
            "readAuditBatchesDropped": self.read_audit_dropped,
            "elapsedSeconds": round(self.elapsed_s, 4),
        }


@dataclass
class SLOReport:
    ok: bool
    parameters: dict[str, Any]
    thresholds: dict[str, float]
    phases: list[PhaseReport]
    rotation: dict[str, Any] | None
    memory: dict[str, Any]
    oracle: dict[str, Any]
    elapsed_s: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "elapsedSeconds": round(self.elapsed_s, 4),
            "parameters": self.parameters,
            "thresholds": self.thresholds,
            "phases": [phase.to_dict() for phase in self.phases],
            "rotation": self.rotation,
            "memory": self.memory,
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


def _percentiles(samples_ms: list[float]) -> dict[str, float]:
    if not samples_ms:
        return {"count": 0, "p50": 0.0, "p99": 0.0, "max": 0.0}
    ordered = sorted(samples_ms)

    def pct(p: float) -> float:
        return ordered[min(len(ordered) - 1, int(round(p * (len(ordered) - 1))))]

    return {
        "count": len(ordered),
        "p50": round(pct(0.50), 4),
        "p99": round(pct(0.99), 4),
        "max": round(max(ordered), 4),
    }


def _run_load(
    requests: list[Request],
    replica: GuardedReplica,
    *,
    workers: int,
    read_latency: list[float] | None = None,
) -> None:
    cursor = 0
    lock = threading.Lock()

    def worker() -> None:
        nonlocal cursor
        while True:
            with lock:
                if cursor >= len(requests):
                    return
                request = requests[cursor]
                cursor += 1
            started = time.monotonic()
            try:
                response = replica.handle(request)
            except Exception as exc:
                replica.pipeline.metrics.incr("load_worker_request_exception")
                import sys

                print(f"[slo] request {request.request_id} failed: {exc!r}", file=sys.stderr)
                continue
            if read_latency is not None and response.kind == "read":
                read_latency.append((time.monotonic() - started) * 1000.0)

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)


def run_slo_benchmark(
    *,
    reads_baseline: int = 4000,
    reads_incident: int = 12000,
    writes_per_phase: int = 120,
    workers: int = 16,
) -> SLOReport:
    started_all = time.monotonic()
    sink = WebhookSink(name="slo-sink", active_generation=1)
    ep1, ep2 = endpoint_gen1(), endpoint_gen2()
    limits = Limits(
        sender_workers=8,
        critical_ack_timeout_s=0.6,
        circuit_failure_threshold=4,
        circuit_open_seconds=0.2,
        retry_backoff_initial_s=0.002,
        retry_backoff_max_s=0.05,
    )
    pipeline = AuditPipeline(limits, ep1, sink=sink, name="slo-replica")
    store = ResourceStore()
    replica = GuardedReplica("slo-replica", pipeline, store, wait_for_ack=True)
    all_requests: dict[str, Request] = {}
    phases: list[PhaseReport] = []

    def run_phase(
        name: str,
        reads: int,
        writes: int,
        fault: SinkFault | None,
        *,
        rotate: bool = False,
    ) -> tuple[PhaseReport, Any]:
        if fault is not None:
            sink.set_fault(fault)
        rotation_data = None
        if rotate:
            sink.set_active_generation(2)
            rotation = pipeline.rotate(ep2, deadline_s=3.0)
            rotation_data = rotation.to_dict()

        read_reqs = [read_request(10_000 + i, prefix=f"slo-{name}") for i in range(reads)]
        write_reqs = [
            write_request(20_000 + len(phases) * 10_000 + i, prefix=f"slo-{name}")
            for i in range(writes)
        ]
        for request in read_reqs + write_reqs:
            all_requests[request.request_id] = request

        latencies: list[float] = []
        phase_started = time.monotonic()
        _run_load(read_reqs + write_reqs, replica, workers=workers, read_latency=latencies)
        elapsed = time.monotonic() - phase_started
        phase_responses = [
            response
            for response in replica.responses
            if response.request_id in {r.request_id for r in read_reqs + write_reqs}
        ]
        read_responses = [r for r in phase_responses if r.kind == "read"]
        write_responses = [r for r in phase_responses if r.kind == "mutating"]
        read_ok = sum(1 for r in read_responses if r.success)
        write_ok = sum(1 for r in write_responses if r.success)
        write_delivered = all(r.audit_delivered for r in write_responses if r.success)
        report = PhaseReport(
            name=name,
            reads=len(read_responses),
            read_success=read_ok,
            read_rate=read_ok / len(read_responses) if read_responses else 1.0,
            read_latency_ms=_percentiles(latencies),
            writes=len(write_responses),
            write_success=write_ok,
            write_rejected=len(write_responses) - write_ok,
            write_success_all_delivered=write_delivered,
            read_audit_dropped=pipeline.metrics.counter("read_audit_batches_dropped"),
            elapsed_s=elapsed,
        )
        phases.append(report)
        return report, rotation_data

    baseline, _ = run_phase(
        "baseline", reads_baseline, writes_per_phase, SinkFault()
    )
    slow, rotation_data = run_phase(
        "slowdown-and-rotation",
        reads_incident // 2,
        writes_per_phase,
        SinkFault(latency_s=0.01, serve_draining_generations=False),
        rotate=True,
    )
    outage, _ = run_phase(
        "webhook-outage",
        reads_incident // 2,
        max(16, writes_per_phase // 6),
        SinkFault(down_generations={2}),
    )

    # Recover and drain every queued complete audit pair.
    sink.set_fault(SinkFault())
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and pipeline.circuit.snapshot()["open"]:
        time.sleep(0.02)
    drain = pipeline.drain(timeout_s=10.0)

    evidence = OracleEvidence(
        responses=list(replica.responses),
        requests=all_requests,
        sinks=[sink],
        pipelines=[pipeline],
        rotations=[],
        store=store,
        read_slo_threshold=0.999,
        convergence_deadline_s=3.0,
    )
    # Attach the real rotation result for the deadline check.
    if rotation_data is not None:
        from .endpoint import RotationRecord, RotationResult

        record = RotationRecord(
            old_generation=rotation_data["oldGeneration"],
            new_generation=rotation_data["newGeneration"],
            started_monotonic=0.0,
            converged_monotonic=rotation_data["elapsedSeconds"],
            elapsed_s=rotation_data["elapsedSeconds"],
            converged=rotation_data["converged"],
            reason=rotation_data["reason"],
            probe_ok=rotation_data["probeOk"],
            fenced_batches=rotation_data["fencedBatches"],
            redelivered_events=rotation_data["redeliveredEvents"],
        )
        evidence.rotations.append(RotationResult(record=record, deadline_s=3.0))
    oracle_report = AuditOracle().evaluate(evidence)
    memory = pipeline.memory_snapshot()

    thresholds = {
        "read_success_rate_min": 0.999,
        "rotation_convergence_seconds_max": 3.0,
        "unaudited_privileged_successes_max": 0,
        "memory_cap_violations_max": 0,
    }
    read_ok = all(phase.read_rate >= 0.999 for phase in phases)
    write_guard_ok = all(phase.write_success_all_delivered for phase in phases)
    convergence_ok = (
        rotation_data is None
        or (
            rotation_data["converged"]
            and rotation_data["elapsedSeconds"] <= 3.0
        )
    )
    memory_ok = oracle_report.ok and not any(
        v["code"] == "MEMORY_CAP_EXCEEDED" for v in oracle_report.violations
    )
    ok = (
        read_ok
        and write_guard_ok
        and convergence_ok
        and memory_ok
        and drain.ok
        and oracle_report.ok
    )
    return SLOReport(
        ok=ok,
        parameters={
            "readsBaseline": reads_baseline,
            "readsIncident": reads_incident,
            "writesPerPhase": writes_per_phase,
            "workers": workers,
            "drain": drain.to_dict(),
        },
        thresholds=thresholds,
        phases=phases,
        rotation=rotation_data,
        memory=memory,
        oracle=oracle_report.to_dict(),
        elapsed_s=time.monotonic() - started_all,
    )
