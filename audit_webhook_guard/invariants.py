"""Independent acceptance oracle.

The oracle never trusts the pipeline's self-reporting: it cross-checks the
client response log, the authenticated request descriptors, the audit
corpus actually accepted by the webhook sink(s), rotation records and the
memory-cap peaks. Every task requirement becomes a concrete check with a
machine-readable violation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .model import AuditEvent
from .pipeline import AuditPipeline
from .server import Request, Response
from .store import ResourceStore
from .webhook import WebhookSink


@dataclass
class OracleEvidence:
    responses: list[Response]
    requests: dict[str, Request]
    sinks: list[WebhookSink]
    pipelines: list[AuditPipeline] = field(default_factory=list)
    rotations: list[Any] = field(default_factory=list)
    store: ResourceStore | None = None
    read_slo_threshold: float = 0.999
    convergence_deadline_s: float = 3.0


@dataclass
class OracleReport:
    ok: bool
    violations: list[dict[str, Any]]
    checks: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "violations": self.violations, "checks": self.checks}

    def raise_if_failed(self) -> None:
        if not self.ok:
            messages = "; ".join(
                f"[{v['code']}] {v['message']}" for v in self.violations[:10]
            )
            raise AssertionError(f"audit oracle failed: {messages}")


class AuditOracle:
    def evaluate(self, evidence: OracleEvidence) -> OracleReport:
        violations: list[dict[str, Any]] = []
        checks: dict[str, Any] = {}

        def violate(code: str, message: str, **details: Any) -> None:
            violations.append({"code": code, "message": message, **details})

        # ------------------------------------------------- aggregate sink corpus
        corpus: dict[str, AuditEvent] = {}
        corpus_conflicts: list[str] = []
        for sink in evidence.sinks:
            for key, event in sink.accepted_events.items():
                existing = corpus.get(key)
                if existing is not None and existing.fingerprint() != event.fingerprint():
                    corpus_conflicts.append(key)
                else:
                    corpus[key] = event
        if corpus_conflicts:
            violate(
                "EVENT_CORPUS_CONFLICT",
                f"{len(corpus_conflicts)} event keys have conflicting content",
                keys=corpus_conflicts[:5],
            )

        by_audit: dict[str, dict[str, AuditEvent]] = {}
        for event in corpus.values():
            by_audit.setdefault(event.audit_id, {})[event.stage.value] = event

        checks["corpus"] = {
            "unique_events": len(corpus),
            "audit_ids": len(by_audit),
            "complete_audit_ids": sum(
                1
                for stages in by_audit.values()
                if "RequestReceived" in stages and "ResponseComplete" in stages
            ),
            "partial_audit_ids": sum(
                1
                for stages in by_audit.values()
                if not (
                    "RequestReceived" in stages and "ResponseComplete" in stages
                )
            ),
            "sinks": [sink.snapshot() for sink in evidence.sinks],
        }

        # ------------------------- per-response completeness/correctness checks
        mutating_total = 0
        mutating_success = 0
        read_total = 0
        read_success = 0
        unaudited_successes: list[str] = []
        misattributed: list[dict[str, Any]] = []
        status_mismatches: list[dict[str, Any]] = []
        not_delivery_confirmed: list[str] = []

        for response in evidence.responses:
            request = evidence.requests.get(response.request_id)
            if response.kind == "read":
                read_total += 1
                if response.success:
                    read_success += 1
                continue

            mutating_total += 1
            if not response.success:
                continue
            mutating_success += 1

            if not response.audit_delivered:
                not_delivery_confirmed.append(response.audit_id)

            stages = by_audit.get(response.audit_id)
            if not stages or not (
                "RequestReceived" in stages and "ResponseComplete" in stages
            ):
                unaudited_successes.append(response.audit_id)
                continue

            if request is None:
                violate(
                    "MISSING_REQUEST_RECORD",
                    f"response {response.request_id} has no request evidence",
                    auditId=response.audit_id,
                )
                continue

            expected_identity = request.identity
            expected_ref = request.ref()
            for stage_name, event in stages.items():
                if event.identity != expected_identity:
                    misattributed.append(
                        {
                            "auditId": response.audit_id,
                            "stage": stage_name,
                            "field": "identity",
                            "expectedUser": expected_identity.username,
                            "actualUser": event.identity.username,
                            "expectedUid": expected_identity.uid,
                            "actualUid": event.identity.uid,
                        }
                    )
                if event.request != expected_ref:
                    misattributed.append(
                        {
                            "auditId": response.audit_id,
                            "stage": stage_name,
                            "field": "request",
                            "expectedUri": expected_ref.uri,
                            "actualUri": event.request.uri,
                            "expectedVerb": expected_ref.verb,
                            "actualVerb": event.request.verb,
                        }
                    )

            terminal = stages["ResponseComplete"]
            if terminal.response_status != response.status:
                status_mismatches.append(
                    {
                        "auditId": response.audit_id,
                        "responseStatus": response.status,
                        "auditStatus": terminal.response_status,
                    }
                )

        if unaudited_successes:
            violate(
                "UNAUTHITED_WRITE_SUCCESS",
                f"{len(unaudited_successes)} privileged successes lack a complete "
                "audit pair in the accepted corpus",
                auditIds=unaudited_successes[:10],
            )
        if not_delivery_confirmed:
            violate(
                "SUCCESS_WITHOUT_DELIVERY_CONFIRMATION",
                f"{len(not_delivery_confirmed)} write successes were returned "
                "without sink delivery confirmation",
                auditIds=not_delivery_confirmed[:10],
            )
        if misattributed:
            violate(
                "AUDIT_MISATTRIBUTION",
                f"{len(misattributed)} audit stage(s) have wrong identity/request",
                examples=misattributed[:5],
            )
        if status_mismatches:
            violate(
                "AUDIT_STATUS_MISMATCH",
                f"{len(status_mismatches)} terminal audit statuses differ from "
                "client responses",
                examples=status_mismatches[:5],
            )

        read_rate = read_success / read_total if read_total else 1.0
        checks["traffic"] = {
            "mutatingTotal": mutating_total,
            "mutatingSuccess": mutating_success,
            "mutatingRejected": mutating_total - mutating_success,
            "readTotal": read_total,
            "readSuccess": read_success,
            "readSuccessRate": read_rate,
            "readSloThreshold": evidence.read_slo_threshold,
        }
        if read_total and read_rate < evidence.read_slo_threshold:
            violate(
                "READ_SLO_BREACH",
                f"read success rate {read_rate:.6f} below "
                f"{evidence.read_slo_threshold:.4f}",
                readSuccess=read_success,
                readTotal=read_total,
            )

        # ----------------------------- corpus-internal correlation integrity
        for audit_id, stages in by_audit.items():
            events = list(stages.values())
            identity = events[0].identity
            ref = events[0].request
            for event in events[1:]:
                if event.identity != identity or event.request != ref:
                    violate(
                        "INTRA_AUDIT_CORRELATION_BREAK",
                        f"audit {audit_id} stages disagree on identity/request",
                        auditId=audit_id,
                    )

        # ----------------------------- generation fencing at the receivers
        stale_accepted: list[dict[str, Any]] = []
        stale_rejections = 0
        for sink in evidence.sinks:
            for batch in sink.received_batches:
                if batch.status == "stale_generation":
                    stale_rejections += 1
                if batch.status in {"accepted", "duplicate"}:
                    if batch.endpoint_generation != batch.server_active_generation:
                        stale_accepted.append(
                            {
                                "sink": sink.name,
                                "batchId": batch.batch_id,
                                "endpointGeneration": batch.endpoint_generation,
                                "serverActiveGeneration": batch.server_active_generation,
                                "status": batch.status,
                            }
                        )
        if stale_accepted:
            violate(
                "STALE_GENERATION_ACCEPTED",
                f"{len(stale_accepted)} old-generation batch(es) accepted after "
                "the new endpoint became active",
                batches=stale_accepted[:5],
            )
        checks["fencing"] = {
            "staleBatchesRejectedBySinks": stale_rejections,
            "staleBatchesWronglyAccepted": len(stale_accepted),
        }

        # ----------------------------- rotation convergence deadline
        rotation_records: list[dict[str, Any]] = []
        for rotation in evidence.rotations:
            data = rotation.to_dict() if hasattr(rotation, "to_dict") else dict(rotation)
            rotation_records.append(data)
            elapsed = data.get("elapsedSeconds")
            if elapsed is None:
                continue
            if not data.get("converged", False):
                violate(
                    "ROTATION_NOT_CONVERGED",
                    f"rotation {data.get('oldGeneration')}->"
                    f"{data.get('newGeneration')} did not converge: "
                    f"{data.get('reason')}",
                    rotation=data,
                )
            if elapsed > evidence.convergence_deadline_s:
                violate(
                    "ROTATION_DEADLINE_EXCEEDED",
                    f"rotation took {elapsed:.3f}s > "
                    f"{evidence.convergence_deadline_s}s",
                    rotation=data,
                )
        checks["rotations"] = rotation_records
        checks["maxRotationConvergenceSeconds"] = max(
            (r.get("elapsedSeconds") or 0.0) for r in rotation_records
        ) if rotation_records else 0.0

        # ----------------------------- hard memory caps
        cap_violations: list[dict[str, Any]] = []
        cap_summary: list[dict[str, Any]] = []
        for pipeline in evidence.pipelines:
            snap = pipeline.memory_snapshot()
            ledger = snap["ledger"]
            crit = snap["critical_queue"]
            readq = snap["read_queue"]
            pool = snap["connection_pool"]
            waiters = snap["waiters"]
            name = pipeline.name
            cap_summary.append(
                {
                    "pipeline": name,
                    "ledgerPeakEvents": ledger["peak_events"],
                    "maxAuditEvents": ledger["max_audit_events"],
                    "criticalPeakOutstanding": crit["peak_outstanding"],
                    "maxPendingBatches": crit["capacity"],
                    "readPeakOutstanding": readq["peak_outstanding"],
                    "maxReadPendingBatches": readq["capacity"],
                    "connectionPeakTotal": pool["peak_total"],
                    "maxConnections": pool["max_total"],
                    "waiterPeak": waiters["peak"],
                    "maxWaitingRequests": waiters["limit"],
                }
            )
            if ledger["peak_events"] > ledger["max_audit_events"]:
                cap_violations.append({"pipeline": name, "kind": "audit_events"})
            if crit["peak_outstanding"] > crit["capacity"]:
                cap_violations.append({"pipeline": name, "kind": "pending_batches"})
            if readq["peak_outstanding"] > readq["capacity"]:
                cap_violations.append({"pipeline": name, "kind": "read_pending_batches"})
            if pool["peak_total"] > pool["max_total"]:
                cap_violations.append({"pipeline": name, "kind": "webhook_connections"})
            for gen, peak in pool.get("peak_per_endpoint", {}).items():
                if peak > pool["max_per_endpoint"]:
                    cap_violations.append(
                        {"pipeline": name, "kind": "connections_per_endpoint", "gen": gen}
                    )
            if waiters["peak"] > waiters["limit"]:
                cap_violations.append({"pipeline": name, "kind": "waiting_requests"})
        if cap_violations:
            violate(
                "MEMORY_CAP_EXCEEDED",
                f"{len(cap_violations)} memory hard cap(s) exceeded",
                violations=cap_violations,
            )
        checks["memoryCaps"] = cap_summary

        # ----------------------------- store reconciliation
        if evidence.store is not None:
            applied = [m for m in evidence.store.mutations if m.applied]
            rolled_back = [m for m in applied if m.rolled_back]
            checks["store"] = {
                "appliedMutations": len(applied),
                "rolledBackMutations": len(rolled_back),
                "rollbackCount": evidence.store.rollbacks,
            }
            # Every applied mutation must correspond to a mutating response
            # (success or explicit rejection) with the same audit id.
            response_by_audit = {r.audit_id: r for r in evidence.responses}
            for mutation in applied:
                response = response_by_audit.get(mutation.audit_id)
                if response is None:
                    violate(
                        "MUTATION_WITHOUT_RESPONSE",
                        f"mutation {mutation.key} audit {mutation.audit_id} has no response",
                    )

        checks["violationCount"] = len(violations)
        return OracleReport(ok=not violations, violations=violations, checks=checks)
