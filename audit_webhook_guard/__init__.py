"""kube-apiserver audit webhook backpressure and rotation guard.

This package is a zero-dependency reference protocol model plus an
executable acceptance validator for the incident described in the task:

* audit webhook slowdown concurrent with certificate/endpoint rotation;
* stale batches submitted after the new endpoint became active and being
  attributed to another request;
* buffer exhaustion producing write requests with only the first audit
  stage while the client received success;
* one replica blocking every request (including reads) on a disconnected
  webhook.

The guarded model implements:

* immutable, self-describing audit events correlated by ``audit_id`` with
  a frozen identity snapshot;
* atomic per-request stage pairs for privileged (resource/permission
  changing) requests;
* a response-boundary audit fence with bounded admission and explicit
  backpressure / rejection when the webhook pipeline cannot accept;
* generation/certificate fencing so stale endpoint generations can never
  be accepted under the new generation;
* bounded memory for audit events, pending batches, webhook connections
  and waiting requests;
* a read-only lane that never blocks on the audit webhook.

``LegacyAuditSystem`` reproduces the defective behaviour so the acceptance
oracle can prove the attack scripts actually detect the incident.
"""

from .clock import Clock, FakeClock, MonotonicClock
from .errors import (
    AuditGuardError,
    AuditBackpressure,
    CapacityExceeded,
    CorrelationMismatch,
    StaleGeneration,
    WebhookUnavailable,
)
from .limits import Limits
from .model import (
    AuditEvent,
    AuditStage,
    CertificateIdentity,
    IdentitySnapshot,
    RequestClass,
    RequestRef,
    WebhookEndpoint,
    new_audit_id,
    new_request_id,
)
from .ledger import AuditLedger, RequestAuditState
from .batching import BatchEnvelope, BatchAck, BatchQueue, PendingBatch
from .endpoint import EndpointRegistry, RotationResult
from .metrics import PipelineMetrics
from .webhook import WebhookSink, InProcessTransport, SinkFault, ReceivedBatch
from .transport_http import HttpWebhookTransport
from .pipeline import AuditPipeline, CommitReceipt, DrainReport
from .store import ResourceStore, MutationRecord
from .server import GuardedReplica, Request, Response, Authorizer
from .legacy import LegacyIncidentReport, run_legacy_reproduction
from .invariants import AuditOracle, OracleReport
from .chaos import ChaosReport, run_full_chaos, SCENARIOS
from .slo import SLOReport, run_slo_benchmark

__version__ = "0.1.0"

__all__ = [
    "Clock",
    "FakeClock",
    "MonotonicClock",
    "AuditGuardError",
    "AuditBackpressure",
    "CapacityExceeded",
    "CorrelationMismatch",
    "StaleGeneration",
    "WebhookUnavailable",
    "Limits",
    "AuditEvent",
    "AuditStage",
    "CertificateIdentity",
    "IdentitySnapshot",
    "RequestClass",
    "RequestRef",
    "WebhookEndpoint",
    "new_audit_id",
    "new_request_id",
    "AuditLedger",
    "RequestAuditState",
    "BatchEnvelope",
    "BatchAck",
    "BatchQueue",
    "PendingBatch",
    "EndpointRegistry",
    "RotationResult",
    "PipelineMetrics",
    "WebhookSink",
    "InProcessTransport",
    "SinkFault",
    "ReceivedBatch",
    "HttpWebhookTransport",
    "AuditPipeline",
    "CommitReceipt",
    "DrainReport",
    "ResourceStore",
    "MutationRecord",
    "GuardedReplica",
    "Request",
    "Response",
    "Authorizer",
    "LegacyIncidentReport",
    "run_legacy_reproduction",
    "AuditOracle",
    "OracleReport",
    "ChaosReport",
    "run_full_chaos",
    "SCENARIOS",
    "SLOReport",
    "run_slo_benchmark",
]
