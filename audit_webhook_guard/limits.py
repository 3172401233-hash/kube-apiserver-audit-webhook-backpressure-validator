"""Hard resource caps for every memory-bearing structure in the guard.

The task explicitly requires hard upper bounds for four memory categories:

* audit events;
* pending batches;
* webhook connections;
* waiting requests.

Additional caps cover tracked requests and the best-effort read audit lane.
Every cap is enforced at insertion/acquisition time and raises or returns an
explicit rejection; structures never grow unbounded and never silently
discard critical audit data.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Limits:
    # Audit event objects kept in the correlation ledger (both stages).
    max_audit_events: int = 100_000
    # Correlated request states (one per API request known to a replica).
    max_tracked_requests: int = 50_000
    # Sealed critical (privileged) batches awaiting delivery/ack.
    max_pending_batches: int = 4_096
    # Events coalesced into one batch envelope.
    max_batch_events: int = 64
    # Hard cap on concurrently open webhook connections (whole replica).
    max_webhook_connections: int = 32
    # Per-endpoint connection sub-cap.
    max_connections_per_endpoint: int = 16
    # In-flight privileged requests holding an audit-wait slot.
    max_waiting_requests: int = 512
    # Best-effort read audit events buffered before batching.
    max_read_queue_events: int = 20_000
    # Best-effort read batches awaiting delivery (separate lane).
    max_read_pending_batches: int = 1_024
    # Admission wait before rejecting a privileged request when slots full.
    admission_wait_s: float = 0.05
    # How long a privileged request waits for its audit batch to be accepted.
    critical_ack_timeout_s: float = 3.0
    # HTTP transport timeouts (connect / read).
    connect_timeout_s: float = 0.25
    read_timeout_s: float = 1.0
    # Endpoint/certificate switch must converge inside this deadline.
    rotation_deadline_s: float = 3.0
    # Consecutive send failures that open the circuit for privileged writes.
    circuit_failure_threshold: int = 5
    # How long the circuit stays open before a probe is allowed.
    circuit_open_seconds: float = 0.5
    # Sender backoff bounds.
    retry_backoff_initial_s: float = 0.01
    retry_backoff_max_s: float = 0.25
    # Number of background sender workers per replica.
    sender_workers: int = 4

    def validate(self) -> None:
        positive_int = {
            "max_audit_events": self.max_audit_events,
            "max_tracked_requests": self.max_tracked_requests,
            "max_pending_batches": self.max_pending_batches,
            "max_batch_events": self.max_batch_events,
            "max_webhook_connections": self.max_webhook_connections,
            "max_connections_per_endpoint": self.max_connections_per_endpoint,
            "max_waiting_requests": self.max_waiting_requests,
            "max_read_queue_events": self.max_read_queue_events,
            "max_read_pending_batches": self.max_read_pending_batches,
            "circuit_failure_threshold": self.circuit_failure_threshold,
            "sender_workers": self.sender_workers,
        }
        for name, value in positive_int.items():
            if not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive int, got {value!r}")
        if self.max_connections_per_endpoint > self.max_webhook_connections:
            raise ValueError("per-endpoint connection cap cannot exceed total cap")
        for name in (
            "admission_wait_s",
            "critical_ack_timeout_s",
            "connect_timeout_s",
            "read_timeout_s",
            "rotation_deadline_s",
            "circuit_open_seconds",
            "retry_backoff_initial_s",
            "retry_backoff_max_s",
        ):
            value = getattr(self, name)
            if not isinstance(value, (int, float)) or value <= 0:
                raise ValueError(f"{name} must be positive, got {value!r}")


# Small preset used by memory-bound tests so caps are exercised quickly.
TIGHT_LIMITS = Limits(
    max_audit_events=256,
    max_tracked_requests=128,
    max_pending_batches=16,
    max_batch_events=4,
    max_webhook_connections=4,
    max_connections_per_endpoint=2,
    max_waiting_requests=8,
    max_read_queue_events=64,
    max_read_pending_batches=8,
    critical_ack_timeout_s=0.5,
    read_timeout_s=0.2,
    circuit_failure_threshold=3,
    circuit_open_seconds=0.05,
    retry_backoff_initial_s=0.001,
    retry_backoff_max_s=0.01,
    sender_workers=2,
)
