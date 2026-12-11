"""Typed errors for the audit webhook guard."""

from __future__ import annotations


class AuditGuardError(RuntimeError):
    """Base class for all guard errors."""

    code = "AUDIT_GUARD_ERROR"


class CapacityExceeded(AuditGuardError):
    """A hard memory cap would be exceeded."""

    code = "CAPACITY_EXCEEDED"

    def __init__(self, kind: str, limit: int, current: int):
        self.kind = kind
        self.limit = limit
        self.current = current
        super().__init__(f"capacity exceeded for {kind}: {current} >= limit {limit}")


class AuditBackpressure(AuditGuardError):
    """The audit pipeline cannot accept more critical work right now.

    This is an explicit, observable rejection (mapped to HTTP 503/429 by
    the replica), never a silent drop.
    """

    code = "AUDIT_BACKPRESSURE"


class CorrelationMismatch(AuditGuardError):
    """An event's identity/request does not match its correlation state."""

    code = "CORRELATION_MISMATCH"


class StaleGeneration(AuditGuardError):
    """A batch belongs to an endpoint generation that is no longer active."""

    code = "STALE_GENERATION"

    def __init__(self, batch_generation: int, active_generation: int):
        self.batch_generation = batch_generation
        self.active_generation = active_generation
        super().__init__(
            f"stale batch generation {batch_generation} while active is "
            f"{active_generation}"
        )


class WebhookUnavailable(AuditGuardError):
    """The webhook endpoint could not be reached or timed out."""

    code = "WEBHOOK_UNAVAILABLE"


class AuditDeliveryTimeout(AuditGuardError):
    """A critical audit record was not acknowledged before its deadline."""

    code = "AUDIT_DELIVERY_TIMEOUT"
