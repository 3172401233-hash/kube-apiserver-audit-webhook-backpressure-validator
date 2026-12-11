"""Endpoint generation registry and certificate rotation tracking."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any

from .clock import MonotonicClock
from .model import WebhookEndpoint


@dataclass
class RotationRecord:
    old_generation: int
    new_generation: int
    started_monotonic: float
    converged_monotonic: float | None = None
    elapsed_s: float | None = None
    converged: bool = False
    reason: str = ""
    fenced_batches: int = 0
    redelivered_events: int = 0
    probe_ok: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "oldGeneration": self.old_generation,
            "newGeneration": self.new_generation,
            "elapsedSeconds": self.elapsed_s,
            "converged": self.converged,
            "reason": self.reason,
            "fencedBatches": self.fenced_batches,
            "redeliveredEvents": self.redelivered_events,
            "probeOk": self.probe_ok,
        }


@dataclass
class RotationResult:
    record: RotationRecord
    deadline_s: float

    @property
    def converged(self) -> bool:
        return self.record.converged

    def to_dict(self) -> dict[str, Any]:
        data = self.record.to_dict()
        data["deadlineSeconds"] = self.deadline_s
        data["withinDeadline"] = (
            self.record.elapsed_s is not None
            and self.record.elapsed_s <= self.deadline_s
        )
        return data


class EndpointRegistry:
    """Tracks the active webhook endpoint generation.

    The active endpoint is swapped atomically under a lock. Old generations
    remain registered so in-flight batches pinned to them can still be routed
    to their original URL; the pipeline decides when to fence and re-queue.
    """

    def __init__(self, initial: WebhookEndpoint, clock: MonotonicClock | None = None):
        self._lock = threading.RLock()
        self._active = initial
        self._generations: dict[int, WebhookEndpoint] = {initial.generation: initial}
        self._draining: set[int] = set()
        self.clock = clock or MonotonicClock()
        self.rotations: list[RotationRecord] = []
        self.peak_generations = 1

    @property
    def active(self) -> WebhookEndpoint:
        with self._lock:
            return self._active

    def get(self, generation: int) -> WebhookEndpoint | None:
        with self._lock:
            return self._generations.get(generation)

    def is_active(self, generation: int) -> bool:
        with self._lock:
            return self._active.generation == generation

    def mark_draining(self, generation: int) -> None:
        with self._lock:
            self._draining.add(generation)

    def is_draining(self, generation: int) -> bool:
        with self._lock:
            return generation in self._draining

    def begin_rotation(self, new_endpoint: WebhookEndpoint) -> RotationRecord:
        with self._lock:
            old = self._active
            if new_endpoint.generation <= old.generation:
                raise ValueError(
                    f"rotation must increase generation: active={old.generation} "
                    f"new={new_endpoint.generation}"
                )
            self._draining.add(old.generation)
            self._generations[new_endpoint.generation] = new_endpoint
            self._active = new_endpoint
            self.peak_generations = max(
                self.peak_generations, len(self._generations)
            )
            record = RotationRecord(
                old_generation=old.generation,
                new_generation=new_endpoint.generation,
                started_monotonic=self.clock.now(),
            )
            self.rotations.append(record)
            return record

    def complete_rotation(
        self,
        record: RotationRecord,
        *,
        converged: bool,
        reason: str,
        probe_ok: bool,
        fenced_batches: int,
        redelivered_events: int,
    ) -> RotationResult:
        record.converged = converged
        record.reason = reason
        record.probe_ok = probe_ok
        record.fenced_batches = fenced_batches
        record.redelivered_events = redelivered_events
        record.converged_monotonic = self.clock.now()
        record.elapsed_s = record.converged_monotonic - record.started_monotonic
        return RotationResult(record=record, deadline_s=0.0)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "active_generation": self._active.generation,
                "active_url": self._active.url,
                "active_cert_fingerprint": self._active.cert.fingerprint_sha256,
                "known_generations": sorted(self._generations),
                "draining_generations": sorted(self._draining),
                "rotation_count": len(self.rotations),
                "last_rotation": (
                    self.rotations[-1].to_dict() if self.rotations else None
                ),
            }
