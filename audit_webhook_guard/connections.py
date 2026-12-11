"""Hard-bounded webhook connection accounting.

Every outbound webhook send must acquire a connection slot from this pool.
The pool enforces both a total cap and a per-endpoint cap, tracks the peak
number of live connections and refuses acquisition when the caps are reached
instead of creating unbounded sockets/threads.
"""

from __future__ import annotations

import threading
from contextlib import contextmanager
from typing import Iterator

from .errors import CapacityExceeded
from .limits import Limits


class ConnectionPool:
    def __init__(self, limits: Limits):
        self.limits = limits
        self._lock = threading.Condition()
        self._total_active = 0
        self._per_endpoint: dict[int, int] = {}
        self.peak_total = 0
        self.peak_per_endpoint: dict[int, int] = {}
        self.total_acquired = 0
        self.total_denied = 0

    def _try_acquire_locked(self, generation: int) -> bool:
        per = self._per_endpoint.get(generation, 0)
        if self._total_active >= self.limits.max_webhook_connections:
            return False
        if per >= self.limits.max_connections_per_endpoint:
            return False
        self._total_active += 1
        self._per_endpoint[generation] = per + 1
        self.total_acquired += 1
        self.peak_total = max(self.peak_total, self._total_active)
        self.peak_per_endpoint[generation] = max(
            self.peak_per_endpoint.get(generation, 0), per + 1
        )
        return True

    def acquire(self, generation: int, timeout: float = 0.1) -> None:
        import time

        end = time.monotonic() + max(0.0, timeout)
        with self._lock:
            while not self._try_acquire_locked(generation):
                remaining = end - time.monotonic()
                if remaining <= 0:
                    self.total_denied += 1
                    raise CapacityExceeded(
                        "webhook_connections",
                        self.limits.max_webhook_connections,
                        self._total_active,
                    )
                self._lock.wait(timeout=min(remaining, 0.02))

    def release(self, generation: int) -> None:
        with self._lock:
            if self._per_endpoint.get(generation, 0) <= 0:
                return
            self._per_endpoint[generation] -= 1
            self._total_active = max(0, self._total_active - 1)
            self._lock.notify_all()

    @contextmanager
    def slot(self, generation: int, timeout: float = 0.1) -> Iterator[None]:
        self.acquire(generation, timeout=timeout)
        try:
            yield
        finally:
            self.release(generation)

    def active_total(self) -> int:
        with self._lock:
            return self._total_active

    def active_for(self, generation: int) -> int:
        with self._lock:
            return self._per_endpoint.get(generation, 0)

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return {
                "active_total": self._total_active,
                "max_total": self.limits.max_webhook_connections,
                "peak_total": self.peak_total,
                "active_per_endpoint": dict(self._per_endpoint),
                "peak_per_endpoint": dict(self.peak_per_endpoint),
                "max_per_endpoint": self.limits.max_connections_per_endpoint,
                "total_acquired": self.total_acquired,
                "total_denied": self.total_denied,
            }
