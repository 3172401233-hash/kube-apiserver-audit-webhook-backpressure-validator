"""Thread-safe metrics and peak gauge tracking."""

from __future__ import annotations

import threading
from collections import defaultdict
from typing import Any


class PipelineMetrics:
    """Counters/gauges shared by a pipeline and its replica."""

    def __init__(self, name: str = "pipeline"):
        self.name = name
        # RLock because snapshot() holds the lock while calling
        # latency_percentiles(), which also takes the lock.
        self._lock = threading.RLock()
        self._counters: dict[str, int] = defaultdict(int)
        self._gauges: dict[str, float] = {}
        self._peaks: dict[str, float] = {}
        # Latency samples (seconds) for the audit delivery path.
        self._latency_samples: list[float] = []
        self._max_samples = 20_000

    def incr(self, key: str, value: int = 1) -> None:
        with self._lock:
            self._counters[key] += value

    def add(self, key: str, value: int) -> None:
        self.incr(key, value)

    def gauge(self, key: str, value: float) -> None:
        with self._lock:
            self._gauges[key] = float(value)
            if float(value) > self._peaks.get(key, 0.0):
                self._peaks[key] = float(value)

    def observe_latency(self, seconds: float) -> None:
        with self._lock:
            if len(self._latency_samples) < self._max_samples:
                self._latency_samples.append(float(seconds))

    def counter(self, key: str) -> int:
        with self._lock:
            return self._counters.get(key, 0)

    def peak(self, key: str) -> float:
        with self._lock:
            return self._peaks.get(key, 0.0)

    def gauge_value(self, key: str) -> float:
        with self._lock:
            return self._gauges.get(key, 0.0)

    def latency_percentiles(self) -> dict[str, float]:
        with self._lock:
            samples = sorted(self._latency_samples)
        if not samples:
            return {"count": 0, "p50_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}

        def pct(p: float) -> float:
            idx = min(len(samples) - 1, int(round(p * (len(samples) - 1))))
            return samples[idx] * 1000.0

        return {
            "count": len(samples),
            "p50_ms": pct(0.50),
            "p99_ms": pct(0.99),
            "max_ms": max(samples) * 1000.0,
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "name": self.name,
                "counters": dict(sorted(self._counters.items())),
                "gauges": {k: v for k, v in sorted(self._gauges.items())},
                "peaks": {k: v for k, v in sorted(self._peaks.items())},
                "latency": self.latency_percentiles(),
            }
