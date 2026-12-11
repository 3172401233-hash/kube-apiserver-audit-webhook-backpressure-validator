"""Clock abstractions (real monotonic clock and a deterministic fake)."""

from __future__ import annotations

import time
from typing import Protocol


class Clock(Protocol):
    def now(self) -> float:
        """Monotonic seconds; only differences are meaningful."""

    def now_ns(self) -> int:
        """Monotonic nanoseconds."""


class MonotonicClock:
    """Default clock backed by :func:`time.monotonic`."""

    __slots__ = ()

    def now(self) -> float:
        return time.monotonic()

    def now_ns(self) -> int:
        return time.monotonic_ns()


class FakeClock:
    """Deterministic clock for pure state-machine tests."""

    __slots__ = ("_seconds",)

    def __init__(self, start: float = 1_700_000_000.0):
        self._seconds = float(start)

    def now(self) -> float:
        return self._seconds

    def now_ns(self) -> int:
        return int(self._seconds * 1_000_000_000)

    def advance(self, seconds: float) -> float:
        self._seconds += float(seconds)
        return self._seconds

    def sleep(self, seconds: float) -> None:
        # No real waiting: tests drive deadlines by advancing the clock.
        self.advance(seconds)
