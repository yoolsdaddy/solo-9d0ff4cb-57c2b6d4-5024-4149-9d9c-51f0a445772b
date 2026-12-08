"""Shared pre-read memory budget for connections awaiting SNI classification.

Every connection that has not yet produced a routable ClientHello occupies
space in one process-wide budget.  Accounting is byte-accurate (actual bytes
buffered, not high-water-mark estimates) and a reservation is released the
moment a connection either graduates to forwarding or is closed.

The policy is deliberately simple and deterministic: a connection whose
buffered bytes would exceed the remaining budget is rejected immediately and
closed.  There is no queueing, so a slow client can never wedge fast ones.
"""

from __future__ import annotations

import asyncio


class BudgetExceeded(Exception):
    """Raised when reserving more pre-read bytes than the shared budget allows."""


class PreReadBudget:
    def __init__(self, limit_bytes: int) -> None:
        if limit_bytes <= 0:
            raise ValueError("pre-read budget must be positive")
        self._limit = limit_bytes
        self._used = 0
        self._lock = asyncio.Lock()
        # Stats counters (monotonic).
        self.peak_used = 0
        self.rejected_total = 0

    @property
    def limit(self) -> int:
        return self._limit

    @property
    def used(self) -> int:
        return self._used

    @property
    def available(self) -> int:
        return self._limit - self._used

    async def reserve(self, amount: int) -> None:
        """Charge *amount* additional bytes or raise :class:`BudgetExceeded`."""
        if amount <= 0:
            return
        async with self._lock:
            if self._used + amount > self._limit:
                self.rejected_total += 1
                raise BudgetExceeded(
                    f"pre-read budget exhausted: "
                    f"{self._used}+{amount} > {self._limit}"
                )
            self._used += amount
            self.peak_used = max(self.peak_used, self._used)

    async def release(self, amount: int) -> None:
        async with self._lock:
            self._used = max(0, self._used - max(0, amount))

    def snapshot(self) -> dict:
        return {
            "limit_bytes": self._limit,
            "used_bytes": self._used,
            "available_bytes": self.available,
            "peak_used_bytes": self.peak_used,
            "rejected_total": self.rejected_total,
        }
