"""Tests for the shared pre-read memory budget."""

from __future__ import annotations

import asyncio
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

from router.budget import BudgetExceeded, PreReadBudget  # noqa: E402


def test_reserve_and_release():
    async def scenario():
        budget = PreReadBudget(1000)
        await budget.reserve(400)
        assert budget.used == 400
        await budget.reserve(600)
        assert budget.available == 0
        await budget.release(400)
        assert budget.used == 600
        assert budget.peak_used == 1000

    asyncio.run(scenario())


def test_overflow_rejects_and_counts():
    async def scenario():
        budget = PreReadBudget(100)
        await budget.reserve(90)
        with pytest.raises(BudgetExceeded):
            await budget.reserve(11)
        assert budget.rejected_total == 1
        # Failed reservation must not change usage.
        assert budget.used == 90
        with pytest.raises(BudgetExceeded):
            await budget.reserve(20)
        assert budget.rejected_total == 2

    asyncio.run(scenario())


def test_release_never_negative():
    async def scenario():
        budget = PreReadBudget(10)
        await budget.reserve(5)
        await budget.release(50)
        assert budget.used == 0

    asyncio.run(scenario())


def test_concurrent_reservations_serialized():
    async def scenario():
        budget = PreReadBudget(500)
        results = []

        async def worker(amount: int):
            try:
                await budget.reserve(amount)
                results.append(("ok", amount))
                await asyncio.sleep(0)
                await budget.release(amount)
            except BudgetExceeded:
                results.append(("reject", amount))

        await asyncio.gather(*[worker(200) for _ in range(5)])
        assert sum(1 for kind, _ in results if kind == "ok") == 2
        assert sum(1 for kind, _ in results if kind == "reject") == 3
        assert budget.used == 0

    asyncio.run(scenario())


def test_invalid_limit():
    with pytest.raises(ValueError):
        PreReadBudget(0)
