"""A run that is given up: the one way tests see it end."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Awaitable, Callable

import pytest


def cancelled(start: Callable[[Callable[[], object]], Awaitable[object]]) -> None:
    """Run what ``start`` makes as a task and see it end as cancelled, leaving
    nothing behind. ``start`` is handed the function that cancels the task."""

    async def main() -> None:
        threads = threading.active_count()
        tasks: list[asyncio.Task[object]] = []
        task = asyncio.ensure_future(start(lambda: tasks[0].cancel()))
        tasks.append(task)
        with pytest.raises(asyncio.CancelledError):
            await task
        assert task.cancelled()
        assert asyncio.all_tasks() == {asyncio.current_task()}
        assert threading.active_count() == threads

    asyncio.run(main())
