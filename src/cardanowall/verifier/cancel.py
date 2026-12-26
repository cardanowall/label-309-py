"""A run the caller gave up ends as cancelled, and as nothing else.

A run is given up by cancelling the task that runs it. The cancellation
travels through the run as ``asyncio.CancelledError``, which nothing in the
verifier catches. Two things could still put another ending in its place: a
callback of the caller that fails because the run is being cancelled (a file
it writes to was closed by the same shutdown), and a cancellation asked for
at a moment the run does not wait for anything, which nothing would deliver
before the report is returned. Every public operation runs inside
``until_cancelled`` so that neither does.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import TypeVar

_T = TypeVar("_T")


async def until_cancelled(run: Callable[[], Awaitable[_T]]) -> _T:
    """The result of ``run``, unless the task was asked to end while it ran:
    then the task ends as cancelled, whatever ``run`` came to."""
    task = asyncio.current_task()
    asked_before = task.cancelling() if task is not None else 0

    async def end_if_asked() -> None:
        if task is not None and task.cancelling() > asked_before:
            # A request that was not delivered yet is delivered here.
            await asyncio.sleep(0)
            raise asyncio.CancelledError

    try:
        result = await run()
    except Exception:
        await end_if_asked()
        raise
    await end_if_asked()
    return result


__all__ = ["until_cancelled"]
