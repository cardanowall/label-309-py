"""Work that takes long without waiting for anything: a key derivation, the
opening of a ciphertext, the reading of a large document.

Done where the run runs, it would stop every other task of the caller for as
long as it lasts. So it is done in a thread of its own, and the run waits for
it there.

Such work cannot be interrupted. A run that is cancelled meanwhile still ends
as cancelled, and it does so when the work is over: a thread that went on
behind a run that has ended would read the caller's bytes after the caller
took them back.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Final, TypeVar

_T = TypeVar("_T")

#: Below this many bytes a document is read where the run runs: starting a
#: thread would take longer than the work.
SMALL_WORK_BYTES: Final = 256 * 1024


class WorkThread:
    """A thread for the work of one run that cannot be done where the run
    runs: one piece of work at a time, in the order it was handed in. The
    thread starts with the first piece and ends when the ``with`` block is
    left."""

    def __init__(self) -> None:
        self._thread: ThreadPoolExecutor | None = None

    def __enter__(self) -> WorkThread:
        return self

    def __exit__(self, *_raised: object) -> None:
        if self._thread is not None:
            self._thread.shutdown()

    async def do(self, work: Callable[[], _T]) -> _T:
        """The result of ``work``, done in the thread."""
        if self._thread is None:
            self._thread = ThreadPoolExecutor(max_workers=1, thread_name_prefix="label309-verify")
        running = asyncio.get_running_loop().run_in_executor(self._thread, work)
        try:
            return await asyncio.shield(running)
        except asyncio.CancelledError:
            while not running.done():
                try:
                    await asyncio.wait([running])
                except asyncio.CancelledError:
                    # Asked again to end: the answer is the same.
                    continue
            if not running.cancelled():
                # Looked at, so that the loop does not report it as lost.
                running.exception()
            raise


async def off_loop(work: Callable[[], _T]) -> _T:
    """The result of ``work``, which runs in a thread that ends with it."""
    with WorkThread() as thread:
        return await thread.do(work)


async def off_loop_when_large(size: int, work: Callable[[], _T]) -> _T:
    """The result of ``work`` over ``size`` bytes: in a thread when they are
    many, at once when they are few."""
    if size < SMALL_WORK_BYTES:
        return work()
    return await off_loop(work)


__all__ = ["SMALL_WORK_BYTES", "WorkThread", "off_loop", "off_loop_when_large"]
