"""A body collected into one piece of memory."""

from __future__ import annotations

import asyncio
import tracemalloc
from collections.abc import AsyncIterator, Callable
from typing import Any

from cardanowall.fetch import collect_body


async def _pieces(count: int, piece: Callable[[int], Any]) -> AsyncIterator[bytes]:
    for index in range(count):
        yield piece(index)


def test_keeps_what_a_piece_held_when_the_transport_fills_the_same_buffer_again() -> None:
    buffer = bytearray(1)

    def refilled(index: int) -> bytearray:
        buffer[0] = 65 + index
        return buffer

    def a_view_of_it(index: int) -> memoryview:
        return memoryview(refilled(index))

    assert asyncio.run(collect_body(_pieces(3, refilled))) == b"ABC"
    assert asyncio.run(collect_body(_pieces(3, a_view_of_it))) == b"ABC"
    # One piece is no exception: the buffer is the transport's to change.
    single = asyncio.run(collect_body(_pieces(1, refilled)))
    buffer[0] = 0
    assert single == b"A"


def test_puts_pieces_of_every_size_together_in_order_empty_ones_included() -> None:
    sizes = [0, 1, 70_000, 0, 300_000, 3, 65_536]
    # A pattern whose period divides none of the sizes, so that a piece out
    # of its place shows.
    expected = (bytes(range(251)) * (sum(sizes) // 251 + 1))[: sum(sizes)]
    starts = [sum(sizes[:index]) for index in range(len(sizes))]
    whole = asyncio.run(
        collect_body(
            _pieces(
                len(sizes), lambda index: expected[starts[index] : starts[index] + sizes[index]]
            )
        )
    )
    assert whole == expected


def test_hands_back_the_one_piece_of_a_body_that_came_whole() -> None:
    # Bytes cannot change under the caller, so they are not copied.
    piece = bytes(70_000)
    assert (
        asyncio.run(collect_body(_pieces(3, lambda index: piece if index == 1 else b""))) is piece
    )


def test_a_body_in_very_many_pieces_costs_no_more_than_its_bytes() -> None:
    size = 200_000

    async def in_pieces_of_two_bytes() -> AsyncIterator[bytes]:
        for index in range(size // 2):
            yield index.to_bytes(4, "big")[2:]

    tracemalloc.start()
    try:
        whole = asyncio.run(collect_body(in_pieces_of_two_bytes()))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(whole) == size
    # Held one by one, the pieces would take more than twenty times as much.
    assert peak < 5 * size


def test_of_nothing_is_nothing() -> None:
    assert asyncio.run(collect_body(_pieces(0, lambda _index: b""))) == b""
