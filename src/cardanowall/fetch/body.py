"""A body between a stream and one piece of memory."""

from __future__ import annotations

from collections.abc import AsyncIterable, AsyncIterator

#: From this size on a piece of a body is held as it came.
_BLOCK_BYTES = 64 * 1024


class _OnePiece:
    def __init__(self, data: bytes) -> None:
        self._data: bytes | None = data if len(data) > 0 else None

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self

    async def __anext__(self) -> bytes:
        data, self._data = self._data, None
        if data is None:
            raise StopAsyncIteration
        return data


def body_of_bytes(data: bytes) -> AsyncIterator[bytes]:
    """``data`` as a body of one piece."""
    return _OnePiece(data)


async def collect_body(body: AsyncIterable[bytes]) -> bytes:
    """The whole of a body in one piece of memory.

    Only for a body that is known to be small enough to hold: one that is read
    through the recording egress is never longer than the byte ceiling of its
    call.

    A transport of the caller may hand out a buffer it fills again for the
    next piece, so a piece that is not immutable is copied before the next
    one is asked for. Small pieces are copied together into blocks, so that a
    body in very many of them costs no more than its bytes.
    """
    blocks: list[bytes] = []
    small = bytearray()
    async for piece in body:
        if len(small) == 0 and len(piece) >= _BLOCK_BYTES:
            blocks.append(piece if type(piece) is bytes else bytes(piece))
            continue
        small += piece
        if len(small) >= _BLOCK_BYTES:
            blocks.append(bytes(small))
            small.clear()
    if len(small) > 0:
        blocks.append(bytes(small))
    return blocks[0] if len(blocks) == 1 else b"".join(blocks)


__all__ = ["body_of_bytes", "collect_body"]
