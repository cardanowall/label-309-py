"""A gateway whose content is made while it is read, so that a test can send
more bytes than it could hold.

Every piece is handed out in one and the same buffer, which is overwritten
for the next piece. A reader that kept pieces to look at them later would
find the last piece many times over.
"""

from __future__ import annotations

import hashlib
from collections.abc import AsyncIterator
from typing import cast

from cardanowall.verifier import FetchOutboundOptions, FetchOutboundResult

MIB = 1024 * 1024
PIECE_BYTES = 64 * 1024


class Streamed:
    """A gateway that answers every request with ``pieces`` pieces made on
    the fly: piece ``i`` is filled with the byte ``i mod 251``."""

    def __init__(self, pieces: int) -> None:
        self.pieces = pieces
        #: Pieces handed out so far, over all requests.
        self.handed_out = 0
        self.closed_early = False
        self._buffer = bytearray(PIECE_BYTES)

    async def transport(self, _url: str, _options: FetchOutboundOptions) -> FetchOutboundResult:
        return FetchOutboundResult(status=200, body=cast("AsyncIterator[bytes]", _Body(self)))


class _Body:
    def __init__(self, gateway: Streamed) -> None:
        self._gateway = gateway
        self._next = 0

    def __aiter__(self) -> _Body:
        return self

    async def __anext__(self) -> bytearray:
        gateway = self._gateway
        if self._next == gateway.pieces:
            raise StopAsyncIteration
        gateway._buffer[:] = bytes([self._next % 251]) * PIECE_BYTES
        self._next += 1
        gateway.handed_out += 1
        return gateway._buffer

    async def aclose(self) -> None:
        self._gateway.closed_early = self._next < self._gateway.pieces


def sha256_of_streamed(pieces: int) -> bytes:
    digest = hashlib.sha256()
    for index in range(pieces):
        digest.update(bytes([index % 251]) * PIECE_BYTES)
    return digest.digest()


def content_of_streamed(pieces: int) -> bytes:
    """The same content in one piece of memory, for digests of a small one."""
    return b"".join(bytes([index % 251]) * PIECE_BYTES for index in range(pieces))
