"""Targets in memory, for tests that download into them. They behave like a
file: a write changes the bytes it covers and nothing else."""

from __future__ import annotations


class MemoryTarget:
    """A target whose methods are plain functions."""

    def __init__(self, initial: bytes = b"") -> None:
        #: What the target holds.
        self.held = bytearray(initial)

    def write(self, piece: bytes, position: int) -> None:
        end = position + len(piece)
        if end > len(self.held):
            self.held.extend(bytes(end - len(self.held)))
        self.held[position:end] = piece

    def truncate(self, length: int) -> None:
        del self.held[length:]

    def read(self, position: int, length: int) -> bytes:
        return bytes(self.held[position : position + length])


class AsyncMemoryTarget:
    """The same target with ``async`` methods."""

    def __init__(self, initial: bytes = b"") -> None:
        self._memory = MemoryTarget(initial)
        self.held = self._memory.held

    async def write(self, piece: bytes, position: int) -> None:
        self._memory.write(piece, position)

    async def truncate(self, length: int) -> None:
        self._memory.truncate(length)

    async def read(self, position: int, length: int) -> bytes:
        return self._memory.read(position, length)
